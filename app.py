from flask import Flask, render_template, request, redirect, session, send_file
import sqlite3
import subprocess
import os

from bb84 import generate_quantum_key, calculate_qber, detect_eavesdropper, privacy_amplification
from encryption import encrypt_message, decrypt_message
import hashlib
import io

app = Flask(__name__)
app.secret_key = "quantumkey"

# Database connection
def get_db():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

# Initialize database and create tables if they don't exist
def init_db():
    db = get_db()
    db.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    db.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            message TEXT NOT NULL,
            encrypted TEXT NOT NULL,
            key TEXT NOT NULL,
            qber REAL,
            status TEXT,
            integrity TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            file_name TEXT,
            file_data BLOB,
            expiry_time DATETIME
        )
    ''')

    # make sure any older tables get the new columns
    def ensure_col(column, col_type, default=None):
        existing = db.execute("PRAGMA table_info(messages)").fetchall()
        names = [row[1] for row in existing]
        if column not in names:
            # SQLite prohibits non-constant defaults in ALTER TABLE, so add without default
            if default is not None:
                db.execute(f"ALTER TABLE messages ADD COLUMN {column} {col_type}")
                # for existing rows, set default value manually
                db.execute(f"UPDATE messages SET {column} = {default} WHERE {column} IS NULL")
            else:
                db.execute(f"ALTER TABLE messages ADD COLUMN {column} {col_type}")

    ensure_col("qber", "REAL")
    ensure_col("status", "TEXT")
    ensure_col("integrity", "TEXT")
    # timestamp column: add without default then backfill
    ensure_col("timestamp", "DATETIME", "CURRENT_TIMESTAMP")
    ensure_col("file_name", "TEXT")
    ensure_col("file_data", "BLOB")
    ensure_col("expiry_time", "DATETIME")

    db.commit()

# Call init_db on app startup
with app.app_context():
    init_db()
    # Secure database file permissions (Linux only)
    if os.name != 'nt':  # Skip on Windows
        try:
            subprocess.run(['chmod', '600', 'database.db'], check=True)
        except subprocess.CalledProcessError:
            print("Warning: Could not set database permissions")

@app.route("/")
def home():
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, password)
            )
            db.commit()
            return redirect("/")
        except sqlite3.IntegrityError:
            return "Username already exists"
    
    return render_template("register.html")

# Login
@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    db = get_db()

    user = db.execute(
        "SELECT * FROM users WHERE username=? AND password=?",
        (username, password)
    ).fetchone()

    if user:
        session["user"] = username
        return redirect("/dashboard")

    return "Invalid Login"

# Dashboard
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")

    return render_template(
        "dashboard.html",
        key="BB84 Generated",
        qber="Low",
        status="Secure Channel"
    )

# Send message
@app.route("/send", methods=["POST"])
def send():
    if "user" not in session:
        return redirect("/")

    sender = session["user"]
    receiver = request.form["receiver"]
    message = request.form["message"]
    simulate = request.form.get("attack") == "on"
    expiry_hours = int(request.form.get("expiry", 1))  # default 1 hour

    # Generate quantum key using BB84 (simulate eavesdropper if requested)
    key, alice_bits, bob_bits, alice_bases, bob_bases = generate_quantum_key(n=128, simulate_eavesdropper=simulate)

    # calculate QBER & detection status
    qber = calculate_qber(alice_bits, bob_bits, alice_bases, bob_bases)
    status = detect_eavesdropper(qber, len(key))

    # privacy amplification: hash the key to reduce eavesdropper information
    amplified_key = privacy_amplification(key)

    # message integrity hash
    integrity = hashlib.sha256(message.encode()).hexdigest()

    encrypted = encrypt_message(message, amplified_key)

    # handle file upload
    file_name = None
    file_data = None
    if 'file' in request.files:
        file = request.files['file']
        if file.filename != '':
            file_name = file.filename
            file_content = file.read()
            file_data = encrypt_message(file_content.decode('latin-1'), amplified_key).encode('latin-1')  # encrypt as bytes

    # calculate expiry time
    import datetime
    expiry_time = datetime.datetime.now() + datetime.timedelta(hours=expiry_hours)

    db = get_db()

    db.execute(
        "INSERT INTO messages (sender, receiver, message, encrypted, key, qber, status, integrity, file_name, file_data, expiry_time) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (sender, receiver, message, encrypted, amplified_key, qber, status, integrity, file_name, file_data, expiry_time)
    )

    db.commit()

    return redirect("/messages")

# Decrypt message
@app.route("/decrypt", methods=["POST"])
def decrypt():
    msg_id = request.form.get("msg_id")
    if not msg_id:
        # nothing to decrypt – redirect or show a message
        return redirect("/dashboard")

    db = get_db()
    msg = db.execute(
        "SELECT encrypted, key, integrity FROM messages WHERE id=?",
        (msg_id,)
    ).fetchone()

    if not msg:
        return "Message not found", 404

    decrypted = decrypt_message(msg["encrypted"], msg["key"])
    # verify integrity
    computed_hash = hashlib.sha256(decrypted.encode()).hexdigest()
    integrity_ok = "OK" if computed_hash == msg["integrity"] else "CORRUPTED"

    return (
        "<h2>Decrypted Message:</h2>"
        f"<p>{decrypted}</p>"
        f"<p><b>Integrity:</b> {integrity_ok}</p>"
        "<br><a href='/messages'>Back</a>"
    )

# Delete message
@app.route("/delete/<int:id>")
def delete(id):
    db = get_db()

    db.execute(
        "DELETE FROM messages WHERE id=?",
        (id,)
    )

    db.commit()

    return redirect("/messages")

# Download file
@app.route("/download/<int:id>")
def download(id):
    if "user" not in session:
        return redirect("/")

    db = get_db()
    msg = db.execute(
        "SELECT file_name, file_data, key FROM messages WHERE id=? AND (sender=? OR receiver=?)",
        (id, session["user"], session["user"])
    ).fetchone()

    if not msg or not msg["file_data"]:
        return "File not found", 404

    decrypted = decrypt_message(msg["file_data"].decode('latin-1'), msg["key"])
    return send_file(
        io.BytesIO(decrypted.encode('latin-1')),
        as_attachment=True,
        download_name=msg["file_name"]
    )

# Messages page
@app.route("/messages")
def messages_page():
    if "user" not in session:
        return redirect("/")

    db = get_db()
    messages = db.execute(
        "SELECT * FROM messages WHERE (sender=? OR receiver=?) AND expiry_time > datetime('now')",
        (session["user"], session["user"])
    ).fetchall()

    return render_template("messages.html", messages=messages)

# Logout
@app.route("/logout")
def logout():
    session.clear()

    return redirect("/")


# Run server
if __name__ == "__main__":
    app.run(debug=True)