import sqlite3

conn = sqlite3.connect("database.db")
cur = conn.cursor()

# ensure users table exists (mirrors logic from app.py)
cur.execute(
    '''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
    '''
)

try:
    cur.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        ("ashwini", "1234")
    )
    conn.commit()
    print("User added successfully")
except sqlite3.IntegrityError as e:
    print(f"Could not add user: {e}")
except sqlite3.Error as e:
    print(f"Database error: {e}")
finally:
    conn.close()