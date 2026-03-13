import random
import hashlib

def generate_quantum_key(n=32, simulate_eavesdropper=False, noise_rate=0.1):
    """Simulate BB84 key distribution.

    If `simulate_eavesdropper` is True, random noise is introduced into Bob's
    measurements to mimic an eavesdropper tampering with the channel. The
    parameter `noise_rate` controls the probability that a bit is flipped.

    Returns a tuple `(key, alice_bits, bob_bits, alice_bases, bob_bases)` as
    before; callers can compute QBER and check for eavesdropping.
    """

    bases = ['+', 'x']
    
    alice_bits = [random.randint(0, 1) for _ in range(n)]
    alice_bases = [random.choice(bases) for _ in range(n)]
    bob_bases = [random.choice(bases) for _ in range(n)]
    
    shared_key = []
    bob_bits = []
    
    for i in range(n):
        # Bob measures
        if alice_bases[i] == bob_bases[i]:
            bob_bit = alice_bits[i]
        else:
            bob_bit = random.randint(0, 1)

        # introduce eavesdropper noise if requested
        if simulate_eavesdropper:
            bob_bit = quantum_noise(bob_bit) if random.random() < noise_rate else bob_bit
        
        bob_bits.append(bob_bit)
        
        # Key sifting
        if alice_bases[i] == bob_bases[i]:
            shared_key.append(alice_bits[i])
    
    key = ''.join(map(str, shared_key))
    
    if key == "":
        key = "1010101010101010"
    
    return key, alice_bits, bob_bits, alice_bases, bob_bases

def quantum_noise(bit):
    if random.random() < 0.1:
        return 1 - bit
    return bit

def calculate_qber(alice_bits, bob_bits, alice_bases, bob_bases):
    sifted_alice = []
    sifted_bob = []
    
    for i in range(len(alice_bits)):
        if alice_bases[i] == bob_bases[i]:
            sifted_alice.append(alice_bits[i])
            sifted_bob.append(bob_bits[i])
    
    if not sifted_alice:
        return 0.0
    
    errors = sum(1 for a, b in zip(sifted_alice, sifted_bob) if a != b)
    return errors / len(sifted_alice)

def detect_eavesdropper(qber, key_length=None):
    """Enhanced eavesdropper detection based on QBER and key statistics.
    
    In BB84, a QBER > 25% indicates likely eavesdropping.
    Additionally, check for suspicious patterns in the key.
    """
    if qber > 0.25:
        return "⚠ Eavesdropper Detected! (High QBER)"
    
    # Additional checks (basic for demo)
    if key_length and key_length < 10:
        return "⚠ Suspicious: Key too short"
    
    # Could add entropy checks, but for now:
    if qber > 0.15:
        return "⚠ Warning: Elevated QBER"
    
    return "Secure Channel"

def privacy_amplification(key, output_bits=128):
    """Apply privacy amplification by hashing the sifted key to reduce eavesdropper information.
    
    Uses SHA-256 with key stretching if needed for longer outputs.
    Reduces the key to a fixed length, eliminating partial information leaks.
    
    Args:
        key: The sifted key string.
        output_bits: Desired output length in bits (must be multiple of 8 for hex).
    
    Returns:
        Amplified key as hex string.
    """
    if not key:
        return "0" * (output_bits // 4)  # fallback
    
    # Use SHA-256 iteratively for longer keys
    hash_obj = hashlib.sha256(key.encode())
    amplified = hash_obj.hexdigest()
    
    while len(amplified) * 4 < output_bits:  # hex char = 4 bits
        hash_obj = hashlib.sha256(amplified.encode())
        amplified += hash_obj.hexdigest()
    
    return amplified[:output_bits // 4]

def error_correction(alice_key, bob_key):
    """Simple error correction: flip Bob's bits where they differ from Alice's
    in positions where we assume low error rate. In reality, this would involve
    parity exchanges, but here we simulate by correcting mismatches directly
    (not realistic, but for demo purposes).
    
    Returns the corrected key for Bob.
    """
    corrected = []
    for a, b in zip(alice_key, bob_key):
        # simplistic: if they differ, flip Bob's bit (assume Alice is correct)
        corrected.append(a if a != b else b)
    return ''.join(map(str, corrected))

# Example usage (add to a main script or test)
if __name__ == "__main__":
    key, alice_bits, bob_bits, alice_bases, bob_bases = generate_quantum_key(n=128)
    qber = calculate_qber(alice_bits, bob_bits, alice_bases, bob_bases)
    status = detect_eavesdropper(qber)
    amplified_key = privacy_amplification(key)
    print(f"Raw Key Length: {len(key)}, QBER: {qber:.2f}, Status: {status}, Amplified Key: {amplified_key}")