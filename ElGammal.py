import random

class ElGamal:
    def __init__(self, key_size=128):
        self.key_size = key_size

    def power(self, a, b, m):
        return pow(a, b, m)

    def generate_keys(self):
        # ELG-01: Select a prime p and generator g 
        p = 2357 
        g = 2
        d = random.randint(1, p - 2)
        e1 = self.power(g, d, p)
        return (p, g, e1), d

    def encrypt(self, msg, public_key):
        # ELG-02: Encrypt plaintext 
        p, g, e1 = public_key
        cipher_pairs = []
        
        for char in msg:
            m = ord(char) # Each character is now < p
            k = random.randint(1, p - 2)
            c1 = self.power(g, k, p)
            c2 = (m * self.power(e1, k, p)) % p
            cipher_pairs.append((c1, c2))
        
        return cipher_pairs

    def decrypt(self, cipher_pairs, private_key, public_key):
        # ELG-03: Decrypt ciphertext 
        p, g, e1 = public_key
        plaintext = ""
        
        for c1, c2 in cipher_pairs:
            s = self.power(c1, private_key, p)
            # m = (c2 * s^-1) mod p
            m = (c2 * pow(s, p - 2, p)) % p
            plaintext += chr(m)
            
        return plaintext

    # ELG-04: Simple Signature Implementation
    def sign(self, message, private_key, public_key):
        p, g, e1 = public_key
        # For simplicity in this project, we sign a hash or a single value
        m = sum(ord(c) for c in message) % (p - 1)
        k = 7 # In real use, must be random and coprime to p-1
        r = self.power(g, k, p)
        s = (pow(k, -1, p-1) * (m - private_key * r)) % (p - 1)
        return (r, s)

    # ELG-04: Verify Signature 
    def verify(self, message, signature, public_key):
        p, g, e1 = public_key
        r, s = signature
        if not (0 < r < p): return False
        m = sum(ord(c) for c in message) % (p - 1)
        v1 = (self.power(e1, r, p) * self.power(r, s, p)) % p
        v2 = self.power(g, m, p)
        return v1 == v2

if __name__ == "__main__":
    el = ElGamal()
    pub, priv = el.generate_keys()
    msg = input("Enter a message to encrypt: ")
    
    # Test ELG-02 & ELG-03 
    cipher = el.encrypt(msg, pub)
    print(f"Encrypted Pairs: {cipher}")
    decrypted = el.decrypt(cipher, priv, pub)
    print(f"Decrypted: {decrypted}")

    # Test ELG-04 (Signature Verification) 
    sig = el.sign(msg, priv, pub)
    print(f"ELG-04 Signature: {sig}")
    print(f"ELG-04 Verification: {el.verify(msg, sig, pub)}")