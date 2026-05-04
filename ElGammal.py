import random

class ElGamal:
    def __init__(self, key_size=128):
        self.key_size = key_size

    def power(self, a, b, m):
        # Modular exponentiation: (a^b) % m
        return pow(a, b, m)

    def generate_keys(self):
        # 1. Select a large prime 'p'
        # For a project, we use a smaller prime for demonstration
        p = 2357 
        # 2. Select a generator 'g'
        g = 2
        # 3. Private key 'd' (1 < d < p-1)
        d = random.randint(1, p - 2)
        # 4. Public key 'e1 = g^d mod p'
        e1 = self.power(g, d, p)
        
        return (p, g, e1), d  # (Public Key), Private Key

    def encrypt(self, msg, public_key):
        p, g, e1 = public_key
        # Convert message to integer (simplified)
        m = int.from_bytes(msg.encode(), 'big')
        
        # 1. Pick a random 'k' (1 < k < p-1)
        k = random.randint(1, p - 2)
        # 2. Compute cipher text parts c1 and c2
        c1 = self.power(g, k, p)
        c2 = (m * self.power(e1, k, p)) % p
        
        return c1, c2

    def decrypt(self, cipher, private_key, public_key):
        p, g, e1 = public_key
        c1, c2 = cipher
        d = private_key
        
        # 1. Compute modular inverse
        # Formula: m = (c2 * (c1^d)^-1) mod p
        s = self.power(c1, d, p)
        m = (c2 * pow(s, p - 2, p)) % p
        
        return m.to_bytes((m.bit_length() + 7) // 8, 'big').decode()

# Usage Example
if __name__ == "__main__":
    el = ElGamal()
    pub, priv = el.generate_keys()
    msg = "Hi"
    cipher = el.encrypt(msg, pub)
    print(f"Encrypted: {cipher}")
    print(f"Decrypted: {el.decrypt(cipher, priv, pub)}")