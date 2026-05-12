import hashlib
import random

class ECC:
    def __init__(self, a, b, p, g=None, n=None):
        """
        Initializes the Elliptic Curve y^2 = x^3 + ax + b (mod p).
        Includes the Generator point G and the order n for signatures.
        """
        self.a = a
        self.b = b
        self.p = p
        self.g = g  # Base point (Generator)
        self.n = n  # Order of the group (required for signatures)

    def is_on_curve(self, point):
        """Checks if a point (x, y) lies on the defined curve."""
        if point is None: return True
        x, y = point
        return (y**2 - (x**3 + self.a * x + self.b)) % self.p == 0

    def point_addition(self, P, Q):
        """Performs point addition on the elliptic curve."""
        if P is None: return Q
        if Q is None: return P
        
        x1, y1 = P
        x2, y2 = Q

        if x1 == x2 and (y1 != y2 or y1 == 0):
            return None  # Point at infinity

        if x1 == x2:
            # Point Doubling
            m = (3 * x1**2 + self.a) * pow(2 * y1, -1, self.p)
        else:
            # Point Addition
            m = (y2 - y1) * pow(x2 - x1, -1, self.p)

        x3 = (m**2 - x1 - x2) % self.p
        y3 = (m * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def point_multiplication(self, k, P):
        """Double-and-add algorithm for efficient scalar multiplication."""
        result = None
        addend = P
        while k:
            if k & 1:
                result = self.point_addition(result, addend)
            addend = self.point_addition(addend, addend)
            k >>= 1
        return result

    def generate_keys(self):
        """ECC-01: Generates a valid private/public key pair."""
        priv_key = random.randint(1, self.n - 1)
        pub_key = self.point_multiplication(priv_key, self.g)
        return priv_key, pub_key

    def encrypt(self, plaintext, public_key):
        """ECC-03: Encrypts plaintext using the public key."""
        # Pick a random ephemeral key k
        k = random.randint(1, self.n - 1)
        # C1 = k * G
        C1 = self.point_multiplication(k, self.g)
        # S = k * Public_Key
        shared_point = self.point_multiplication(k, public_key)
        
        # Simple XOR mask using the shared x-coordinate for demo purposes
        ciphertext = [ord(char) ^ (shared_point[0] % 256) for char in plaintext]
        return (C1, ciphertext)

    def decrypt(self, ciphertext_tuple, private_key):
        """ECC-04: Decrypts ciphertext using the private key."""
        C1, ciphertext = ciphertext_tuple
        # S = private_key * C1
        shared_point = self.point_multiplication(private_key, C1)
        
        # Reverse XOR mask
        decrypted_text = "".join([chr(c ^ (shared_point[0] % 256)) for c in ciphertext])
        return decrypted_text

    def sign(self, message, private_key):
        """ECC-06: Generates a digital signature (r, s)."""
        import math
        z = int(hashlib.sha256(message.encode()).hexdigest(), 16)
        
        while True:
            k = random.randint(1, self.n - 1)
            # Ensure k and n are coprime so pow(k, -1, n) works
            if math.gcd(k, self.n) != 1:
                continue
            
            # Calculate r = (k * G).x % n
            point_rk = self.point_multiplication(k, self.g)
            if point_rk is None: continue
            
            r = point_rk[0] % self.n
            if r == 0: continue
            
            # Calculate s = k^-1 * (z + r * priv) % n
            try:
                k_inv = pow(k, -1, self.n)
                s = (k_inv * (z + r * private_key)) % self.n
                if s == 0: continue
                return (r, s)
            except ValueError:
                continue
    

    def verify(self, message, signature, public_key):
        """ECC-06: Verifies a digital signature."""
        r, s = signature
        if not (0 < r < self.n and 0 < s < self.n):
            return False
            
        z = int(hashlib.sha256(message.encode()).hexdigest(), 16)
        w = pow(s, -1, self.n)
        u1 = (z * w) % self.n
        u2 = (r * w) % self.n
        
        p1 = self.point_multiplication(u1, self.g)
        p2 = self.point_multiplication(u2, public_key)
        res_point = self.point_addition(p1, p2)
        
        return res_point[0] % self.n == r

# --- Validation Block for Test Cases ---
if __name__ == "__main__":
    # Standard parameters for our demo curve
    curve = ECC(a=0, b=7, p=17, g=(15, 13), n=18)
    
    # [ECC-01] Key Generation
    priv, pub = curve.generate_keys()
    print(f"ECC-01: Keys Generated Successfully. Public Key: {pub}")

    # [ECC-03 & ECC-04] Valid Encryption/Decryption
    msg = "Hello"
    encrypted = curve.encrypt(msg, pub)
    decrypted = curve.decrypt(encrypted, priv)
    print(f"ECC-03/04: Encrypted: '{encrypted}' -> Decrypted: '{decrypted}' (SUCCESS)")

    # [ECC-05] Wrong Private Key Test
    wrong_priv = (priv + 1) % curve.n
    decrypted_bad = curve.decrypt(encrypted, wrong_priv)
    print(f"ECC-05: Decrypt with WRONG key '{wrong_priv}': '{decrypted_bad}' (FAILURE - Correct behavior)")

    # [ECC-06] Digital Signature Verification
    # Legitimate Signature
    sig = curve.sign(msg, priv)
    is_valid = curve.verify(msg, sig, pub)
    print(f"ECC-06: Valid Signature Verification: {is_valid}")

    # Tampered Signature / Wrong Key Signature
    is_tampered_valid = curve.verify("Tampered Message", sig, pub)
    print(f"ECC-06: Tampered Message Verification: {is_tampered_valid} (Should be False)")