import os
import hashlib
import base64

class BcryptModule:
    """
    A module to simulate the Bcrypt hashing process as required
    for the System Security project.
    """
    def __init__(self, cost_factor=10):
        # The cost factor determines the computational power required
        self.cost_factor = cost_factor

    def generate_salt(self):
        # Generates a random 16-byte salt for non-repudiation and security
        return os.urandom(16)

    def hash_password(self, password: str):
        """
        Simulates the Bcrypt process:
        1. Generate a Salt
        2. Apply Cost Factor (Work Factor)
        3. Combine with Password using a Key-Derivation Function
        """
        salt = self.generate_salt()
        salt_base64 = base64.b64encode(salt).decode('utf-8')
        
        # We use SHA-256 inside a loop to simulate the 'Work Factor'
        # This demonstrates why Bcrypt is slower and more secure than MD5
        result = password.encode('utf-8') + salt
        for _ in range(2**self.cost_factor):
            result = hashlib.sha256(result).digest()
        
        hash_base64 = base64.b64encode(result).decode('utf-8')
        
        # Return the standard Bcrypt-style format: $2b$[cost]$[salt][hash]
        return f"$2b${self.cost_factor}${salt_base64}${hash_base64}"

    def verify_password(self, password: str, hashed_value: str):
        """
        Verification logic to ensure data authentication.
        """
        try:
            parts = hashed_value.split('$')
            cost = int(parts[2])
            salt = base64.b64decode(parts[3])
            
            result = password.encode('utf-8') + salt
            for _ in range(2**cost):
                result = hashlib.sha256(result).digest()
                
            new_hash = base64.b64encode(result).decode('utf-8')
            return new_hash == parts[4]
        except:
            return False

if __name__ == "__main__":
    # Quick test for the module
    bm = BcryptModule(cost_factor=12)
    p_hash = bm.hash_password("my_secret_pass")
    print(f"Generated Hash: {p_hash}")
    print(f"Verification: {bm.verify_password('my_secret_pass2', p_hash)}")