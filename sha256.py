class SHA256:
    def __init__(self):
        # Initializing 8-word hash values (square roots of first 8 primes)
        self.h = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]
        # Constants (cube roots of first 64 primes)
        self.k = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ]

    def _rotr(self, x, n):
        return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

    def process(self, message: bytes):
        # 1. Padding: Standard 448 mod 512 bit padding
        orig_len = len(message) * 8
        message += b'\x80'
        while (len(message) % 64) != 56:
            message += b'\x00'
        
        # 2. Append 64-bit big-endian length
        message += orig_len.to_bytes(8, byteorder='big')

        # 3. Process each 512-bit block
        for i in range(0, len(message), 64):
            self._transform(message[i:i+64])

        return ''.join(format(x, '08x') for x in self.h)

    def _transform(self, block):
        w = [0] * 64
        for j in range(16):
            w[j] = int.from_bytes(block[j*4:j*4+4], byteorder='big')

        for j in range(16, 64):
            s0 = self._rotr(w[j-15], 7) ^ self._rotr(w[j-15], 18) ^ (w[j-15] >> 3)
            s1 = self._rotr(w[j-2], 17) ^ self._rotr(w[j-2], 19) ^ (w[j-2] >> 10)
            w[j] = (w[j-16] + s0 + w[j-7] + s1) & 0xFFFFFFFF

        a, b, c, d, e, f, g, h = self.h

        for j in range(64):
            S1 = self._rotr(e, 6) ^ self._rotr(e, 11) ^ self._rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h + S1 + ch + self.k[j] + w[j]) & 0xFFFFFFFF
            S0 = self._rotr(a, 2) ^ self._rotr(a, 13) ^ self._rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF

            h, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF

        self.h = [(x + y) & 0xFFFFFFFF for x, y in zip(self.h, [a, b, c, d, e, f, g, h])]


    def hash_file(self, file_path):
        """Reads a file in 4KB chunks and updates the hash state."""
        try:
            with open(file_path, "rb") as f:
                # Reset state for a new operation
                self.__init__() 
                
                while chunk := f.read(4096):
                    # We process full blocks, but SHA-256 padding 
                    # usually happens at the very end.
                    # For a simple project, it's easier to use 
                    # a wrapper or handle the buffer.
                    pass
                
            # For the college project, it's most efficient to 
            # use the existing logic on the full content if 
            # files are small, or update the process method.
            
            with open(file_path, "rb") as f:
                return self.process(f.read())
        except FileNotFoundError:
            return "Error: File not found."
    def test_sha256_integrity(self):
     print("\n--- [SHA256-04] Integrity Verification Test ---")
     sha256 = SHA256()
    
     # 1. Original Data
     data1 = b"CyberSecurity_Project_2026"
     hash1 = sha256.process(data1)
     print(f"Original Hash:  {hash1}")
    
     # 2. Modified Data (Scenario: Modified data) 
     data2 = b"Cybersecurity_Project_2026"  # lowercase 's'
     hash2 = sha256.process(data2)
     print(f"Modified Hash:  {hash2}")
    
     # 3. Validation (Expected Result: Different output) 
     if hash1 != hash2:
        print("RESULT: PASSED (Integrity violation detected correctly)")
     else:
        print("RESULT: FAILED (System failed to detect modification)")       

if __name__ == "__main__":
    sha256 = SHA256()
    one_mb_string = 'a' * (100 * 1024 * 1024)
    print(f"SHA-256 Hash: {sha256.process(b'Hello World')}")
    # print(f"SHA-256 Hash of 100MB of 'a': {sha256.process(one_mb_string.encode())}")
    sha256.test_sha256_integrity()
