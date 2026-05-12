import os

class SHA1:
    def __init__(self):
        # Initializing the 5-word buffer (A, B, C, D, E)
        self.h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]

    def _left_rotate(self, n, b):
        return ((n << b) | (n >> (32 - b))) & 0xFFFFFFFF

    def process(self, message: bytes):
        # Reset state for new hashing operation to ensure SHA1-04 consistency
        self.h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
        
        original_byte_len = len(message)
        original_bit_len = original_byte_len * 8
        
        # 1. Padding
        message += b'\x80'
        while (len(message) % 64) != 56:
            message += b'\x00'

        # 2. Append Length
        message += original_bit_len.to_bytes(8, byteorder='big')

        # 3. Process in 512-bit blocks
        for i in range(0, len(message), 64):
            self._transform(message[i:i+64])

        return ''.join(format(x, '08x') for x in self.h)

    def _transform(self, block):
        w = [0] * 80
        for i in range(16):
            w[i] = int.from_bytes(block[i*4:i*4+4], byteorder='big')
        for i in range(16, 80):
            w[i] = self._left_rotate(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1)

        a, b, c, d, e = self.h

        for i in range(80):
            if 0 <= i <= 19:
                f = (b & c) | ((~b) & d)
                k = 0x5A827999
            elif 20 <= i <= 39:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif 40 <= i <= 59:
                f = (b & c) | (b & d) | (c & d) 
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6

            temp = (self._left_rotate(a, 5) + f + e + k + w[i]) & 0xFFFFFFFF
            e, d, c, b, a = d, c, self._left_rotate(b, 30), b, temp

        self.h = [(x + y) & 0xFFFFFFFF for x, y in zip(self.h, [a, b, c, d, e])]

# Moved outside the class to resolve the TypeError
def run_tampering_test():
    print("\n--- [SHA1-04] Tampered File Detection Test ---") 
    sha1 = SHA1()
    filename = "integrity_test.txt"
    
    # 1. Original Data
    original_content = b"This is the original secure data."
    hash_v1 = sha1.process(original_content)
    print(f"Original Hash:  {hash_v1}")
    
    # 2. Modified Data (Tampered) 
    tampered_content = b"This is the original secure data!"
    hash_v2 = sha1.process(tampered_content)
    print(f"Tampered Hash:  {hash_v2}")
    
    # 3. Validation 
    if hash_v1 != hash_v2:
        print("RESULT: PASSED (Tampering detected: Different hashes)") 
    else:
        print("RESULT: FAILED (Hashes are the same)")

if __name__ == "__main__":
    # Test SHA1-01: Standard text
    sha1 = SHA1()
    print(f"SHA1 Hash: {sha1.process(b'Hello World')}") 
    
    # Test SHA1-04: Tampering
    run_tampering_test()