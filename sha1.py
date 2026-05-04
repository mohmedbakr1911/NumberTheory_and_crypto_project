class SHA1:
    def __init__(self):
        # Initializing the 5-word buffer (A, B, C, D, E)
        self.h = [
            0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
        ]

    def _left_rotate(self, n, b):
        return ((n << b) | (n >> (32 - b))) & 0xFFFFFFFF

    def process(self, message: bytes):
        # 1. Padding: Similar to MD5, message must be 448 mod 512 bits
        original_byte_len = len(message)
        original_bit_len = original_byte_len * 8
        
        message += b'\x80'
        while (len(message) % 64) != 56:
            message += b'\x00'

        # 2. Append Length: 64-bit big-endian representation
        message += original_bit_len.to_bytes(8, byteorder='big')

        # 3. Process in 512-bit blocks
        for i in range(0, len(message), 64):
            self._transform(message[i:i+64])

        # Final 160-bit digest
        return ''.join(format(x, '08x') for x in self.h)

    def _transform(self, block):
        # Prepare Message Schedule: 80 words
        w = [0] * 80
        for i in range(16):
            w[i] = int.from_bytes(block[i*4:i*4+4], byteorder='big')
        
        for i in range(16, 80):
            w[i] = self._left_rotate(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1)

        # Initialize local variables
        a, b, c, d, e = self.h

        # Main Loop: 80 rounds[cite: 1]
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
            e = d
            d = c
            c = self._left_rotate(b, 30)
            b = a
            a = temp

        # Add this block's hash to result so far[cite: 1]
        self.h = [
            (self.h[0] + a) & 0xFFFFFFFF,
            (self.h[1] + b) & 0xFFFFFFFF,
            (self.h[2] + c) & 0xFFFFFFFF,
            (self.h[3] + d) & 0xFFFFFFFF,
            (self.h[4] + e) & 0xFFFFFFFF
        ]

# Usage Example
if __name__ == "__main__":
    sha1 = SHA1()
    print(f"SHA1 Hash: {sha1.process(b'Hello World')}")