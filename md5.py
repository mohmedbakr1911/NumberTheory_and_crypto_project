import math

class MD5:
    def __init__(self):
        self.state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
        
        self.T = [int(4294967296 * abs(math.sin(i + 1))) for i in range(64)]
        
        self.S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4

    def left_rotate(self, x, c):
        return (x << c) | (x >> (32 - c)) & 0xFFFFFFFF
    
    def process(self, message: bytes):
        original_length_bits = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
        message += b'\x80'
        while (len(message) * 8) % 512 != 448:
            message += b'\x00'

        message += original_length_bits.to_bytes(8, byteorder='little')
        
        for i in range(0, len(message), 64):
            self._process_block(message[i:i+64])
        
        return ''.join(format(x, '08x') for x in self._get_little_endian_state())
    
    
    def _get_little_endian_state(self):
        return [int.from_bytes(x.to_bytes(4, byteorder='little'), byteorder='big') for x in self.state]

    def _transform(self, block):
        a, b, c, d = self.state
        words = [int.from_bytes(block[i:i+4], byteorder='little') for i in range(0, 64, 4)]

        for i in range(64):
            if 0 <= i <= 15:
                f = (b & c) | (~b & d)
                g = i
            elif 16 <= i <= 31:
                f = (d & b) | (~d & c)
                g = (5 * i + 1) % 16
            elif 32 <= i <= 47:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | ~d)
                g = (7 * i) % 16

            # Auxiliary functions logic[cite: 1]
            temp = (a + f + self.T[i] + words[g]) & 0xFFFFFFFF
            a = d
            d = c
            c = b
            b = (b + self._left_rotate(temp, self.S[i])) & 0xFFFFFFFF

        self.state = [(self.state[0] + a) & 0xFFFFFFFF, (self.state[1] + b) & 0xFFFFFFFF,
                      (self.state[2] + c) & 0xFFFFFFFF, (self.state[3] + d) & 0xFFFFFFFF]

# Usage Example
if __name__ == "__main__":
    hasher = MD5()
    print(f"MD5 Hash: {hasher.process(b'Hello World')}")

