class ECC:
    def __init__(self, a, b, p):
        # Curve equation: y^2 = x^3 + ax + b (mod p)
        self.a = a
        self.b = b
        self.p = p

    def is_on_curve(self, point):
        if point is None: return True
        x, y = point
        return (y**2 - (x**3 + self.a * x + self.b)) % self.p == 0

    def point_addition(self, P, Q):
        # Adding two points on the elliptic curve
        if P is None: return Q
        if Q is None: return P
        
        x1, y1 = P
        x2, y2 = Q

        if x1 == x2 and (y1 != y2 or y1 == 0):
            return None  # Point at infinity

        # Calculate slope (lambda)
        if x1 == x2:
            m = (3 * x1**2 + self.a) * pow(2 * y1, -1, self.p)
        else:
            m = (y2 - y1) * pow(x2 - x1, -1, self.p)

        x3 = (m**2 - x1 - x2) % self.p
        y3 = (m * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def point_multiplication(self, k, P):
        # Binary method (Double-and-Add) for efficient multiplication
        result = None
        addend = P

        while k:
            if k & 1:
                result = self.point_addition(result, addend)
            addend = self.point_addition(addend, addend)
            k >>= 1
        return result

# Usage for the Project:
if __name__ == "__main__":
    # Example curve: y^2 = x^3 + 2x + 2 (mod 17)
    curve = ECC(a=2, b=2, p=17)
    G = (5, 1)  # Base point
    
    private_key = 3
    public_key = curve.point_multiplication(private_key, G)
    
    print(f"Base Point G: {G}")
    print(f"Public Key (3 * G): {public_key}")