import sys
from md5 import MD5
from sha1 import SHA1
from sha256 import SHA256
from bcrypt_module import BcryptModule 
from ElGammal import ElGamal
from ECC import ECC

def show_menu():
    print("\n" + "="*45)
    print(" CRYPTOGRAPHY & SYSTEM SECURITY PROJECT HUB")
    print("="*45)
    print("1. MD5 Hash")
    print("2. SHA-1 Hash")
    print("3. SHA-256 Hash")
    print("4. Bcrypt Password Hashing")
    print("5. El Gamal (Asymmetric Encryption)")
    print("6. ECC (Point Multiplication)")
    print("7. SHA-256 File Hash")
    print("0. Exit")
    print("="*45)

def main():
    while True:
        show_menu()
        choice = input("Select an algorithm to execute: ")

        if choice == '0':
            print("Exiting project. Good luck with the submission!")
            break

        # For Hashing and Encryption, we usually need text input
        if choice in ['1', '2', '3', '4', '5']:
            user_input = input("\nEnter the message/password: ")
            data_bytes = user_input.encode('utf-8')

        if choice == '1':
            print(f"\n[MD5 Result]: {MD5().process(data_bytes)}")
        
        elif choice == '2':
            print(f"\n[SHA-1 Result]: {SHA1().process(data_bytes)}")
        
        elif choice == '3':
            print(f"\n[SHA-256 Result]: {SHA256().process(data_bytes)}")
        
        elif choice == '4':
            cost = int(input("Enter cost factor (default 10): ") or "10")
            bcrypt = BcryptModule(cost_factor=cost)
            print(f"\n[Bcrypt Hash]: {bcrypt.hash_password(user_input)}")
        
        elif choice == '5':
            el = ElGamal()
            pub, priv = el.generate_keys()
            cipher = el.encrypt(user_input, pub)
            print(f"\n[Ciphertext]: {cipher}")
            print(f"[Decrypted]:  {el.decrypt(cipher, priv, pub)}")
        
        elif choice == '6':
            print("\n--- ECC Point Multiplication (y^2 = x^3 + 2x + 2 mod 17) ---")
            scalar = int(input("Enter private scalar (integer): ") or "5")
            curve = ECC(a=2, b=2, p=17)
            G = (5, 1)
            result = curve.point_multiplication(scalar, G)
            print(f"\n[ECC Result]: {scalar} * G = {result}")

        elif choice == '7':
            path = input("Enter the full path to the file: ")
            sha = SHA256()
            result = sha.hash_file(path)
            print(f"\n[File SHA-256]: {result}")    
        
        else:
            print("\nInvalid choice. Please select 0-6.")

        input("\nPress Enter to return to menu...")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\nAn error occurred: {e}")