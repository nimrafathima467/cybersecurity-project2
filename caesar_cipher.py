def encrypt(text, shift):
    result = ""
    for char in text:
        if char.isupper():
            result += chr((ord(char) - 65 + shift) % 26 + 65)
        elif char.islower():
            result += chr((ord(char) - 97 + shift) % 26 + 97)
        else:
            result += char  # keep spaces, numbers, punctuation as-is
    return result


def decrypt(text, shift):
    return encrypt(text, -shift)  # reverse shift


def main():
    print("=== Caesar Cipher: Basic Encryption & Decryption ===\n")

    text = input("Enter the text you want to encrypt: ")

    while True:
        try:
            shift = int(input("Enter shift key (e.g., 3): "))
            break
        except ValueError:
            print("Please enter a valid number.")

    encrypted_text = encrypt(text, shift)
    decrypted_text = decrypt(encrypted_text, shift)

    print("\n--- Results ---")
    print(f"Original Text : {text}")
    print(f"Encrypted Text: {encrypted_text}")
    print(f"Decrypted Text: {decrypted_text}")


if __name__ == "__main__":
    main()