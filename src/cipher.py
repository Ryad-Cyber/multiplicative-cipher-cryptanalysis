from src.modular import (
    MODULUS,
    modular_inverse,
    is_valid_key,
    generate_valid_keys,
)


def transform(text: str, key: int) -> str:
    result = []

    for char in text:
        if "A" <= char <= "Z":
            p = ord(char) - ord("A")
            result.append(chr((key * p) % MODULUS + ord("A")))

        elif "a" <= char <= "z":
            p = ord(char) - ord("a")
            result.append(chr((key * p) % MODULUS + ord("a")))

        else:
            result.append(char)

    return "".join(result)


def encrypt(plaintext: str, key: int) -> str:
    if not is_valid_key(key):
        raise ValueError(f"Invalid key: {key}")

    return transform(plaintext, key)


def decrypt(ciphertext: str, key: int) -> str:
    if not is_valid_key(key):
        raise ValueError(f"Invalid key: {key}")

    inverse = modular_inverse(key)
    return transform(ciphertext, inverse)


if __name__ == "__main__":
    plaintext = "BONJOUR LA CRYPTOGRAPHIE"

    print("=" * 80)
    print("MULTIPLICATIVE CIPHER - ENCRYPTION AND DECRYPTION")
    print("=" * 80)
    print(f"Original message: {plaintext}\n")

    print(f"{'Key':<6}{'Encrypted message':<30}{'Decrypted message':<30}Status")
    print("-" * 80)

    for key in generate_valid_keys():
        encrypted = encrypt(plaintext, key)
        decrypted = decrypt(encrypted, key)
        status = "PASS" if decrypted == plaintext else "FAIL"

        print(f"{key:<6}{encrypted:<30}{decrypted:<30}{status}")

    print("\nAll 12 encryption/decryption operations completed.")