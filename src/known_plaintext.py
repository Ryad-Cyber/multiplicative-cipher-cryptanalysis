from math import gcd
from time import perf_counter

from src.modular import (
    MODULUS,
    modular_inverse,
    generate_valid_keys,
)


def letter_value(char: str) -> int:
    if len(char) != 1 or char.upper() not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        raise ValueError("Expected an ASCII letter")

    return ord(char.upper()) - ord("A")


def recover_key_from_pair(plain_char: str, cipher_char: str) -> list[int]:
    p = letter_value(plain_char)
    c = letter_value(cipher_char)

    valid_keys = generate_valid_keys()
    d = gcd(p, MODULUS)

    if c % d != 0:
        return []

    if p == 0:
        return valid_keys if c == 0 else []

    reduced_modulus = MODULUS // d
    reduced_p = p // d
    reduced_c = c // d

    inverse = modular_inverse(reduced_p, reduced_modulus)
    base_key = (inverse * reduced_c) % reduced_modulus

    solutions = [
        base_key + k * reduced_modulus
        for k in range(d)
    ]

    return sorted(set(solutions) & set(valid_keys))


def recover_keys(plaintext: str, ciphertext: str) -> list[int]:
    if len(plaintext) != len(ciphertext):
        raise ValueError("Texts must have the same length")

    candidates = set(generate_valid_keys())

    for p, c in zip(plaintext, ciphertext):
        if p in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz":
            if c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz":
                return []

            candidates &= set(recover_key_from_pair(p, c))

        elif p != c:
            return []

        if not candidates:
            break

    return sorted(candidates)


if __name__ == "__main__":
    print("=" * 75)
    print("MULTIPLICATIVE CIPHER - KNOWN PLAINTEXT ATTACK")
    print("=" * 75)

    scenarios = [
        ("Unique key - invertible character", "B", "F"),
        ("Unique key - non-invertible character", "C", "K"),
        ("Ambiguous key - invariant character", "A", "A"),
        ("Ambiguous key - character N", "N", "N"),
        ("Multiple known characters", "BONJOUR", "FSNTSWH"),
        ("Inconsistent character pair", "A", "B"),
        ("Inconsistent known plaintext", "BB", "FD"),
    ]

    for title, plaintext, ciphertext in scenarios:
        start = perf_counter()
        keys = recover_keys(plaintext, ciphertext)
        elapsed = (perf_counter() - start) * 1000

        if len(keys) == 1:
            status = "UNIQUE KEY RECOVERED"
        elif len(keys) > 1:
            status = "MULTIPLE CANDIDATES"
        else:
            status = "NO VALID SOLUTION"

        print(f"\nScenario: {title}")
        print(f"Known plaintext: {plaintext}")
        print(f"Known ciphertext: {ciphertext}")
        print(f"Candidate keys: {keys}")
        print(f"Status: {status}")
        print(f"Execution time: {elapsed:.4f} ms")
        print("-" * 75)