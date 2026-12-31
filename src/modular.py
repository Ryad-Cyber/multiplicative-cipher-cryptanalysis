from math import gcd

MODULUS = 26


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Algorithme d'Euclide étendu : retourne (pgcd, x, y)."""
    if b == 0:
        return a, 1, 0

    g, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1

    return g, x, y


def modular_inverse(a: int, m: int = MODULUS) -> int:
    """Calcule l'inverse modulaire de a modulo m."""
    g, x, _ = extended_gcd(a % m, m)

    if g != 1:
        raise ValueError(f"{a} n'est pas inversible modulo {m}")

    return x % m


def is_valid_key(a: int, m: int = MODULUS) -> bool:
    """Vérifie si une clé est valide."""
    return 1 <= a < m and gcd(a, m) == 1


def generate_valid_keys(m: int = MODULUS) -> list[int]:
    """Génère toutes les clés inversibles modulo m."""
    return [a for a in range(1, m) if is_valid_key(a, m)]


if __name__ == "__main__":
    keys = generate_valid_keys()

    print("=" * 55)
    print("MULTIPLICATIVE CIPHER - MODULAR ARITHMETIC")
    print("=" * 55)
    print(f"Modulus: {MODULUS}")
    print(f"Valid keys: {keys}")
    print(f"Total valid keys: {len(keys)}")

    print("\nKey | GCD | Modular inverse | Verification")
    print("-" * 55)

    for key in keys:
        inverse = modular_inverse(key)
        verification = (key * inverse) % MODULUS

        print(
            f"{key:3} | {gcd(key, MODULUS):3} | "
            f"{inverse:15} | {verification:12}"
        )

    print("\nAll modular inverses successfully verified.")