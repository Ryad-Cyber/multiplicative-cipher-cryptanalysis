from time import perf_counter

from src.cipher import decrypt
from src.modular import generate_valid_keys


def brute_force(ciphertext: str) -> list[dict]:
    candidates = []

    for key in generate_valid_keys():
        candidates.append({
            "key": key,
            "plaintext": decrypt(ciphertext, key),
        })

    return candidates


if __name__ == "__main__":
    ciphertext = "FSNTSWH DA KHQXRSEHAXJOU"

    print("=" * 75)
    print("MULTIPLICATIVE CIPHER - BRUTE FORCE ATTACK")
    print("=" * 75)

    print(f"Intercepted ciphertext: {ciphertext}")
    print("Secret key: UNKNOWN")
    print("Attack method: Exhaustive key search\n")

    start = perf_counter()
    candidates = brute_force(ciphertext)
    elapsed = perf_counter() - start

    print(f"{'Candidate':<12}{'Key':<8}Decrypted message")
    print("-" * 75)

    for index, candidate in enumerate(candidates, 1):
        print(
            f"{index:<12}"
            f"{candidate['key']:<8}"
            f"{candidate['plaintext']}"
        )

    print("\n" + "=" * 75)
    print(f"Keys tested: {len(candidates)}/12")
    print(f"Keyspace coverage: 100%")
    print(f"Execution time: {elapsed * 1000:.4f} ms")
    print("Attack status: COMPLETED")