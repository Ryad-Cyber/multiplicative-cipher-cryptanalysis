from math import gcd
from string import ascii_lowercase, ascii_uppercase
from src.linguistic_recovery import linguistic_score


def recover(ciphertext):
    alphabets = [
        ascii_uppercase + ascii_lowercase,
        ascii_lowercase + ascii_uppercase,
        ascii_uppercase,
        ascii_uppercase[::-1],
        ascii_lowercase + ascii_uppercase + "0123456789",
        ascii_uppercase + ascii_lowercase + "0123456789",
        "".join(chr(i) for i in range(32, 127)),
    ]

    candidates = []

    for alphabet in alphabets:
        m = len(alphabet)

        for key in range(1, m):
            if gcd(key, m) != 1:
                continue

            inverse = pow(key, -1, m)

            for base in [0, 1]:
                plaintext = ""

                for char in ciphertext:
                    if char in alphabet:
                        index = alphabet.index(char)

                        decoded = (
                            inverse * (index + base) - base
                        ) % m

                        plaintext += alphabet[decoded]
                    else:
                        plaintext += char

                score = max(
                    linguistic_score(plaintext, "fr"),
                    linguistic_score(plaintext, "en")
                )

                candidates.append({
                    "key": key,
                    "modulus": m,
                    "base": base,
                    "alphabet": alphabet,
                    "plaintext": plaintext,
                    "score": score
                })

    return sorted(
        candidates,
        key=lambda x: x["score"],
        reverse=True
    )


if __name__ == "__main__":
    ciphertext = input("Enter ciphertext: ")

    results = recover(ciphertext)

    print(f"\nCandidates tested: {len(results)}")
    print("=" * 90)

    for rank, result in enumerate(results[:20], 1):
        print(
            f"{rank:02d} | "
            f"Key={result['key']:3d} | "
            f"Modulo={result['modulus']:3d} | "
            f"Base={result['base']} | "
            f"Score={result['score']:.3f} | "
            f"{result['plaintext']}"
        )
    