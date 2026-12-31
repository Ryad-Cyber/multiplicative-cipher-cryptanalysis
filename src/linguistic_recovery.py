import re
from math import gcd
from wordfreq import zipf_frequency


def linguistic_score(text, language):
    words = re.findall(r"[a-zA-Z]+", text.lower())

    if not words:
        return 0

    return sum(
        len(word) * zipf_frequency(word, language)
        for word in words
    ) / sum(map(len, words))


def linguistic_recovery(ciphertext):
    candidates = []

    for a in range(1, 26):

        if gcd(a, 26) != 1:
            continue

        inverse = pow(a, -1, 26)

        for b in range(26):
            plaintext = ""

            for char in ciphertext:

                if char.isascii() and char.isalpha():
                    base = 65 if char.isupper() else 97

                    value = ord(char) - base
                    decoded = inverse * (value - b) % 26

                    plaintext += chr(base + decoded)

                else:
                    plaintext += char

            french = linguistic_score(plaintext, "fr")
            english = linguistic_score(plaintext, "en")

            candidates.append({
                "key": a,
                "offset": b,
                "plaintext": plaintext,
                "language": "French" if french >= english else "English",
                "score": max(french, english)
            })

    return sorted(
        candidates,
        key=lambda x: x["score"],
        reverse=True
    )


if __name__ == "__main__":

    ciphertext = input("Enter ciphertext: ")
    results = linguistic_recovery(ciphertext)

    print("\nTOP 15 CANDIDATES")
    print("=" * 90)

    for rank, result in enumerate(results[:15], 1):
        print(
            f"{rank:02d} | "
            f"Key={result['key']:2d} | "
            f"Offset={result['offset']:2d} | "
            f"Language={result['language']:7s} | "
            f"Score={result['score']:.3f} | "
            f"{result['plaintext']}"
        )