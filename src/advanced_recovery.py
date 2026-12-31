from math import gcd

from src.frequency_analysis import chi_squared_score


def advanced_recovery(ciphertext):

    candidates = []

    for a in range(1, 26):

        if gcd(a, 26) != 1:
            continue

        inverse = pow(a, -1, 26)

        for b in range(26):

            plaintext = ""

            for char in ciphertext:

                if "A" <= char <= "Z":
                    value = ord(char) - ord("A")
                    decoded = (inverse * (value - b)) % 26
                    plaintext += chr(decoded + ord("A"))

                elif "a" <= char <= "z":
                    value = ord(char) - ord("a")
                    decoded = (inverse * (value - b)) % 26
                    plaintext += chr(decoded + ord("a"))

                else:
                    plaintext += char

            if b == 0:
                method = "Multiplicative A=0"

            elif b == (a - 1) % 26:
                method = "Multiplicative A=1"

            else:
                method = "Affine"

            candidates.append({
                "key": a,
                "offset": b,
                "method": method,
                "plaintext": plaintext,
                "score": chi_squared_score(plaintext),
            })

    return sorted(candidates, key=lambda x: x["score"])


if __name__ == "__main__":

    ciphertext = "Dzrlzyt, ui ufmu pr GXWK"

    results = advanced_recovery(ciphertext)

    print("Ciphertext:", ciphertext)
    print("Candidates tested:", len(results))
    print("=" * 90)

    for rank, candidate in enumerate(results, 1):

        print(
            f"{rank:03d} | "
            f"a={candidate['key']:2d} | "
            f"b={candidate['offset']:2d} | "
            f"Score={candidate['score']:9.2f} | "
            f"{candidate['plaintext']}"
        )