from collections import Counter
from string import ascii_uppercase
from time import perf_counter

from src.brute_force import brute_force
from src.cipher import encrypt


FRENCH_FREQUENCIES = {
    "A": 7.636,
    "B": 0.901,
    "C": 3.260,
    "D": 3.669,
    "E": 14.715,
    "F": 1.066,
    "G": 0.866,
    "H": 0.737,
    "I": 7.529,
    "J": 0.613,
    "K": 0.074,
    "L": 5.456,
    "M": 2.968,
    "N": 7.095,
    "O": 5.796,
    "P": 2.521,
    "Q": 1.362,
    "R": 6.693,
    "S": 7.948,
    "T": 7.244,
    "U": 6.311,
    "V": 1.838,
    "W": 0.049,
    "X": 0.427,
    "Y": 0.128,
    "Z": 0.326,
}


def letter_counts(text: str) -> Counter:
    return Counter(
        char.upper()
        for char in text
        if char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    )


def letter_frequencies(text: str) -> dict:
    counts = letter_counts(text)
    total = sum(counts.values())

    return {
        letter: counts[letter] / total * 100 if total else 0.0
        for letter in ascii_uppercase
    }


def chi_squared_score(text: str) -> float:
    counts = letter_counts(text)
    total = sum(counts.values())

    if total == 0:
        return float("inf")

    reference_total = sum(FRENCH_FREQUENCIES.values())
    score = 0.0

    for letter in ascii_uppercase:
        observed = counts[letter]
        expected = total * FRENCH_FREQUENCIES[letter] / reference_total

        score += (observed - expected) ** 2 / expected

    return score


def frequency_attack(ciphertext: str) -> list[dict]:
    candidates = brute_force(ciphertext)

    for candidate in candidates:
        candidate["score"] = chi_squared_score(candidate["plaintext"])

    return sorted(candidates, key=lambda item: item["score"])


if __name__ == "__main__":
    plaintext = (
        "LA CRYPTOGRAPHIE EST UNE DISCIPLINE SCIENTIFIQUE "
        "QUI PERMET DE PROTEGER LES INFORMATIONS ET LES "
        "COMMUNICATIONS. LA CRYPTANALYSE CONSISTE A ETUDIER "
        "LES METHODES DE CHIFFREMENT AFIN DE DECOUVRIR "
        "LEURS FAIBLESSES ET DE RETROUVER LES MESSAGES "
        "ORIGINAUX SANS CONNAITRE LA CLE SECRETE. "
        "LES METHODES STATISTIQUES PERMETTENT DE COMPARER "
        "LES FREQUENCES DES LETTRES AVEC CELLES DE LA "
        "LANGUE FRANCAISE."
    )

    secret_key = 17
    ciphertext = encrypt(plaintext, secret_key)

    print("=" * 75)
    print("MULTIPLICATIVE CIPHER - FREQUENCY ANALYSIS")
    print("=" * 75)
    print(f"Ciphertext: {ciphertext[:75]}...")
    print("Secret key: UNKNOWN")
    print("Language model: French")
    print("Statistical method: Chi-squared\n")

    start = perf_counter()
    candidates = frequency_attack(ciphertext)
    elapsed = (perf_counter() - start) * 1000

    print(f"{'Rank':<8}{'Key':<8}{'Chi-square score':<22}Status")
    print("-" * 75)

    for rank, candidate in enumerate(candidates, 1):
        status = "BEST CANDIDATE" if rank == 1 else ""

        print(
            f"{rank:<8}"
            f"{candidate['key']:<8}"
            f"{candidate['score']:<22.4f}"
            f"{status}"
        )

    best = candidates[0]

    print("\n" + "=" * 75)
    print(f"Recovered key: {best['key']}")
    print(f"Original key: {secret_key}")
    print(f"Execution time: {elapsed:.4f} ms")
    print(f"Key recovery: {'SUCCESS' if best['key'] == secret_key else 'FAIL'}")
    print("\nRecovered plaintext:")
    print(best["plaintext"])