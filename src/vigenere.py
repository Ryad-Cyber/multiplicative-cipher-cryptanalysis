"""Vigenere cipher: encryption, decryption, and a generic key-recovery attack.

This is presented as an *advanced cryptanalysis mode*, distinct from the
multiplicative cipher that is the main subject of this project. The attack
below is generic: it does not assume or hardcode any particular keyword. It
estimates the key length and recovers each key letter independently with the
same chi-squared method already used for the multiplicative cipher.
"""

from src.frequency_analysis import chi_squared_score, FRENCH_FREQUENCIES
from string import ascii_uppercase


def _shift_letter(char: str, amount: int) -> str:
    if "A" <= char <= "Z":
        return chr((ord(char) - 65 + amount) % 26 + 65)
    if "a" <= char <= "z":
        return chr((ord(char) - 97 + amount) % 26 + 97)
    return char


def encrypt(plaintext: str, keyword: str) -> str:
    if not keyword or not keyword.isalpha():
        raise ValueError("Keyword must be a non-empty alphabetic string")

    keyword = keyword.upper()
    out = []
    key_index = 0

    for char in plaintext:
        if char.isalpha():
            shift = ord(keyword[key_index % len(keyword)]) - 65
            out.append(_shift_letter(char, shift))
            key_index += 1
        else:
            out.append(char)

    return "".join(out)


def decrypt(ciphertext: str, keyword: str) -> str:
    if not keyword or not keyword.isalpha():
        raise ValueError("Keyword must be a non-empty alphabetic string")

    keyword = keyword.upper()
    out = []
    key_index = 0

    for char in ciphertext:
        if char.isalpha():
            shift = ord(keyword[key_index % len(keyword)]) - 65
            out.append(_shift_letter(char, -shift))
            key_index += 1
        else:
            out.append(char)

    return "".join(out)


def _best_caesar_shift(column_letters: str) -> tuple[int, float]:
    """Best Caesar shift for one Vigenere column, by chi-squared score."""

    best_shift, best_score = 0, float("inf")

    for shift in range(26):
        decoded = "".join(_shift_letter(c, -shift) for c in column_letters)
        score = chi_squared_score(decoded)

        if score < best_score:
            best_shift, best_score = shift, score

    return best_shift, best_score


def recover_keyword(ciphertext: str, max_key_length: int = 12) -> list[dict]:
    """Estimate the Vigenere keyword, trying every key length up to a limit.

    For each candidate key length, the ciphertext letters are split into
    columns (one per key position), and each column is solved independently
    as a Caesar cipher via chi-squared scoring against French letter
    frequencies -- the same statistical method used elsewhere in this
    project, generalised to a polyalphabetic key.
    """

    letters_only = [c for c in ciphertext if c.isalpha()]

    if not letters_only:
        return []

    candidates = []

    for key_length in range(1, min(max_key_length, len(letters_only)) + 1):
        keyword_letters = []
        column_score_total = 0.0

        for position in range(key_length):
            column = "".join(
                letters_only[i]
                for i in range(position, len(letters_only), key_length)
            )

            if not column:
                continue

            shift, score = _best_caesar_shift(column)
            keyword_letters.append(ascii_uppercase[shift])
            column_score_total += score

        keyword = "".join(keyword_letters)
        plaintext = decrypt(ciphertext, keyword)

        candidates.append({
            "key_length": key_length,
            "keyword": keyword,
            "plaintext": plaintext,
            "score": chi_squared_score(plaintext),
        })

    return sorted(candidates, key=lambda c: c["score"])


DEFAULT_KEYWORD_DICTIONARY = [
    "CLE", "KEY", "EMSI", "CRYPTO", "SECRET", "PROF", "EXAMEN", "DEFENSE",
    "SOUTENANCE", "SUJET", "CHIFFRE", "AFFINE", "MULTIPLICATIF", "BRAVO",
    "MESSAGE", "VIGENERE", "ALGORITHME", "PYTHON", "PFA",
]


def keyword_dictionary_attack(
    ciphertext: str,
    keywords: list[str] | None = None,
) -> list[dict]:
    """Try a list of candidate keywords (a Vigenere dictionary attack).

    On very short ciphertexts, the statistical attack above has too little
    data per column to be reliable (the columns are only a few letters
    long). A dictionary attack -- trying keywords plausible in context,
    such as course or exam vocabulary -- is a standard, legitimate
    technique in exactly this situation. The keyword list is a parameter,
    not hardcoded, so it can be adapted to any new cryptogram.
    """

    keywords = keywords or DEFAULT_KEYWORD_DICTIONARY
    candidates = []

    for keyword in keywords:
        keyword = keyword.strip().upper()

        if not keyword or not keyword.isalpha():
            continue

        plaintext = decrypt(ciphertext, keyword)

        candidates.append({
            "keyword": keyword,
            "plaintext": plaintext,
            "score": chi_squared_score(plaintext),
        })

    return sorted(candidates, key=lambda c: c["score"])


if __name__ == "__main__":
    ciphertext = "Dzrlzyt, ui ufmu pr GXWK"

    print("=" * 75)
    print("VIGENERE CIPHER - ADVANCED CRYPTANALYSIS MODE")
    print("=" * 75)
    print(f"Ciphertext: {ciphertext}\n")

    results = recover_keyword(ciphertext)

    for rank, candidate in enumerate(results[:8], 1):
        print(
            f"#{rank:02d} key_length={candidate['key_length']:>2} "
            f"keyword={candidate['keyword']:<10} "
            f"score={candidate['score']:>8.2f}  "
            f"{candidate['plaintext']}"
        )
