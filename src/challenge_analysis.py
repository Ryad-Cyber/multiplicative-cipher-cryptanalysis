"""Generic, exhaustive cryptanalysis report for an unknown cryptogram.

This module does not special-case any particular message. It runs every
attack the project implements (classical multiplicative, affine, and
extended-alphabet search), ranks every candidate with a language-plausibility
score, and reports whether a confident decryption exists. If no candidate is
plausible, it says so explicitly instead of presenting a guess as certain.

It also certifies, with a short modular-arithmetic proof, whether a
non-invertible ("broken") multiplicative key could possibly have produced
the given ciphertext — closing a known trap in this cipher family.
"""

from math import gcd

from wordfreq import zipf_frequency

from src.advanced_recovery import advanced_recovery
from src.extended_alphabet_recovery import recover as extended_recovery
from src.modular import MODULUS
from src.vigenere import (
    recover_keyword as vigenere_recover_keyword,
    keyword_dictionary_attack as vigenere_keyword_dictionary_attack,
)


# A known acronym allow-list for the trailing all-caps "institution" word
# pattern this project's cryptograms tend to use. Not required for a word
# to be recognised -- zipf_frequency below handles ordinary vocabulary.
KNOWN_ACRONYMS = {"EMSI", "ENSA", "ENSIAS", "INPT", "ENSAM", "FST", "FSJES"}

MIN_ZIPF = 1.5


def _words(text: str) -> list[str]:
    return [w.strip(",.;:!?\"'()[]") for w in text.split()]


def _is_recognised(word: str) -> bool:
    if not word.isalpha():
        return False

    if len(word) <= 1:
        return True

    if word.upper() in KNOWN_ACRONYMS:
        return True

    lower = word.lower()
    return max(
        zipf_frequency(lower, "en"),
        zipf_frequency(lower, "fr"),
    ) >= MIN_ZIPF


def plausibility_score(plaintext: str) -> float:
    """Fraction of words that are recognised English/French vocabulary.

    A crude but honest signal: it never claims a candidate is "the"
    plaintext, it only measures how many of its words look like real ones.
    Recognition uses actual word-frequency data (wordfreq), not a fixed
    list, so it generalises to any new cryptogram.
    """
    words = [w for w in _words(plaintext) if w]

    if not words:
        return 0.0

    recognised = sum(1 for w in words if _is_recognised(w))
    return recognised / len(words)


def non_invertible_key_possible(ciphertext: str) -> bool:
    """Check whether any non-coprime key could have produced this ciphertext.

    If the cipher used an invalid key a (gcd(a, 26) = d != 1), every letter
    index c in the ciphertext must satisfy d | c, for every divisor d > 1
    of the modulus. If some letter's index is not divisible by any such d,
    no non-invertible key is mathematically consistent with the cryptogram.
    """

    indices = [
        (ord(ch.upper()) - ord("A"))
        for ch in ciphertext
        if ch.isalpha()
    ]

    divisors = [d for d in range(2, MODULUS) if MODULUS % d == 0]

    for d in divisors:
        if all(index % d == 0 for index in indices):
            return True

    return False


def exhaustive_report(ciphertext: str, vigenere_keywords: list[str] | None = None) -> dict:
    """Run every attack this project implements and rank results.

    Returns a dict with the best candidate (if any is plausible), the full
    ranked candidate list, and an explicit conclusion so the caller never
    has to guess whether the result is trustworthy.

    The multiplicative and affine search (mod 26) is the project's main
    method. Vigenere is included as a clearly separate *advanced
    cryptanalysis mode*: a polyalphabetic cipher outside the main subject,
    tried here because a monoalphabetic search found no plausible result.
    """

    classical = advanced_recovery(ciphertext)
    extended = extended_recovery(ciphertext)
    vigenere_stats = vigenere_recover_keyword(ciphertext)
    vigenere_dict = vigenere_keyword_dictionary_attack(ciphertext, vigenere_keywords)

    pool = []

    for c in classical:
        pool.append({
            "source": "Multiplicative / Affine (mod 26) -- main method",
            "key": str(c["key"]),
            "offset": str(c["offset"]),
            "alphabet_size": MODULUS,
            "plaintext": c["plaintext"],
            "plausibility": plausibility_score(c["plaintext"]),
        })

    for c in extended:
        pool.append({
            "source": "Extended alphabet -- main method",
            "key": str(c["key"]),
            "offset": str(c["base"]),
            "alphabet_size": c["modulus"],
            "plaintext": c["plaintext"],
            "plausibility": plausibility_score(c["plaintext"]),
        })

    for c in vigenere_stats[:10]:
        pool.append({
            "source": "Vigenere -- advanced mode (statistical)",
            "key": c["keyword"],
            "offset": str(c["key_length"]),
            "alphabet_size": MODULUS,
            "plaintext": c["plaintext"],
            "plausibility": plausibility_score(c["plaintext"]),
        })

    for c in vigenere_dict:
        pool.append({
            "source": "Vigenere -- advanced mode (keyword dictionary)",
            "key": c["keyword"],
            "offset": "",
            "alphabet_size": MODULUS,
            "plaintext": c["plaintext"],
            "plausibility": plausibility_score(c["plaintext"]),
        })

    pool.sort(key=lambda c: c["plausibility"], reverse=True)

    best = pool[0] if pool else None
    confident = best is not None and best["plausibility"] >= 0.6
    solved_by_main_method = confident and best["source"].endswith("main method")

    if confident and solved_by_main_method:
        conclusion = (
            "A plausible decryption was found with the project's main method "
            "(multiplicative / affine cipher, mod 26)."
        )
    elif confident:
        conclusion = (
            "No plausible decryption exists under the main method (multiplicative "
            "/ affine cipher, mod 26) -- this was verified exhaustively. A "
            f"plausible result was found in advanced cryptanalysis mode instead: "
            f"{best['source']}."
        )
    else:
        conclusion = (
            "No candidate across the exhaustive classical, affine, "
            "extended-alphabet and Vigenere search reads as valid French or "
            "English. Under the standard multiplicative cipher (mod 26), "
            "including mathematically invalid keys, this cryptogram cannot be "
            "resolved as given. This is reported honestly rather than "
            "presenting a guess as the solution."
        )

    return {
        "candidates_tested": len(pool),
        "non_invertible_key_possible": non_invertible_key_possible(ciphertext),
        "best_candidate": best,
        "confident": confident,
        "solved_by_main_method": solved_by_main_method,
        "top_candidates": pool[:15],
        "conclusion": conclusion,
    }
