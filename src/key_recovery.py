from time import perf_counter

from src.cipher import encrypt, decrypt
from src.brute_force import brute_force
from src.known_plaintext import recover_keys
from src.frequency_analysis import chi_squared_score


def automatic_recovery(
    ciphertext: str,
    known_plaintext: str | None = None,
    offset: int = 0,
) -> dict:

    start = perf_counter()
    candidates = brute_force(ciphertext)
    method = "Brute Force + Frequency Analysis"

    if known_plaintext is not None:

        if offset < 0 or offset + len(known_plaintext) > len(ciphertext):
            raise ValueError("Invalid plaintext offset")

        known_ciphertext = ciphertext[
            offset:offset + len(known_plaintext)
        ]

        keys = recover_keys(known_plaintext, known_ciphertext)

        candidates = [
            candidate for candidate in candidates
            if candidate["key"] in keys
            and candidate["plaintext"][
                offset:offset + len(known_plaintext)
            ] == known_plaintext
        ]

        method = "Known Plaintext + Brute Force"

        if len(candidates) > 1:
            method += " + Frequency Analysis"

    for candidate in candidates:
        candidate["score"] = chi_squared_score(
            candidate["plaintext"]
        )

    candidates.sort(key=lambda candidate: candidate["score"])

    best = candidates[0] if candidates else None
    selected = None
    gap = None

    if not candidates:
        status = "NO VALID SOLUTION"

    elif len(candidates) == 1:
        status = "UNIQUE KEY RECOVERED"
        selected = best

    elif candidates[0]["score"] == candidates[1]["score"]:
        status = "AMBIGUOUS RESULT"

    else:
        status = "MOST PROBABLE KEY"
        selected = best
        gap = candidates[1]["score"] - best["score"]

    return {
        "method": method,
        "status": status,
        "recovered_key": selected["key"] if selected else None,
        "plaintext": selected["plaintext"] if selected else None,
        "score": selected["score"] if selected else None,
        "score_gap": gap,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "execution_time_ms": (perf_counter() - start) * 1000,
    }


if __name__ == "__main__":

    message = (
        "LA CRYPTOGRAPHIE PERMET DE PROTEGER LES INFORMATIONS "
        "ET DE GARANTIR LA CONFIDENTIALITE DES COMMUNICATIONS. "
        "LA CRYPTANALYSE ETUDIE LES FAIBLESSES DES ALGORITHMES "
        "DE CHIFFREMENT POUR RETROUVER LES MESSAGES ORIGINAUX."
    )

    scenarios = [
        ("Ciphertext only", message, 17, None),
        ("Known plaintext", message, 7, "LA CRYPTOGRAPHIE"),
        ("Combined attack", "A " + message, 23, "A"),
        ("Ambiguous plaintext", "ANANA", 11, "A"),
        ("Inconsistent plaintext", message, 5, "ZZ"),
    ]

    print("=" * 75)
    print("AUTOMATED MULTIPLICATIVE CIPHER CRYPTANALYSIS ENGINE")
    print("=" * 75)

    for title, plaintext, key, known in scenarios:

        ciphertext = encrypt(plaintext, key)
        result = automatic_recovery(ciphertext, known)

        print(f"\nScenario: {title}")
        print(f"Attack method: {result['method']}")
        print(f"Original key: {key}")
        print(f"Recovered key: {result['recovered_key']}")
        print(f"Remaining candidates: {result['candidate_count']}")
        print(f"Status: {result['status']}")
        print(f"Chi-square score: {result['score']}")
        print(f"Execution time: {result['execution_time_ms']:.4f} ms")

        if result["recovered_key"] is not None:
            success = result["recovered_key"] == key
            print(f"Key verification: {'PASS' if success else 'FAIL'}")

        print("-" * 75)