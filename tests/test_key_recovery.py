import pytest

from src.cipher import encrypt
from src.modular import generate_valid_keys
from src.key_recovery import automatic_recovery


MESSAGE = (
    "LA CRYPTOGRAPHIE PERMET DE PROTEGER LES INFORMATIONS "
    "ET DE GARANTIR LA CONFIDENTIALITE DES COMMUNICATIONS. "
    "LA CRYPTANALYSE ETUDIE LES FAIBLESSES DES ALGORITHMES "
    "DE CHIFFREMENT POUR RETROUVER LES MESSAGES ORIGINAUX."
)


@pytest.mark.parametrize("key", generate_valid_keys())
def test_ciphertext_only_recovery(key):
    result = automatic_recovery(encrypt(MESSAGE, key))

    assert result["recovered_key"] == key
    assert result["plaintext"] == MESSAGE


@pytest.mark.parametrize("key", generate_valid_keys())
def test_known_plaintext_recovery(key):
    result = automatic_recovery(
        encrypt(MESSAGE, key),
        "LA CRYPTOGRAPHIE",
    )

    assert result["recovered_key"] == key
    assert result["candidate_count"] == 1


@pytest.mark.parametrize("key", generate_valid_keys())
def test_known_plaintext_with_offset(key):
    result = automatic_recovery(
        encrypt(MESSAGE, key),
        "CRYPTOGRAPHIE",
        offset=3,
    )

    assert result["recovered_key"] == key


def test_ambiguous_recovery():
    result = automatic_recovery("ANANA", "A")

    assert result["status"] == "AMBIGUOUS RESULT"
    assert result["candidate_count"] == 12
    assert result["recovered_key"] is None


def test_inconsistent_plaintext():
    result = automatic_recovery(encrypt(MESSAGE, 5), "ZZ")

    assert result["status"] == "NO VALID SOLUTION"
    assert result["recovered_key"] is None


def test_invalid_offset():
    with pytest.raises(ValueError):
        automatic_recovery("ABC", "HELLO", offset=10)


def test_empty_ciphertext():
    result = automatic_recovery("")

    assert result["status"] == "AMBIGUOUS RESULT"


def test_execution_time():
    result = automatic_recovery(encrypt(MESSAGE, 7))

    assert result["execution_time_ms"] >= 0


def test_combined_attack():
    result = automatic_recovery(
        encrypt("A " + MESSAGE, 17),
        "A",
    )

    assert result["recovered_key"] == 17
    assert result["candidate_count"] == 12
    assert "Frequency Analysis" in result["method"]