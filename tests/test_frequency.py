import pytest

from src.cipher import encrypt
from src.modular import generate_valid_keys
from src.frequency_analysis import (
    letter_counts,
    letter_frequencies,
    chi_squared_score,
    frequency_attack,
)


SAMPLE_TEXT = (
    "LA SECURITE DES SYSTEMES INFORMATIQUES EST ESSENTIELLE "
    "POUR PROTEGER LES DONNEES ET LES INFORMATIONS. "
    "LA CRYPTOGRAPHIE PERMET DE GARANTIR LA CONFIDENTIALITE "
    "DES COMMUNICATIONS ENTRE LES UTILISATEURS. "
    "LES TECHNIQUES DE CRYPTANALYSE PERMETTENT DE RECHERCHER "
    "LES FAIBLESSES DES ALGORITHMES DE CHIFFREMENT."
)


def test_letter_counts():
    assert letter_counts("AABBC!") == {
        "A": 2, "B": 2, "C": 1
    }


def test_frequency_sum():
    assert sum(letter_frequencies(SAMPLE_TEXT).values()) == pytest.approx(100)


def test_empty_frequency():
    assert sum(letter_frequencies("").values()) == 0


def test_empty_score():
    assert chi_squared_score("") == float("inf")


def test_positive_score():
    assert chi_squared_score(SAMPLE_TEXT) >= 0


def test_candidate_count():
    assert len(frequency_attack("BONJOUR")) == 12


def test_candidate_ranking():
    candidates = frequency_attack(SAMPLE_TEXT)
    scores = [candidate["score"] for candidate in candidates]

    assert scores == sorted(scores)


@pytest.mark.parametrize("key", generate_valid_keys())
def test_automatic_key_recovery(key):
    ciphertext = encrypt(SAMPLE_TEXT, key)
    candidates = frequency_attack(ciphertext)

    assert candidates[0]["key"] == key
    assert candidates[0]["plaintext"] == SAMPLE_TEXT