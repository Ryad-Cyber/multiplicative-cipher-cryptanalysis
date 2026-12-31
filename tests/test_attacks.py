import pytest

from src.cipher import encrypt
from src.modular import generate_valid_keys
from src.brute_force import brute_force
from src.known_plaintext import (
    recover_key_from_pair,
    recover_keys,
)


# BRUTE FORCE TESTS

def test_brute_force_candidate_count():
    assert len(brute_force("FSNTSWH")) == 12


def test_brute_force_keyspace():
    candidates = brute_force("FSNTSWH")
    assert [c["key"] for c in candidates] == generate_valid_keys()


@pytest.mark.parametrize("key", generate_valid_keys())
@pytest.mark.parametrize("message", [
    "BONJOUR",
    "LA CRYPTOGRAPHIE MULTIPLICATIVE",
    "LA SECURITE DES SYSTEMES INFORMATIQUES",
])
def test_brute_force_recovery(key, message):
    ciphertext = encrypt(message, key)
    candidates = brute_force(ciphertext)

    assert any(
        c["key"] == key and c["plaintext"] == message
        for c in candidates
    )


def test_brute_force_empty_message():
    candidates = brute_force("")
    assert len(candidates) == 12
    assert all(c["plaintext"] == "" for c in candidates)


def test_brute_force_known_ciphertext():
    candidates = brute_force("FSNTSWH")
    assert {"key": 5, "plaintext": "BONJOUR"} in candidates


# KNOWN PLAINTEXT TESTS

@pytest.mark.parametrize("key", generate_valid_keys())
def test_known_plaintext_recovery(key):
    plaintext = "BONJOUR LA CRYPTOGRAPHIE"
    ciphertext = encrypt(plaintext, key)

    assert recover_keys(plaintext, ciphertext) == [key]


@pytest.mark.parametrize("key", generate_valid_keys())
def test_invertible_character_recovery(key):
    assert recover_key_from_pair("B", encrypt("B", key)) == [key]


@pytest.mark.parametrize("key", generate_valid_keys())
def test_non_invertible_character_recovery(key):
    assert recover_key_from_pair("C", encrypt("C", key)) == [key]


def test_ambiguous_character_a():
    assert recover_key_from_pair("A", "A") == generate_valid_keys()


def test_ambiguous_character_n():
    assert recover_key_from_pair("N", "N") == generate_valid_keys()


def test_impossible_pair():
    assert recover_key_from_pair("A", "B") == []


def test_inconsistent_pairs():
    assert recover_keys("BB", "FD") == []


def test_invalid_length():
    with pytest.raises(ValueError):
        recover_keys("BONJOUR", "FSN")


def test_invalid_character():
    with pytest.raises(ValueError):
        recover_key_from_pair("1", "F")


def test_empty_known_plaintext():
    assert recover_keys("", "") == generate_valid_keys()


def test_special_characters():
    plaintext = "Bonjour, 2026!"
    ciphertext = encrypt(plaintext, 7)

    assert recover_keys(plaintext, ciphertext) == [7]


def test_inconsistent_special_characters():
    assert recover_keys("B!", "F?") == []