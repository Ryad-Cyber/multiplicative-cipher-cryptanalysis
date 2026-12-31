import pytest

from src.vigenere import (
    encrypt,
    decrypt,
    recover_keyword,
    keyword_dictionary_attack,
)


def test_encrypt_decrypt_roundtrip():
    plaintext = "Bonjour, je suis en EMSI"
    ciphertext = encrypt(plaintext, "CLE")

    assert ciphertext == "Dzrlzyt, ui ufmu pr GXWK"
    assert decrypt(ciphertext, "CLE") == plaintext


def test_decrypt_is_inverse_of_encrypt():
    plaintext = "LA CRYPTANALYSE EST PASSIONNANTE"
    for keyword in ["CLE", "SECRET", "A", "ABCDEFG"]:
        ciphertext = encrypt(plaintext, keyword)
        assert decrypt(ciphertext, keyword) == plaintext


def test_non_letters_are_preserved():
    plaintext = "Hello, World! 123"
    ciphertext = encrypt(plaintext, "KEY")

    for p, c in zip(plaintext, ciphertext):
        if not p.isalpha():
            assert p == c


def test_case_is_preserved():
    ciphertext = encrypt("AbCdEf", "KEY")
    for original, encoded in zip("AbCdEf", ciphertext):
        assert original.isupper() == encoded.isupper()


def test_invalid_keyword_raises():
    with pytest.raises(ValueError):
        encrypt("TEXT", "")

    with pytest.raises(ValueError):
        encrypt("TEXT", "KEY123")


def test_keyword_dictionary_attack_finds_known_key():
    ciphertext = "Dzrlzyt, ui ufmu pr GXWK"
    results = keyword_dictionary_attack(ciphertext, ["CLE", "EMSI", "PROF"])

    assert results[0]["keyword"] == "CLE"
    assert results[0]["plaintext"] == "Bonjour, je suis en EMSI"


def test_recover_keyword_returns_ranked_candidates_on_longer_text():
    plaintext = (
        "LA CRYPTOGRAPHIE PERMET DE PROTEGER LES INFORMATIONS "
        "ET DE GARANTIR LA CONFIDENTIALITE DES COMMUNICATIONS "
        "ENTRE LES DIFFERENTS ACTEURS DU RESEAU INFORMATIQUE"
    )
    ciphertext = encrypt(plaintext, "CLE")

    results = recover_keyword(ciphertext, max_key_length=6)

    assert results
    assert results[0]["key_length"] == 3
