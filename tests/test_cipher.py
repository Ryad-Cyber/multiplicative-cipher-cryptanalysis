import pytest

from src.cipher import encrypt, decrypt
from src.modular import generate_valid_keys


@pytest.mark.parametrize("key", generate_valid_keys())
@pytest.mark.parametrize("message", [
    "BONJOUR",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "La cryptographie multiplicative",
    "Cybersecurity 2026!",
    "A",
    "",
])
def test_encryption_decryption(key, message):
    assert decrypt(encrypt(message, key), key) == message


def test_known_encryption():
    assert encrypt("BONJOUR", 5) == "FSNTSWH"


def test_known_decryption():
    assert decrypt("FSNTSWH", 5) == "BONJOUR"


def test_identity_key():
    assert encrypt("HELLO WORLD", 1) == "HELLO WORLD"


def test_special_characters():
    assert encrypt("123 !? éà", 5) == "123 !? éà"


@pytest.mark.parametrize("key", [0, 2, 4, 13, 26])
def test_invalid_encryption_key(key):
    with pytest.raises(ValueError):
        encrypt("HELLO", key)


@pytest.mark.parametrize("key", [0, 2, 4, 13, 26])
def test_invalid_decryption_key(key):
    with pytest.raises(ValueError):
        decrypt("HELLO", key)
