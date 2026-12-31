import pytest

from src.modular import (
    extended_gcd,
    modular_inverse,
    is_valid_key,
    generate_valid_keys,
)


@pytest.mark.parametrize("a,b", [(5, 26), (7, 26), (13, 26), (12, 8)])
def test_extended_gcd(a, b):
    from math import gcd

    g, x, y = extended_gcd(a, b)

    assert g == gcd(a, b)
    assert a * x + b * y == g


def test_valid_keys():
    assert generate_valid_keys() == [
        1, 3, 5, 7, 9, 11,
        15, 17, 19, 21, 23, 25
    ]


@pytest.mark.parametrize("key", generate_valid_keys())
def test_modular_inverse(key):
    inverse = modular_inverse(key)
    assert (key * inverse) % 26 == 1


@pytest.mark.parametrize("key", [0, 2, 4, 6, 13, 26])
def test_invalid_keys(key):
    assert not is_valid_key(key)


@pytest.mark.parametrize("key", [2, 4, 13])
def test_invalid_inverse(key):
    with pytest.raises(ValueError):
        modular_inverse(key)