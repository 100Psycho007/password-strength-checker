import pytest
from analyzer.common_passwords import is_common

def test_is_common():
    assert is_common("123456") is True
    assert is_common("password") is True
    assert is_common("admin") is True
    assert is_common("Password123") is True  # case‑insensitive
    assert is_common("goodpassword") is False
