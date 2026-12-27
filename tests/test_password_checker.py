import pytest
from analyzer.password_checker import check_length, get_length_band, analyze_chars, is_common, MIN_LENGTH, MAX_LENGTH
from analyzer.common_passwords import is_common as raw_is_common

# Test empty password
def test_empty_password():
    result = check_length("")
    assert result["length"] == 0
    assert result["min_len_fail"] is True
    assert result["too_long_fail"] is False

# Test short password
def test_short_password():
    pwd = "abc"
    result = check_length(pwd)
    assert result["length"] == len(pwd)
    assert result["min_len_fail"] is True

# Test minimum length boundary
def test_min_length_boundary():
    pwd = "a" * MIN_LENGTH
    result = check_length(pwd)
    assert result["min_len_fail"] is False

# Test max length boundary
def test_max_length_boundary():
    pwd = "a" * MAX_LENGTH
    result = check_length(pwd)
    assert result["too_long_fail"] is False

# Test over max length
def test_over_max_length():
    pwd = "a" * (MAX_LENGTH + 1)
    result = check_length(pwd)
    assert result["too_long_fail"] is True

# Test length band mapping
def test_length_band():
    assert get_length_band(5) == "Weak"
    assert get_length_band(10) == "Needs improvement"
    assert get_length_band(15) == "Evaluate further"

# Test character analysis
def test_analyze_chars():
    pwd = "Hello@123"
    result = analyze_chars(pwd)
    assert result == {
        "has_uppercase": True,
        "has_lowercase": True,
        "has_number": True,
        "has_special": True,
    }

# Test common password check
def test_is_common():
    assert is_common("123456") is True
    assert is_common("password") is True
    assert is_common("admin") is True
    assert is_common("Password123") is True  # case‑insensitive
    assert is_common("goodpassword") is False
    assert is_common(raw_is_common.__wrapped__("")) is False if hasattr(raw_is_common, '__wrapped__') else True
