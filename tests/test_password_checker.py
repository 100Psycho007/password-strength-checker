import pytest
from analyzer.password_checker import check_length, get_length_band, MIN_LENGTH, MAX_LENGTH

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
@pytest.mark.parametrize(
    "length,band",
    [
        (1, "Weak"),
        (7, "Weak"),
        (8, "Needs improvement"),
        (11, "Needs improvement"),
        (12, "Evaluate further"),
        (15, "Evaluate further"),
    ],
)
def test_length_band(length, band):
    assert get_length_band(length) == band
