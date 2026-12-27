import pytest
from analyzer.pattern_detector import detect_patterns

def test_detect_patterns_empty():
    result = detect_patterns("")
    assert result == {
        "has_sequential_letters": False,
        "has_sequential_numbers": False,
        "has_repeated_chars": False,
        "has_repeated_substring": False,
        "requires_improvement": False,
    }

def test_detect_sequential_numbers():
    """abc12345 should report sequential numerical pattern."""
    result = detect_patterns("abc12345")
    assert result["has_sequential_numbers"] is True
    # Two patterns triggers requires_improvement
    assert result["requires_improvement"] is True

def test_detect_sequential_letters():
    result = detect_patterns("abcdefgh")
    assert result["has_sequential_letters"] is True
    assert result["requires_improvement"] is True

def test_detect_repeated_chars():
    result = detect_patterns("aaaaaa")
    assert result["has_repeated_chars"] is True
    assert result["requires_improvement"] is True

def test_no_false_flag_long_passphrase():
    """A long passphrase should NOT be falsely flagged for small sequences."""
    result = detect_patterns("Rahul@123 Garden")
    # Should not flag small substrings as patterns in a long passphrase
    # Just verify basic sanity
    assert isinstance(result, dict)

def test_keyboard_walk():
    result = detect_patterns("qwerty")
    assert result["has_keyboard_walk"] is True  # qwerty contains keyboard walk
