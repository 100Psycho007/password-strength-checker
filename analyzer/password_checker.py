"""Password strength checker utilities.

This module implements the core logic for analyzing a password string. The
functions are intentionally small and testable so that they can be used both
in the Flask backend and in the JavaScript frontend.

The API is designed for incremental development – each function handles a
single aspect of the analysis and returns a dictionary that can be merged
with other results.
"""

from __future__ import annotations

from typing import Dict

# Constants for length thresholds
MIN_LENGTH = 8
MAX_LENGTH = 64  # arbitrary sensible upper bound


def check_length(password: str) -> Dict[str, object]:
    """Return length analysis for *password*.

    The function returns a dictionary with the following keys:

    - ``length``: int, length of the password.
    - ``min_len_fail``: bool, ``True`` if the password is shorter than
      :data:`MIN_LENGTH`.
    - ``too_long_fail``: bool, ``True`` if the password exceeds
      :data:`MAX_LENGTH`.

    The function does *not* raise for empty strings; callers can decide how
    to handle that case.
    """
    length = len(password)
    return {
        "length": length,
        "min_len_fail": length < MIN_LENGTH,
        "too_long_fail": length > MAX_LENGTH,
    }

def get_length_band(length: int) -> str:
    """Return the length band description."""
    if 1 <= length <= 7:
        return "Weak"
    elif 8 <= length <= 11:
        return "Needs improvement"
    elif length >= 12:
        return "Evaluate further"
    return "Weak"


def analyze_chars(password: str) -> Dict[str, bool]:
    """Return character type analysis for *password*.

    For `password` ``Hello@123`` the result is::

        {
            "has_uppercase": True,
            "has_lowercase": True,
            "has_number": True,
            "has_special": True,
        }
    """
    return {
        "has_uppercase": any(c.isupper() for c in password),
        "has_lowercase": any(c.islower() for c in password),
        "has_number": any(c.isdigit() for c in password),
        "has_special": any(not c.isalnum() for c in password),
    }


def is_common(password: str) -> bool:
    """Return ``True`` if *password* is a common password.

    Uses the :func:`analyzer.common_passwords.is_common` check.
    """
    from analyzer.common_passwords import is_common as _is_common
    return _is_common(password)


__all__ = ["check_length", "get_length_band", "analyze_chars", "is_common", "MIN_LENGTH", "MAX_LENGTH"]
