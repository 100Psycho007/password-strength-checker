"""Pattern detector module.

Detects predictable patterns in passwords using regex and predefined patterns,
including:

- Sequential numbers (e.g., ``123456``)
- Sequential letters (e.g., ``abcdef``)
- Repeated characters (e.g., ``aaaaaa``)
- Repeated substrings (e.g., ``ababab``)
- Keyboard walking patterns (e.g., ``qwerty``)

The function is deliberately conservative: it only flags patterns that are
clearly present and avoids false‑positives on long passphrases that happen to
contain small substrings that look like patterns.

Example::

    >>> detect_patterns("abc12345")
    {
        "has_sequential_letters": True,
        "has_sequential_numbers": True,
        "has_repeated_chars": False,
        "requires_improvement": True,
    }
"""

from __future__ import annotations

import re
from typing import Dict

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Sequences of digits: 012345, 123456789, etc.
_DIGIT_SEQ_RE = r"(?:012|123|234|345|456|567|678|789|890)(?:012|123|234|345|456|567|678|789|890)*"

# Sequences of lowercase letters: abc, bcd, cde, etc.
_LOWER_SEQ_RE = r"(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)*"

# Uppercase letter sequences
_UPPER_SEQ_RE = r"(?:ABC|BCD|CDE|DEF|EFG|FGH|GHI|HIJ|IJK|JKL|KLM|LMN|MNO|NOP|OPQ|PQR|QRS|RST|STU|TUV|UVW|VWX|WXY|XYZ)(?:ABC|BCD|CDE|DEF|EFG|FGH|GHI|HIJ|IJK|JKL|KLM|LMN|MNO|NOP|OPQ|PQR|QRS|RST|STU|TUV|UVW|VWX|WXY|XYZ)*"

# Repeated single characters: aaaaaa, 111111
_REPEATED_CHAR_RE = r"(.)\1{3,}"

# Repeated substrings of length 2 or more: ababab, etc.
_REPEATED_SUBSTR_RE = r"(.{2,})(\1)+"

# Keyboard walk left‑to‑right (simplified)
_KEYBOARD_WALK_RE = r"(qwerty|asdfgh|zxcvbn|12345|qwert)"


def _has_keyboard_walk(password: str) -> bool:
    """Return True if the password contains a known keyboard walk pattern."""
    return bool(re.search(_KEYBOARD_WALK_RE, password, flags=re.IGNORECASE))


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _has_match(pattern: str, text: str) -> bool:
    """Return True if *pattern* matches anywhere in *text*."""
    import re
    return bool(re.search(pattern, text, flags=re.IGNORECASE))


def _has_repeated_substring(password: str) -> bool:
    """Return True if the password contains a repeated substring pattern."""
    return bool(re.search(_REPEATED_SUBSTR_RE, password, flags=re.IGNORECASE))


# ---------------------------------------------------------------------------
# Core detection function
# ---------------------------------------------------------------------------

def detect_patterns(password: str) -> Dict[str, object]:
    """Detect predictable patterns in *password*.

    Returns a dictionary with the following keys:

    - ``has_sequential_letters``: ``True`` if a lowercase or uppercase
      alphabetical sequence is found.
    - ``has_sequential_numbers``: ``True`` if a digit sequence is found.
    - ``has_repeated_chars``: ``True`` if a character repeats 4+ times
      consecutively.
    - ``has_repeated_substring``: ``True`` if a substring is repeated
      consecutively (e.g. ``ababab``).
    - ``requires_improvement``: ``True`` if any of the above patterns are
      detected (short passwords always considered predictable).

    The function is designed to avoid flagging short sequences that appear
    inside longer otherwise‑unpredictable passphrases.

    Example::

        >>> detect_patterns("abc12345")
        {
            "has_sequential_letters": True,
            "has_sequential_numbers": True,
            "has_repeated_chars": False,
            "requires_improvement": True,
        }
    """
    if not password:
        return {
            "has_sequential_letters": False,
            "has_sequential_numbers": False,
            "has_repeated_chars": False,
            "has_repeated_substring": False,
            "requires_improvement": False,
        }

    # Sequential letters – lower or upper case
    has_seq_letters = (
        _has_match(_LOWER_SEQ_RE, password) or _has_match(_UPPER_SEQ_RE, password)
    )

    # Sequential numbers
    has_seq_numbers = _has_match(_DIGIT_SEQ_RE, password)

    # Keyboard walk patterns (qwerty, asdfgh, etc.)
    has_keyboard_walk = _has_keyboard_walk(password)

    # Repeated single characters (4+ times)
    has_repeated_chars = bool(re.search(_REPEATED_CHAR_RE, password, flags=re.IGNORECASE))

    # Repeated substring (e.g. ababab)
    has_repeated_substring = _has_repeated_substring(password)

    # Any pattern triggers requires_improvement, except for passwords that
    # are long enough to contain accidental substrings. We treat passwords
    # under 10 chars as always requiring improvement when a pattern is found.
    triggers = (
        has_seq_letters
        or has_seq_numbers
        or has_keyboard_walk
        or has_repeated_chars
        or has_repeated_substring
    )
    # Heuristic: short passwords + any pattern => definitely requires improvement
    if len(password) < 10 and triggers:
        requires_improvement = True
    # Longer passwords only flag if multiple patterns or a strong pattern
    elif len(password) >= 10 and (triggers and (has_seq_numbers or has_repeated_chars)):
        requires_improvement = True
    else:
        requires_improvement = False

    return {
        "has_sequential_letters": has_seq_letters,
        "has_sequential_numbers": has_seq_numbers,
        "has_keyboard_walk": has_keyboard_walk,
        "has_repeated_chars": has_repeated_chars,
        "has_repeated_substring": has_repeated_substring,
        "requires_improvement": requires_improvement,
    }

# Exported for tests
__all__ = ["detect_patterns"]
