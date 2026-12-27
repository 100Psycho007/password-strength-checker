"""Strength evaluator module.

Combines all analysis results (length, common‑password match, patterns, zxcvbn
guessability, character diversity) into a final strength level and an
educational 0–100 score.

The algorithm is deliberately simple and transparent:

1. **Length** – short passwords are Weak; 8‑11 is Needs improvement; 12+ gives
   more credit.
2. **Common password** – an exact match to the blocklist is an automatic
   negative (major downgrade).
3. **Predictable patterns** – sequential numbers/letters, repeated chars,
   keyboard walks also downgrade the score.
4. **zxcvbn guessability** – the zxcvbn library's guess count is used as a
   supporting signal (more guesses = higher score).
5. **Character diversity** – having upper, lower, digits, and special chars
   provides a small supporting boost.

The final output is a tuple of (strength_level: str, score: int, reasons:
List[str], suggestions: List[str]).
"""

from __future__ import annotations

from typing import List, Tuple

from analyzer.password_checker import check_length, analyze_chars, is_common, MIN_LENGTH
from analyzer.pattern_detector import detect_patterns
from analyzer.suggestions import get_suggestion, generate_secure_password


# ---------------------------------------------------------------------------
# Scoring constants
# ---------------------------------------------------------------------------

# Base score components
_BASE_SCORE_LENGTH = 30   # max for length alone
_BASE_SCORE_DIVERSITY = 15  # max for having all 4 character types
_BASE_SCORE_PATTERNS = 30   # max for absence of bad patterns
_BASE_SCORE_COMMON = 20     # max for not being a common password

# Penalties
_PENALTY_COMMON = 20        # automatic downgrade if password is common
_PENALTY_SEQUENCES = 15     # penalty for sequential patterns
_PENALTY_REPEATS = 10       # penalty for repeated characters
_PENALTY_KEYBOARD_WALK = 10 # penalty for keyboard walks

# Score floors/ceilings
_SCORE_WEAK_MAX = 30        # anything ≤30 is Weak
_SCORE_MEDIUM_MAX = 60      # anything ≤60 is Medium


def _score_length(length: int) -> int:
    """Return the length portion of the score (0‑30)."""
    if length <= 7:
        return 10   # very short
    elif length <= 11:
        return 20   # Needs improvement band
    elif length <= 14:
        return 25   # 12‑14 band
    else:
        return 30   # 15+ band


def _score_diversity(has_upper: bool, has_lower: bool, has_number: bool,
                     has_special: bool) -> int:
    """Return the diversity portion of the score (0‑15)."""
    types_present = sum([has_upper, has_lower, has_number, has_special])
    if types_present >= 4:
        return 15
    elif types_present >= 3:
        return 10
    elif types_present >= 2:
        return 5
    else:
        return 0


def _score_patterns(patterns: dict) -> int:
    """Return the patterns portion of the score (0‑30).

    Starts at 30 and subtracts penalties for detected issues.
    """
    score = _BASE_SCORE_PATTERNS
    if patterns.get("has_sequential_letters"):
        score -= _PENALTY_SEQUENCES
    if patterns.get("has_sequential_numbers"):
        score -= _PENALTY_SEQUENCES
    if patterns.get("has_repeated_chars"):
        score -= _PENALTY_REPEATS
    if patterns.get("has_keyboard_walk"):
        score -= _PENALTY_KEYBOARD_WALK
    if patterns.get("has_repeated_substring"):
        score -= 5
    return max(score, 0)


def _score_common(is_common_flag: bool) -> int:
    """Return the common‑password portion of the score (0‑20).

    If the password is common, the score is clipped to the Weak range.
    """
    if is_common_flag:
        return 0
    return _BASE_SCORE_COMMON


def evaluate(password: str) -> Tuple[str, int, List[str], List[str]]:
    """Evaluate *password* and return (strength_level, score, reasons, suggestions).

    The return tuple contains:

    - ``strength_level``: one of ``"Weak"``, ``"Medium"``, ``"Strong"``.
    - ``score``: an integer 0‑100 representing the educational score.
    - ``reasons``: a list of short strings explaining why the score is what
      it is.
    - ``suggestions``: a list of suggestion strings the user can act on.
    """
    if not password:
        return ("Weak", 0,
                ["Empty password entered"],
                ["Enter a password to get strength feedback"])

    # --- Length analysis ---
    length_info = check_length(password)
    length = length_info["length"]
    len_score = _score_length(length)

    # --- Character analysis ---
    char_info = analyze_chars(password)
    div_score = _score_diversity(
        char_info["has_uppercase"],
        char_info["has_lowercase"],
        char_info["has_number"],
        char_info["has_special"],
    )

    # --- Common password check ---
    common_flag = is_common(password)
    common_score = _score_common(common_flag)

    # --- Pattern detection ---
    patterns = detect_patterns(password)
    pat_score = _score_patterns(patterns)

    # --- zxcvbn guessability (supporting signal) ---
    try:
        import zxcvbn
        zxcvbn_result = zxcvbn.password_strength(password, [])
        # zxcvbn returns (strength, dict); strength is 0‑4
        zxcvbn_score = min(zxcvbn_result[0] * 25, 25)  # map 0‑4 → 0‑100, cap at 25
    except Exception:
        # If zxcvbn isn't available or fails, treat as neutral
        zxcvbn_score = 10

    # --- Compute total score ---
    total_score = len_score + div_score + common_score + pat_score + zxcvbn_score
    total_score = min(max(total_score, 0), 100)  # clamp to 0‑100

    # --- Determine strength level ---
    if common_flag:
        # Common password always at least Weak, often lower
        if total_score <= _SCORE_WEAK_MAX:
            level = "Weak"
        elif total_score <= _SCORE_MEDIUM_MAX:
            level = "Medium"
        else:
            level = "Strong"
    elif total_score <= _SCORE_WEAK_MAX:
        level = "Weak"
    elif total_score <= _SCORE_MEDIUM_MAX:
        level = "Medium"
    else:
        level = "Strong"

    # --- Gather reasons ---
    reasons: List[str] = []

    if length <= 7:
        reasons.append("very short")
    if common_flag:
        reasons.append("commonly used password")
    if patterns.get("has_sequential_letters"):
        reasons.append("predictable letter sequence")
    if patterns.get("has_sequential_numbers"):
        reasons.append("predictable number sequence")
    if patterns.get("has_repeated_chars"):
        reasons.append("repeated characters")
    if patterns.get("has_keyboard_walk"):
        reasons.append("keyboard pattern walk")
    if not char_info["has_uppercase"]:
        reasons.append("no uppercase letter")
    if not char_info["has_lowercase"]:
        reasons.append("no lowercase letter")
    if not char_info["has_number"]:
        reasons.append("no number")
    if not char_info["has_special"]:
        reasons.append("no special character")
    if not patterns.get("has_sequential_letters") and not patterns.get("has_sequential_numbers") and not patterns.get("has_repeated_chars") and not patterns.get("has_keyboard_walk"):
        reasons.append("no major predictable patterns")

    # --- Gather suggestions ---
    suggestions: List[str] = []

    if length <= 7:
        suggestions.append("use a longer password or passphrase")
    if common_flag:
        suggestions.append("avoid commonly used passwords")
    if patterns.get("has_sequential_letters"):
        suggestions.append("avoid sequential letters")
    if patterns.get("has_sequential_numbers"):
        suggestions.append("avoid sequential numbers")
    if patterns.get("has_repeated_chars"):
        suggestions.append("avoid repeated characters")
    if patterns.get("has_keyboard_walk"):
        suggestions.append("avoid keyboard pattern walks (e.g. qwerty)")
    if not char_info["has_uppercase"]:
        suggestions.append("add uppercase letters")
    if not char_info["has_lowercase"]:
        suggestions.append("add lowercase letters")
    if not char_info["has_number"]:
        suggestions.append("add numbers")
    if not char_info["has_special"]:
        suggestions.append("add special characters")
    if not any(patterns.get(k) for k in [
        "has_sequential_letters", "has_sequential_numbers",
        "has_repeated_chars", "has_keyboard_walk", "has_repeated_substring"
    ]):
        suggestions.append("choose a less predictable combination")

    # Deduplicate suggestions while preserving order
    seen = set()
    deduped = []
    for s in suggestions:
        if s not in seen:
            deduped.append(s)
            seen.add(s)

    return (level, total_score, reasons, deduped)
