"""Strength evaluator module.

Combines all analysis signals (length, common-password match, predictable
patterns, zxcvbn guessability, and character diversity) into a final strength
level (Weak / Medium / Strong) and an educational 0–100 score.

Important disclaimer: The score is an educational indicator, not a guaranteed
probability of resisting an attack.
"""

from __future__ import annotations

from typing import List, Tuple

from analyzer.password_checker import check_length, analyze_chars, is_common
from analyzer.pattern_detector import detect_patterns


# Scoring weights (0–100 total)
_BASE_SCORE_PATTERNS = 25
_BASE_SCORE_COMMON = 20

# Penalties
_PENALTY_SEQUENCES = 12
_PENALTY_REPEATS = 8
_PENALTY_KEYBOARD_WALK = 10
_PENALTY_REPEATED_SUBSTR = 6

# Classification thresholds (aligned between backend and frontend)
SCORE_WEAK_MAX = 30
SCORE_MEDIUM_MAX = 60


def _score_length(length: int) -> int:
    """Return the length portion of the score (0–30)."""
    if length <= 7:
        return 10
    elif length <= 11:
        return 20
    elif length <= 14:
        return 25
    else:
        return 30


def _score_diversity(
    has_upper: bool,
    has_lower: bool,
    has_number: bool,
    has_special: bool,
) -> int:
    """Return the supporting character-diversity portion (0–10)."""
    types_present = sum([has_upper, has_lower, has_number, has_special])
    if types_present >= 4:
        return 10
    elif types_present == 3:
        return 7
    elif types_present == 2:
        return 4
    return 0


def _score_patterns(patterns: dict) -> int:
    """Return the pattern score (0–25), subtracting penalties for issues."""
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
        score -= _PENALTY_REPEATED_SUBSTR
    return max(score, 0)


def _score_common(is_common_flag: bool) -> int:
    """Return the common-password score (0–20)."""
    return 0 if is_common_flag else _BASE_SCORE_COMMON


def _score_zxcvbn(password: str) -> Tuple[int, int | None]:
    """Return (mapped_score_0_to_15, raw_zxcvbn_0_to_4_or_None)."""
    try:
        from zxcvbn import zxcvbn as zxcvbn_eval

        result = zxcvbn_eval(password)
        raw_score = int(result.get("score", 0))
        # Map 0–4 -> 0–15 as a supporting guessability signal
        mapped = {0: 0, 1: 4, 2: 8, 3: 12, 4: 15}.get(raw_score, 0)
        return mapped, raw_score
    except Exception:
        return 5, None


def evaluate(password: str) -> Tuple[str, int, List[str], List[str]]:
    """Evaluate *password* and return ``(strength_level, score, reasons, suggestions)``."""
    if not password:
        return (
            "Weak",
            0,
            ["Empty password entered"],
            ["Enter a password to get strength feedback."],
        )

    length_info = check_length(password)
    length = int(length_info["length"])
    len_score = _score_length(length)

    char_info = analyze_chars(password)
    div_score = _score_diversity(
        char_info["has_uppercase"],
        char_info["has_lowercase"],
        char_info["has_number"],
        char_info["has_special"],
    )

    common_flag = is_common(password)
    common_score = _score_common(common_flag)

    patterns = detect_patterns(password)
    pat_score = _score_patterns(patterns)

    zxcvbn_score, raw_zxcvbn = _score_zxcvbn(password)

    total_score = len_score + div_score + common_score + pat_score + zxcvbn_score
    total_score = min(max(total_score, 0), 100)

    any_pattern = any(
        patterns.get(k)
        for k in (
            "has_sequential_letters",
            "has_sequential_numbers",
            "has_repeated_chars",
            "has_repeated_substring",
            "has_keyboard_walk",
        )
    )

    # Hard security rule: common blocklist matches are always Weak
    if common_flag:
        total_score = min(total_score, 25)
        level = "Weak"
    elif length < 8:
        total_score = min(total_score, SCORE_WEAK_MAX)
        level = "Weak"
    elif any_pattern and length < 12:
        total_score = min(total_score, 58)
        level = "Weak" if total_score <= SCORE_WEAK_MAX else "Medium"
    elif total_score <= SCORE_WEAK_MAX:
        level = "Weak"
    elif total_score <= SCORE_MEDIUM_MAX:
        level = "Medium"
    else:
        level = "Strong"

    # Build clear, NIST-aligned reasons
    reasons: List[str] = []
    if length < 8:
        reasons.append("Very short password (under 8 characters)")
    elif length < 12:
        reasons.append("Moderate length (8–11 characters); longer is stronger")
    else:
        reasons.append(f"Good length ({length} characters)")

    if common_flag:
        reasons.append("Matches a commonly used password in the blocklist")
    if patterns.get("has_sequential_letters"):
        reasons.append("Contains a predictable letter sequence")
    if patterns.get("has_sequential_numbers"):
        reasons.append("Contains a predictable number sequence")
    if patterns.get("has_repeated_chars"):
        reasons.append("Contains repeated characters")
    if patterns.get("has_repeated_substring"):
        reasons.append("Contains a repeated substring pattern")
    if patterns.get("has_keyboard_walk"):
        reasons.append("Contains a keyboard walk pattern (e.g., qwerty)")

    if raw_zxcvbn is not None:
        if raw_zxcvbn <= 1:
            reasons.append("Low resistance to guessing")
        elif raw_zxcvbn == 2:
            reasons.append("Moderate resistance to guessing")
        else:
            reasons.append("Higher resistance to guessing")

    if not any(
        patterns.get(k)
        for k in (
            "has_sequential_letters",
            "has_sequential_numbers",
            "has_repeated_chars",
            "has_repeated_substring",
            "has_keyboard_walk",
        )
    ) and not common_flag:
        reasons.append("No major predictable patterns detected")

    # Build actionable suggestions
    suggestions: List[str] = []
    if common_flag:
        suggestions.append("Avoid commonly used passwords; choose something unique.")
    if length < 12:
        suggestions.append("Use a longer password or passphrase (12+ characters recommended).")
    if patterns.get("has_sequential_letters") or patterns.get("has_sequential_numbers"):
        suggestions.append("Avoid sequential letters or numbers (e.g., abc, 12345).")
    if patterns.get("has_repeated_chars") or patterns.get("has_repeated_substring"):
        suggestions.append("Avoid repeated characters or repeated patterns.")
    if patterns.get("has_keyboard_walk"):
        suggestions.append("Avoid keyboard walks such as qwerty or asdfgh.")
    if raw_zxcvbn is not None and raw_zxcvbn <= 2 and not common_flag:
        suggestions.append("Use a more unpredictable combination of unrelated words.")
    if not suggestions:
        suggestions.append("Strong candidate! Consider using a password manager to store it safely and avoid reusing it.")

    # Deduplicate preserving order
    deduped = list(dict.fromkeys(suggestions))
    return (level, total_score, reasons, deduped)
