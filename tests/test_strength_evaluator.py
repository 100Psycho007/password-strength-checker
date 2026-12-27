from analyzer.strength_evaluator import evaluate
from analyzer.suggestions import generate_secure_password, get_suggestion


def test_empty_password_returns_validation_message():
    level, score, reasons, suggestions = evaluate("")
    assert level == "Weak"
    assert score == 0
    assert any("empty" in r.lower() for r in reasons)
    assert len(suggestions) > 0


def test_common_passwords_are_weak():
    for pwd in ("123456", "password", "admin123", "password123", "welcome123", "qwerty"):
        level, score, reasons, _ = evaluate(pwd)
        assert level == "Weak", f"Expected Weak for {pwd}, got {level} ({score})"
        assert score <= 25
        assert any("common" in r.lower() for r in reasons)


def test_short_random_password_is_weak():
    level, score, _, _ = evaluate("X9!k#2")
    assert level == "Weak"
    assert score <= 30


def test_long_predictable_password_flagged():
    level, _, reasons, _ = evaluate("1234567890123456")
    assert any("sequence" in r.lower() for r in reasons)
    assert level != "Strong"


def test_long_random_password_is_strong():
    pwd = generate_secure_password(20)
    level, score, _, _ = evaluate(pwd)
    assert len(pwd) == 20
    assert level == "Strong"
    assert score > 60


def test_long_passphrase_is_strong():
    level, score, _, _ = evaluate("River!Cloud7Garden")
    assert level == "Strong"
    assert score > 60


def test_rahul_123_is_not_strong():
    level, score, reasons, _ = evaluate("Rahul@123")
    assert level in ("Weak", "Medium")
    assert score <= 58
    assert any("sequence" in r.lower() for r in reasons)


def test_unicode_and_spaces_handled_gracefully():
    level, score, _, _ = evaluate("Café Morning 2026! 🌟")
    assert level in ("Weak", "Medium", "Strong")
    assert 0 <= score <= 100


def test_suggestion_lookup():
    assert get_suggestion("too_short") is not None
    assert get_suggestion("unknown_key") is None
