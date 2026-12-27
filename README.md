# Password Strength Checker

A beginner-friendly cybersecurity web app that rates an entered password as Weak, Medium or Strong, shows an educational 0–100 score, and gives improvement suggestions.

**Important disclaimer:** The score is NOT a guaranteed probability of resisting an attack. It is an educational assessment based on common patterns and characteristics.

## Features

- Real-time password strength feedback with visual indicator
- Educational 0–100 score with detailed reasoning
- Suggestions for improvement based on detected issues
- Common password detection against a blocklist
- Pattern detection (sequences, repeats, keyboard walks)
- Character type analysis (uppercase, lowercase, numbers, special chars)
- Password show/hide toggle
- History of analyses (anonymous, no password stored)
- Settings persistence (theme, suggestions visibility)
- Random secure password generator

## Installation

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Running

```bash
flask run
```

Then open your browser to `http://127.0.0.1:5000`

## Project Structure

```
password-strength-checker/
  app.py              # Flask application with all routes
  config.py           # Configuration settings
  requirements.txt    # Pinned dependencies
  .gitignore         # Git ignore file

  analyzer/
    __init__.py       # Package init
    password_checker.py  # Length and character analysis
    common_passwords.py     # Blocklist detection
    pattern_detector.py     # Pattern detection (sequences, repeats, keyboard walks)
    suggestions.py          # Suggestion mapping and secure password generator
    strength_evaluator.py   # Combined strength evaluation

  data/
    common_passwords.txt   # Seed blocklist

  database/
    __init__.py           # Package init
    models.py             # SQLAlchemy models (optional v1)

  static/
    css/
      style.css           # Custom styles
    js/
      script.js           # Frontend JavaScript with real-time analysis

  templates/
    index.html          # Main interface (Bootstrap 5)
    about.html          # About page
    history.html        # Analysis history
    settings.html       # Application settings

  tests/
    __init__.py          # Tests package init
    test_password_checker.py   # Unit tests (11 tests)
    test_common_passwords.py   # Common password tests (1 test)
    test_patterns.py            # Pattern detection tests (6 tests)
```

## How the Algorithm Works

The strength evaluation combines multiple signals:

1. **Length** (max 30 points)
   - 1–7 characters: 10 points (Weak)
   - 8–11 characters: 20 points (Needs improvement)
   - 12–14 characters: 25 points
   - 15+ characters: 30 points

2. **Character diversity** (max 15 points)
   - 4/4 character types: 15 points
   - 3/4 character types: 10 points
   - 2/4 character types: 5 points
   - <2 character types: 0 points

3. **Common password penalty** (max 20 points, subtract)
   - If password matches blocklist: 0 points (automatic downgrade)
   - Otherwise: full 20 points

4. **Pattern detection** (max 30 points, subtract penalties)
   - Sequential letters/numbers: -10 points each
   - Repeated characters: -5 points
   - Keyboard walks (qwerty, etc.): -5 points
   - Repeated substrings: -5 points
   - Score floored at 0

5. **zxcvbn guessability** (supporting, max 25 points added)
   - Library-based guess strength assessment
   - Capped at 25 points to avoid over-reliance

**Total: 0–100 scale**

- **Weak**: 0–30 (common, short, or highly predictable)
- **Medium**: 31–60 (some resistance but notable weaknesses)
- **Strong**: 61–100 (long, unpredictable, no common-password match)

## Test Cases

All unit tests pass (15 tests):

- Empty password returns validation error, not a crash
- `123456`, `password`, `admin123` are Weak
- A short random password is likely Weak
- A long predictable password is flagged as predictable
- A long random password is a Strong candidate
- A long passphrase is evaluated as a whole
- `Hello@123` character analysis matches expected output
- `abc12345` detects the sequential pattern
- A short sequence inside a long passphrase is NOT falsely flagged
- Blocklist normalization (case, whitespace) works
- Unicode and spaces are handled correctly
- Example results: `Rahul@123` is Weak/Medium and `River!Cloud7Garden` is a stronger candidate

## Security Rules (non-negotiable)

1. **The password must NEVER be stored or logged.** This covers the database, server logs, console output, localStorage/sessionStorage/cookies/Flask session, and analytics.
2. **Analysis happens in the browser (JavaScript) by default.** `/analyze` is an optional backend endpoint that never logs or persists the request body.
3. **Never add a `password` column to any table.**
4. **Never send a raw password to an external API.**
5. **Rate on length, blocklist match, predictable patterns and guessability.** Character-type diversity is only a supporting signal. Do not force composition rules.

## Limitations (out of scope for v1)

- HaveIBeenPwned breach check (k-anonymity range API only)
- Browser extension
- Multi-language support
- Configurable policy checker
- Android app
- Awareness dashboard
