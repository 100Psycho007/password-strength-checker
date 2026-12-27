# Password Strength Checker

A beginner-friendly cybersecurity web application built with **Python, Flask, HTML, CSS, JavaScript, Bootstrap 5, and SQLite**. It evaluates password strength in real time, classifies passwords as **Weak**, **Medium**, or **Strong** on an educational **0–100** scale, and provides actionable improvement suggestions.

> **Disclaimer:** The 0–100 score is an educational estimate based on common heuristics and `zxcvbn` guessability analysis. It is **not** a guaranteed probability of resisting a real-world attack.

---

## Demo & Screenshots

Watch the walkthrough video: **[docs/demo.mp4](docs/demo.mp4)** (real-time typing, weak/medium/strong classification, History, About, Settings dark mode toggle, and password generator).

| Weak Common Password (`123456`) | Strong Passphrase (`River!Cloud7Garden`) |
| --- | --- |
| ![Weak password check](docs/demo-weak.png) | ![Strong passphrase check](docs/demo-strong.png) |

### Dark Mode & Security Awareness Dashboard
| Dark Mode & Generated Password | Security Awareness Dashboard |
| --- | --- |
| ![Dark mode with generated password](docs/demo-dark-mode.png) | ![Security Awareness Dashboard](docs/demo-dashboard.png) |

### Multi-Language Support (Hindi)
![Hindi multi-language UI](docs/demo-multilang.png)

---

## Features

- **Real-Time Client-Side Strength Meter:** Instant visual progress bar, badge (`Weak` / `Medium` / `Strong`), and 0–100 score as you type, without sending passwords to the server.
- **Breached Password Detection (HIBP k-anonymity):** Opt-in **Check Breach Database** button hashes the password locally with SHA-1 and sends only the first 5 hex characters to `api.pwnedpasswords.com`.
- **Configurable Password Policy Checker:** Live Pass/Fail compliance checks for **NIST (12+ chars)**, **Corporate (10+ chars, 3 types)**, and **High Security (16+ chars, all 4 types)** policies.
- **Security Awareness Dashboard (`/dashboard`):** Displays aggregate anonymous statistics (strength distribution, average length, common-match rate, and character-type usage).
- **Multi-Language Support:** Instant switching between **English (`EN`)**, **Hindi (`हि`)**, and **Spanish (`ES`)**, persisted in SQLite.
- **Dark / Light Mode:** Respects OS `prefers-color-scheme` by default, with a one-click header toggle persisted per session.
- **Show / Hide & Clear Controls:** Toggle password visibility and clear all previous results in one click.
- **Common Password Detection:** Normalized (case-insensitive, trimmed) blocklist matching against known weak passwords (`data/common_passwords.txt` and SHA-256 hashed seed entries in SQLite).
- **Predictable Pattern Detection:** Flags sequential letters/numbers (`abc`, `12345`), repeated characters (`aaaa`), repeated substrings (`ababab`), and keyboard walks (`qwerty`, `asdfgh`, `zxcvbn`).
- **Character & Length Analysis:** Checks total length, uppercase, lowercase, numbers, and special characters (including Unicode and spaces).
- **`zxcvbn` Guessability Support:** Used in the backend evaluation endpoint alongside length, pattern, and blocklist checks.
- **Actionable Suggestions:** Gives practical guidance aligned with OWASP and NIST principles (length and unpredictability over rigid symbol rules).
- **Random Password Generator:** Generates cryptographically secure random passwords locally (`crypto.getRandomValues` in the browser; `secrets` in Python).
- **Anonymous History & Settings (SQLite):** Stores non-sensitive analysis metadata (from optional `/analyze` requests) and per-session preferences (theme, language, suggestions toggle, generator toggle).

---

## Tech Stack

| Component | Technology |
| --- | --- |
| Backend | Python 3, Flask, Flask-SQLAlchemy |
| Password Analysis | Python Regex, `zxcvbn` |
| Frontend | HTML5, CSS3, JavaScript (ES6), Bootstrap 5 |
| Database | SQLite (`instance/database.db`) |
| Testing | `pytest` |

---

## Installation & Running

### 1. Clone the repository
```bash
git clone https://github.com/100Psycho007/password-strength-checker.git
cd password-strength-checker
```

### 2. Create and activate a virtual environment
**Windows:**
```bash
python -m venv venv
venv\Scripts\activate
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the application
```bash
flask run
```
Open your browser at `http://127.0.0.1:5000`.

### 5. Run tests
```bash
pytest -v
```

---

## Project Structure

```text
password-strength-checker/
├── app.py                     # Flask application and routes
├── config.py                  # App and SQLite configuration
├── requirements.txt           # Pinned dependencies
├── .gitignore                 # Ignored files and folders
├── analyzer/
│   ├── __init__.py
│   ├── password_checker.py    # Length and character-type checks
│   ├── common_passwords.py    # Normalized blocklist lookup
│   ├── pattern_detector.py    # Sequences, repeats, keyboard walks
│   ├── strength_evaluator.py  # Combined scoring & zxcvbn integration
│   └── suggestions.py         # Suggestion mapping & password generator
├── data/
│   └── common_passwords.txt   # Seed common-password blocklist
├── database/
│   ├── __init__.py
│   └── models.py              # SQLAlchemy models & seeding helper
├── static/
│   ├── css/
│   │   └── style.css          # Custom light/dark styling
│   └── js/
│       └── script.js          # Real-time local analysis & UI logic
├── templates/
│   ├── base.html              # Shared navbar, theme & footer layout
│   ├── index.html             # Main password checker page
│   ├── history.html           # Anonymous analysis history page
│   ├── settings.html          # Theme & feature preferences page
│   └── about.html             # Project & scoring overview page
└── tests/
    ├── __init__.py
    ├── test_app.py            # Route, privacy & DB schema tests
    ├── test_common_passwords.py
    ├── test_password_checker.py
    ├── test_patterns.py
    └── test_strength_evaluator.py
```

---

## Routes

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Main real-time Password Strength Checker UI |
| `GET` | `/about` | Project overview, scoring guide, and privacy principles |
| `POST` | `/analyze` | Optional backend evaluation endpoint (never logs/stores passwords) |
| `GET` | `/dashboard` | Security Awareness Dashboard (`?format=json` for JSON stats) |
| `GET` | `/history` | Anonymous metadata table (`?format=json` for JSON output) |
| `GET` / `POST` | `/settings` | View and update theme, suggestions, and generator preferences |
| `GET` | `/api/generate-password` | Optional random password generator endpoint (`secrets`) |

---

## How the Scoring Algorithm Works

Total educational score is clamped to **0–100**:

| Signal | Max Points | Notes |
| --- | --- | --- |
| Length | 30 | `<8`: 10, `8–11`: 20, `12–14`: 25, `15+`: 30 |
| Common-password check | 20 | Blocklist match gets `0` and is forced to **Weak** (score capped at `25`) |
| Pattern detection | 25 | Penalties for sequential letters/numbers, repeats, repeated substrings, and keyboard walks |
| Guessability (`zxcvbn` / diversity) | 15 | Supporting unpredictability signal |
| Character diversity | 10 | Supporting signal only (upper, lower, number, special) |

**Classification thresholds:**
- **Weak (`0–30`):** Short (`<8` chars), common blocklist match, or highly predictable.
- **Medium (`31–60`):** Moderate resistance with notable weaknesses remaining.
- **Strong (`61–100`):** Long, unpredictable, and absent from the blocklist.

---

## Database Schema (SQLite)

No `password` column exists anywhere in the database.

- **`common_passwords`:** `id`, `password_hash` (SHA-256), `category`, `risk_level`, `source`, `created_at`
- **`analysis_history`:** `id`, `session_id`, `password_length`, `has_uppercase`, `has_lowercase`, `has_number`, `has_special_char`, `is_common`, `strength_level`, `created_at`
- **`application_settings`:** `id`, `session_id`, `theme`, `show_suggestions`, `enable_password_generator`, `created_at`, `updated_at`

---

## Security & Privacy Rules

1. **Passwords are never stored or logged** — not in SQLite, logs, console output, `localStorage`, `sessionStorage`, or cookies.
2. **Real-time analysis runs in the browser** — typing in the checker triggers zero network requests.
3. **No raw passwords sent to external APIs.**
4. **No `password` column** in any database table.
5. **OWASP & NIST aligned guidance** — emphasizes length and blocklisting over mandatory composition rules.

---

## Test Coverage

Run `pytest -v` to execute all **33 automated tests**, covering:
- Empty password validation
- Common passwords (`123456`, `password`, `admin123`, `password123`, `welcome123`, `qwerty`) classified as **Weak**
- Short random, long predictable, long random, and long passphrase evaluation (`River!Cloud7Garden`)
- Length boundaries, character analysis, pattern detection, and Unicode/spaces handling
- Flask routes (`/`, `/about`, `/history`, `/settings`, `/analyze`, `/api/generate-password`)
- Database schema check confirming no `password` column exists
- Privacy check confirming `/analyze` never returns raw passwords and `POST /settings` creates no fake history rows

---

## Limitations

- The local blocklist is a small educational seed list (opt-in HIBP k-anonymity covers live breach lookups).
- Browser extension and native Android mobile app are out of scope for this web app.
