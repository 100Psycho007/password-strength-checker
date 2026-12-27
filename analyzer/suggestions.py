"""Suggestions module.

Maps detected issues to actionable suggestions for the user.

Pattern categories and their corresponding suggestions are defined here so that
the JavaScript frontend can display the right advice without needing to re‑run
the analysis logic on the client side.
"""

from __future__ import annotations

from typing import Dict, List

# Mapping from pattern category keys to human‑readable suggestions.
_SUGGESTIONS_MAP: Dict[str, str] = {
    "too_short": "use a longer password or passphrase",
    "common": "avoid commonly used passwords",
    "sequence": "avoid sequential numbers or letters",
    "repeats": "avoid predictable repetitions",
    "low_guessability": "choose a longer, less predictable password",
    "personal_info": "avoid using personal information (names, birthdays)",
    "keyboard_walk": "avoid keyboard pattern walks (e.g. qwerty)",
}

# Optional: generate a random secure password using Python's secrets module
def generate_secure_password(length: int = 16) -> str:
    """Generate a cryptographically secure random password.

    Uses :mod:`secrets` module — the password is never logged or stored.
    """
    import secrets
    import string

    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))

# Build a reverse lookup for quick retrieval
def get_suggestion(key: str) -> str | None:
    """Return the suggestion text for *key*, or ``None`` if the key is unknown."""
    return _SUGGESTIONS_MAP.get(key)
