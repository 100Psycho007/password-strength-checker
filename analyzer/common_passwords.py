"""Common password detection utilities.

Loads a blocklist from ``data/common_passwords.txt`` and provides a function
to check whether a given password matches any entry. The check is case‑
insensitive and ignores surrounding whitespace, matching the specification.
"""

import os
from typing import Set

# Cache the set after first load for efficiency
_common_passwords: Set[str] | None = None


def _load_common_passwords() -> Set[str]:
    """Load the common passwords from the data file.

    Returns a set of normalized passwords (lower‑cased and stripped).
    """
    global _common_passwords
    if _common_passwords is None:
        data_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "common_passwords.txt")
        # Resolve to absolute path and read lines
        with open(data_path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        # Normalise: strip whitespace and lower case
        _common_passwords = {line.strip().lower() for line in lines if line.strip()}
    return _common_passwords


def is_common(password: str) -> bool:
    """Return ``True`` if *password* matches a common password.

    The comparison is performed on the normalized form of *password* (lower‑
    case, stripped). The original password is **never** stored.
    """
    if not password:
        return False
    common_set = _load_common_passwords()
    return password.strip().lower() in common_set
