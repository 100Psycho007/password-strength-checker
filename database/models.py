"""SQLAlchemy database models for the Password Strength Checker.

Security rule: NEVER add a password column to any table.
Only anonymous analysis metadata, application settings, and SHA-256 hashes of
known blocklist entries are stored.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CommonPassword(db.Model):
    """SHA-256 hashed entries from the known common-password blocklist."""

    __tablename__ = "common_passwords"

    id = db.Column(db.Integer, primary_key=True)
    password_hash = db.Column(db.String(64), nullable=False, unique=True, index=True)
    category = db.Column(db.String(50), nullable=False, default="Common")
    risk_level = db.Column(db.String(20), nullable=False, default="High")
    source = db.Column(db.String(255), nullable=False, default="local_seed_list")
    created_at = db.Column(db.DateTime, nullable=False, default=_utc_now)


class AnalysisHistory(db.Model):
    """Anonymous metadata of password analyses. Never stores passwords."""

    __tablename__ = "analysis_history"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(100), nullable=False, index=True)
    password_length = db.Column(db.Integer, nullable=False)
    has_uppercase = db.Column(db.Boolean, nullable=False, default=False)
    has_lowercase = db.Column(db.Boolean, nullable=False, default=False)
    has_number = db.Column(db.Boolean, nullable=False, default=False)
    has_special_char = db.Column(db.Boolean, nullable=False, default=False)
    is_common = db.Column(db.Boolean, nullable=False, default=False)
    strength_level = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=_utc_now)


class ApplicationSettings(db.Model):
    """Per-session application preferences."""

    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(100), nullable=False, unique=True, index=True)
    theme = db.Column(db.String(20), nullable=False, default="system")
    language = db.Column(db.String(10), nullable=False, default="en")
    show_suggestions = db.Column(db.Boolean, nullable=False, default=True)
    enable_password_generator = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_utc_now, onupdate=_utc_now)


def seed_common_passwords() -> int:
    """Seed the common_passwords table from data/common_passwords.txt.

    Stores only SHA-256 hashes of normalized entries. Returns number inserted.
    """
    data_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "data",
        "common_passwords.txt",
    )
    if not os.path.exists(data_path):
        return 0

    with open(data_path, "r", encoding="utf-8") as f:
        entries = {line.strip().lower() for line in f if line.strip()}

    inserted = 0
    for word in sorted(entries):
        digest = hashlib.sha256(word.encode("utf-8")).hexdigest()
        if not CommonPassword.query.filter_by(password_hash=digest).first():
            category = "Numeric" if word.isdigit() else "Common"
            db.session.add(
                CommonPassword(
                    password_hash=digest,
                    category=category,
                    risk_level="High",
                    source="data/common_passwords.txt",
                )
            )
            inserted += 1

    if inserted:
        db.session.commit()
    return inserted
