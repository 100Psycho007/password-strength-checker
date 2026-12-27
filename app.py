from __future__ import annotations

import os
import uuid

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from sqlalchemy import inspect, text

from analyzer.password_checker import analyze_chars, check_length, is_common
from analyzer.pattern_detector import detect_patterns
from analyzer.strength_evaluator import evaluate
from analyzer.suggestions import generate_secure_password
from config import Config
from database.models import (
    AnalysisHistory,
    ApplicationSettings,
    db,
    seed_common_passwords,
)


def create_app(test_config: dict | None = None) -> Flask:
    application = Flask(__name__)
    application.config.from_object(Config)
    if test_config:
        application.config.update(test_config)

    db.init_app(application)

    with application.app_context():
        db.create_all()
        # Safe lightweight migration if existing DB predates the language column
        inspector = inspect(db.engine)
        cols = {c["name"] for c in inspector.get_columns("application_settings")}
        if "language" not in cols:
            db.session.execute(
                text(
                    "ALTER TABLE application_settings "
                    "ADD COLUMN language VARCHAR(10) NOT NULL DEFAULT 'en'"
                )
            )
            db.session.commit()
        seed_common_passwords()

    def get_session_id() -> str:
        """Return an anonymous UUID stored in the session cookie (never password data)."""
        sid = session.get("anon_session_id")
        if not sid:
            sid = str(uuid.uuid4())
            session["anon_session_id"] = sid
        return sid

    def get_or_create_settings() -> ApplicationSettings:
        sid = get_session_id()
        settings = ApplicationSettings.query.filter_by(session_id=sid).first()
        if not settings:
            settings = ApplicationSettings(
                session_id=sid,
                theme="system",
                language="en",
                show_suggestions=True,
                enable_password_generator=True,
            )
            db.session.add(settings)
            db.session.commit()
        return settings

    @application.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "connect-src 'self' https://api.pwnedpasswords.com; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none';",
        )
        return response

    @application.context_processor
    def inject_settings():
        return {"user_settings": get_or_create_settings()}

    @application.route("/")
    def index():
        return render_template("index.html")

    @application.route("/about")
    def about():
        return render_template("about.html")

    @application.route("/dashboard")
    def dashboard():
        """Security Awareness Dashboard displaying aggregate anonymous stats."""
        records = AnalysisHistory.query.all()
        total = len(records)

        weak_count = sum(1 for r in records if r.strength_level == "Weak")
        medium_count = sum(1 for r in records if r.strength_level == "Medium")
        strong_count = sum(1 for r in records if r.strength_level == "Strong")
        common_count = sum(1 for r in records if r.is_common)

        avg_length = round(sum(r.password_length for r in records) / total, 1) if total else 0
        pct = lambda n: round((n / total) * 100) if total else 0

        stats = {
            "total": total,
            "avg_length": avg_length,
            "weak_count": weak_count,
            "medium_count": medium_count,
            "strong_count": strong_count,
            "weak_pct": pct(weak_count),
            "medium_pct": pct(medium_count),
            "strong_pct": pct(strong_count),
            "common_count": common_count,
            "common_pct": pct(common_count),
            "upper_pct": pct(sum(1 for r in records if r.has_uppercase)),
            "lower_pct": pct(sum(1 for r in records if r.has_lowercase)),
            "number_pct": pct(sum(1 for r in records if r.has_number)),
            "special_pct": pct(sum(1 for r in records if r.has_special_char)),
        }

        if request.args.get("format") == "json":
            return jsonify(stats)

        return render_template("dashboard.html", stats=stats)

    @application.route("/analyze", methods=["POST"])
    def analyze():
        """Optional backend endpoint that never logs or persists the raw password.

        Stores only anonymous analysis metadata (length, boolean flags, strength level).
        """
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            password = str(payload.get("password", ""))
        else:
            password = request.form.get("password", "", type=str)

        if not password:
            return (
                jsonify(
                    {
                        "error": "Please enter a password.",
                        "strength_level": "Weak",
                        "score": 0,
                        "length": 0,
                        "reasons": ["Empty password entered"],
                        "suggestions": ["Enter a password to get strength feedback."],
                    }
                ),
                400,
            )

        if len(password) > 1024:
            return (
                jsonify(
                    {
                        "error": "Password exceeds maximum supported length (1024 characters).",
                        "strength_level": "Weak",
                        "score": 0,
                        "length": len(password),
                        "reasons": ["Input too long to evaluate safely"],
                        "suggestions": ["Enter a password of 1024 characters or fewer."],
                    }
                ),
                400,
            )

        length_info = check_length(password)
        char_info = analyze_chars(password)
        common_flag = is_common(password)
        patterns = detect_patterns(password)
        level, score, reasons, suggestions = evaluate(password)

        # Save only anonymous metadata — NEVER store the raw password
        entry = AnalysisHistory(
            session_id=get_session_id(),
            password_length=int(length_info["length"]),
            has_uppercase=bool(char_info["has_uppercase"]),
            has_lowercase=bool(char_info["has_lowercase"]),
            has_number=bool(char_info["has_number"]),
            has_special_char=bool(char_info["has_special"]),
            is_common=bool(common_flag),
            strength_level=level,
        )
        db.session.add(entry)
        db.session.commit()

        return jsonify(
            {
                "strength_level": level,
                "score": score,
                "length": length_info["length"],
                "has_uppercase": char_info["has_uppercase"],
                "has_lowercase": char_info["has_lowercase"],
                "has_number": char_info["has_number"],
                "has_special_char": char_info["has_special"],
                "is_common": common_flag,
                "patterns": patterns,
                "reasons": reasons,
                "suggestions": suggestions,
            }
        )

    @application.route("/history/record", methods=["POST"])
    def record_history():
        """Record anonymous metadata only (NO password accepted or stored)."""
        data = request.get_json(silent=True) or {}
        if "password" in data:
            return jsonify({"error": "Do not send raw passwords to this endpoint."}), 400

        level = str(data.get("strength_level", "Weak"))
        if level not in ("Weak", "Medium", "Strong"):
            level = "Weak"

        try:
            pwd_len = max(0, min(int(data.get("password_length", 0)), 10000))
        except (TypeError, ValueError):
            pwd_len = 0

        entry = AnalysisHistory(
            session_id=get_session_id(),
            password_length=pwd_len,
            has_uppercase=bool(data.get("has_uppercase", False)),
            has_lowercase=bool(data.get("has_lowercase", False)),
            has_number=bool(data.get("has_number", False)),
            has_special_char=bool(data.get("has_special_char", False)),
            is_common=bool(data.get("is_common", False)),
            strength_level=level,
        )
        db.session.add(entry)
        db.session.commit()
        return jsonify({"status": "recorded", "id": entry.id}), 201

    @application.route("/history")
    def history():
        """Display anonymous analysis metadata (no passwords ever stored)."""
        sid = get_session_id()
        records = (
            AnalysisHistory.query.filter_by(session_id=sid)
            .order_by(AnalysisHistory.created_at.desc())
            .limit(50)
            .all()
        )

        if request.args.get("format") == "json" or (
            request.accept_mimetypes.best == "application/json"
            and not request.accept_mimetypes.accept_html
        ):
            return jsonify(
                {
                    "history": [
                        {
                            "id": r.id,
                            "password_length": r.password_length,
                            "has_uppercase": r.has_uppercase,
                            "has_lowercase": r.has_lowercase,
                            "has_number": r.has_number,
                            "has_special_char": r.has_special_char,
                            "is_common": r.is_common,
                            "strength_level": r.strength_level,
                            "created_at": r.created_at.isoformat(),
                        }
                        for r in records
                    ]
                }
            )

        return render_template("history.html", records=records)

    @application.route("/settings", methods=["GET", "POST"])
    def settings():
        """Display and update application settings (theme, suggestions, generator)."""
        current = get_or_create_settings()

        if request.method == "POST":
            if request.is_json:
                data = request.get_json(silent=True) or {}
                theme = data.get("theme", current.theme)
                language = data.get("language", current.language)
                current.show_suggestions = bool(data.get("show_suggestions", True))
                current.enable_password_generator = bool(
                    data.get("enable_password_generator", True)
                )
            else:
                theme = request.form.get("theme", current.theme)
                language = request.form.get("language", current.language)
                current.show_suggestions = request.form.get("show_suggestions") == "on"
                current.enable_password_generator = (
                    request.form.get("enable_password_generator") == "on"
                )

            current.theme = theme if theme in ("light", "dark", "system") else "system"
            current.language = language if language in ("en", "hi", "es") else "en"
            db.session.commit()

            if request.is_json or (
                request.accept_mimetypes.best == "application/json"
                and not request.accept_mimetypes.accept_html
            ):
                return jsonify(
                    {
                        "status": "updated",
                        "settings": {
                            "theme": current.theme,
                            "language": current.language,
                            "show_suggestions": current.show_suggestions,
                            "enable_password_generator": current.enable_password_generator,
                        },
                    }
                )

            flash("Settings saved successfully.", "success")
            return redirect(url_for("settings"))

        if request.args.get("format") == "json":
            return jsonify(
                {
                    "theme": current.theme,
                    "language": current.language,
                    "show_suggestions": current.show_suggestions,
                    "enable_password_generator": current.enable_password_generator,
                }
            )

        return render_template("settings.html", settings=current)

    @application.route("/api/generate-password")
    def api_generate_password():
        """Generate a random secure password without logging or storing it."""
        length = request.args.get("length", default=16, type=int)
        length = max(12, min(length, 64))
        return jsonify({"password": generate_secure_password(length)})

    return application


app = create_app()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
