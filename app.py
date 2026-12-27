from flask import Flask, render_template, request, jsonify
from config import Config
from analyzer.password_checker import check_length, analyze_chars, is_common, get_length_band
from analyzer.common_passwords import is_common as raw_is_common
from analyzer.pattern_detector import detect_patterns
from analyzer.strength_evaluator import evaluate
from analyzer.suggestions import get_suggestion, generate_secure_password
import uuid
import hashlib

app = Flask(__name__)
app.config.from_object(Config)

# In-memory "database" for history and settings (session-based, no password storage)
analysis_history = []
application_settings = {
    "theme": "light",
    "show_suggestions": True,
    "enable_password_generator": False,
}


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    """Optional backend endpoint that never logs or persists the password.

    Returns only the analysis results (no raw password).
    """
    password = request.form.get('password', '', type=str)

    # Perform analysis locally (same logic as frontend)
    length_info = check_length(password)
    char_info = analyze_chars(password)
    common_flag = is_common(password)
    patterns = detect_patterns(password)
    level, score, reasons, suggestions = evaluate(password)

    # Return results without ever including the raw password
    return jsonify({
        "strength_level": level,
        "score": score,
        "length": length_info["length"],
        "has_uppercase": char_info["has_uppercase"],
        "has_lowercase": char_info["has_lowercase"],
        "has_number": char_info["has_number"],
        "has_special_char": char_info["has_special"],
        "is_common": common_flag,
        "reasons": reasons,
        "suggestions": suggestions,
        # NOTE: password is intentionally NOT in the response
    })


@app.route('/history')
def history():
    """Return analysis history (anonymous, no password data)."""
    # In a real app, this would query SQLite. Here we return in-memory history.
    return jsonify({
        "history": [
            {
                "id": entry["id"],
                "session_id": entry["session_id"],
                "strength_level": entry["strength_level"],
                "score": entry["score"],
                "created_at": entry["created_at"],
                # No password stored - ever
            }
            for entry in analysis_history
        ]
    })


@app.route('/settings', methods=['GET', 'POST'])
def settings():
    """Application settings (theme, suggestions, generator)."""
    global application_settings

    if request.method == 'POST':
        data = request.form
        application_settings["theme"] = data.get('theme', application_settings["theme"])
        application_settings["show_suggestions"] = (
            data.get('show_suggestions') == 'on'
        )
        application_settings["enable_password_generator"] = (
            data.get('enable_password_generator') == 'on'
        )
        # Generate a random session ID for tracking
        session_id = str(uuid.uuid4())
        analysis_history.append({
            "id": len(analysis_history) + 1,
            "session_id": session_id,
            "strength_level": "Unknown",
            "score": 0,
            "created_at": __import__('datetime').datetime.now().isoformat(),
        })

        return jsonify({
            "status": "updated",
            "settings": application_settings,
        })

    return jsonify(application_settings)


if __name__ == '__main__':
    app.run(debug=True)
