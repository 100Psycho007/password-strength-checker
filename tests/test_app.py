import pytest
from sqlalchemy import inspect

from app import create_app
from database.models import db, CommonPassword, AnalysisHistory, ApplicationSettings


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test.db"
    test_app = create_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}",
            "SECRET_KEY": "test-secret-key",
        }
    )
    with test_app.app_context():
        yield test_app.test_client()
        db.session.remove()


def test_pages_render(client):
    for route in ("/", "/about", "/history", "/settings"):
        resp = client.get(route)
        assert resp.status_code == 200, f"{route} returned {resp.status_code}"


def test_analyze_endpoint_never_returns_raw_password(client):
    secret = "MyVerySecretPassphrase!42"
    resp = client.post("/analyze", json={"password": secret})
    assert resp.status_code == 200
    data = resp.get_json()
    assert secret not in str(data)
    assert data["strength_level"] == "Strong"
    assert "password" not in data

    # Verify anonymous metadata recorded without password column
    entry = AnalysisHistory.query.first()
    assert entry is not None
    assert entry.password_length == len(secret)
    assert entry.strength_level == "Strong"


def test_analyze_empty_returns_400(client):
    resp = client.post("/analyze", json={"password": ""})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_settings_update_does_not_create_fake_history(client):
    resp = client.post(
        "/settings",
        json={
            "theme": "dark",
            "show_suggestions": False,
            "enable_password_generator": True,
        },
    )
    assert resp.status_code == 200
    assert resp.get_json()["settings"]["theme"] == "dark"
    assert AnalysisHistory.query.count() == 0


def test_database_schema_has_no_password_column(client):
    inspector = inspect(db.engine)
    history_cols = {c["name"] for c in inspector.get_columns("analysis_history")}
    settings_cols = {c["name"] for c in inspector.get_columns("application_settings")}
    common_cols = {c["name"] for c in inspector.get_columns("common_passwords")}

    assert "password" not in history_cols
    assert "password" not in settings_cols
    assert "password" not in common_cols
    assert "password_hash" in common_cols
    assert CommonPassword.query.count() >= 7


def test_generate_password_endpoint(client):
    resp = client.get("/api/generate-password?length=18")
    assert resp.status_code == 200
    pwd = resp.get_json()["password"]
    assert len(pwd) == 18


def test_security_headers_present(client):
    resp = client.get("/")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")


def test_analyze_rejects_oversized_input(client):
    resp = client.post("/analyze", json={"password": "A" * 1025})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_dashboard_stats_and_language_setting(client):
    client.post("/analyze", json={"password": "password123"})
    client.post("/analyze", json={"password": "River!Cloud7Garden"})

    resp_html = client.get("/dashboard")
    assert resp_html.status_code == 200
    assert b"Security Awareness Dashboard" in resp_html.data

    resp_json = client.get("/dashboard?format=json")
    assert resp_json.status_code == 200
    stats = resp_json.get_json()
    assert stats["total"] == 2
    assert stats["weak_count"] == 1
    assert stats["strong_count"] == 1
    assert stats["common_count"] == 1

    lang_resp = client.post("/settings", json={"theme": "dark", "language": "hi"})
    assert lang_resp.status_code == 200
    assert lang_resp.get_json()["settings"]["language"] == "hi"


def test_history_record_accepts_metadata_only(client):
    bad = client.post("/history/record", json={"password": "nope"})
    assert bad.status_code == 400

    ok = client.post(
        "/history/record",
        json={
            "password_length": 14,
            "has_uppercase": True,
            "has_lowercase": True,
            "has_number": True,
            "has_special_char": False,
            "is_common": False,
            "strength_level": "Strong",
        },
    )
    assert ok.status_code == 201
    hist = client.get("/history?format=json").get_json()["history"]
    assert len(hist) == 1
    assert hist[0]["password_length"] == 14
    assert hist[0]["strength_level"] == "Strong"
