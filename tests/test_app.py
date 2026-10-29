from .conftest import login

def test_startup_health_and_headers(client):
    res = client.get("/health")
    assert res.status_code == 200 and res.json == {"service": "SentinelLog", "status": "ok"}
    assert b"password" not in res.data.lower()
    assert res.headers["X-Frame-Options"] == "DENY"

def test_login_generic_and_logout(client):
    bad = client.post("/login", data={"username": "nope", "password": "wrong"})
    assert b"Invalid username or password." in bad.data and b"nope" not in bad.data
    login(client, "analyst")
    assert client.get("/").status_code == 200
    client.post("/logout")
    assert client.get("/").status_code == 302

def test_password_hashing(app):
    from app.models import User
    with app.app_context():
        user = User.query.filter_by(username="admin").first()
        assert user.password_hash != "correct horse battery staple"
        assert user.check_password("correct horse battery staple")

def test_viewer_denied_write_routes(client):
    login(client, "viewer")
    assert client.get("/analysis").status_code == 403
    assert client.post("/analysis/demo").status_code == 403
    assert client.post("/analysis/upload").status_code == 403
    assert client.get("/reports").status_code == 403
    assert client.get("/admin/users").status_code == 403

def test_analyst_denied_admin(client):
    login(client, "analyst")
    for path in ["/admin/audit", "/admin/users", "/admin/settings"]: assert client.get(path).status_code == 403

def test_admin_pages(client):
    login(client, "admin")
    for path in ["/admin/audit", "/admin/users", "/admin/settings", "/analysis", "/reports"]: assert client.get(path).status_code == 200

def test_login_csrf_is_enabled_outside_test(app):
    import re
    from app import create_app
    secured = create_app({"SECRET_KEY": "csrf-test-secret-with-more-than-32-characters", "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"], "WTF_CSRF_ENABLED": True, "TESTING": False})
    client=secured.test_client()
    assert client.post("/login", data={"username":"admin", "password":"bad"}).status_code == 400
    page=client.get("/login")
    token=re.search(r'name="csrf_token" value="([^"]+)"',page.get_data(as_text=True)).group(1)
    response=client.post("/login", data={"csrf_token":token,"username":"admin","password":"bad"})
    assert response.status_code == 200 and b"Invalid username or password." in response.data
