import pytest
from app import create_app
from app.extensions import db
from app.models import User

@pytest.fixture
def app(tmp_path):
    db_file = tmp_path / "test.sqlite"
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret-key", "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file}", "WTF_CSRF_ENABLED": False})
    with app.app_context():
        db.create_all()
        for name, role in [("admin", "Admin"), ("analyst", "Analyst"), ("viewer", "Viewer")]:
            u = User(username=name, role=role); u.set_password("correct horse battery staple"); db.session.add(u)
        db.session.commit()
        yield app
        db.session.remove(); db.drop_all()

@pytest.fixture
def client(app): return app.test_client()

def login(client, username, password="correct horse battery staple"):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=True)
