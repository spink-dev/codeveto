import pytest

from app.auth import login, password_is_strong

PASSWORD = "correct horse battery staple"


@pytest.mark.parametrize("password", ["short", "alllettersonly", ""])
def test_weak_passwords(password: str) -> None:
    assert not password_is_strong(password)


def test_login_rejects_wrong_password(client) -> None:
    response = login(client, username="ada", password="not-the-password")
    assert response.status_code == 401


def test_login_sets_token(client) -> None:
    response = login(client, username="ada", password=PASSWORD)
    assert response.json()["token_type"] == "bearer"
