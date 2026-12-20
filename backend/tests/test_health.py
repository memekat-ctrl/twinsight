"""/health tests. They never need a real Batfish: a tiny local listener stands in for it.

GET /health is public and says only "ok" or "degraded" (HTTP 200 either way, for the Docker health check);
GET /health/details carries the version, settings and engine address, and is for administrators only."""
import socket

from app.core.config import get_settings
from app.main import app
from tests.conftest import PASSWORD


def use_settings(settings, port: int) -> None:
    app.dependency_overrides[get_settings] = lambda: settings.model_copy(
        update={"batfish_host": "127.0.0.1", "batfish_port": port, "batfish_timeout_seconds": 0.5}
    )


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sign_in(client, make_user, role: str) -> None:
    make_user(email=f"{role}@example.com", role=role)
    assert client.post("/auth/login", json={"email": f"{role}@example.com", "password": PASSWORD}).status_code == 200


# ---------------------------------------------------------------- public /health

def test_public_health_ok_when_batfish_port_is_listening(client, settings):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        use_settings(settings, listener.getsockname()[1])
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_public_health_degraded_still_answers_200(client, settings):
    use_settings(settings, free_port())  # nothing is listening there
    response = client.get("/health")
    assert response.status_code == 200          # the Docker health check needs 200 while the backend itself runs
    assert response.json() == {"status": "degraded"}


def test_public_health_reveals_nothing_but_the_status(client, settings):
    port = free_port()
    use_settings(settings, port)
    text = client.get("/health").text
    for detail in ("127.0.0.1", str(port), "version", "environment", "development", "batfish", "TwinSight"):
        assert detail not in text, detail


# ---------------------------------------------------------------- /health/details (administrators only)

def test_health_ok_when_batfish_port_is_listening(client, settings, make_user):
    sign_in(client, make_user, "admin")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        use_settings(settings, listener.getsockname()[1])
        body = client.get("/health/details").json()
    assert body["status"] == "ok"
    assert body["batfish"]["port_reachable"] is True


def test_health_degraded_but_responding_when_batfish_is_down(client, settings, make_user):
    sign_in(client, make_user, "admin")
    use_settings(settings, free_port())  # nothing is listening there
    response = client.get("/health/details")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["batfish"]["port_reachable"] is False


def test_health_reports_app_identity(client, settings, make_user):
    sign_in(client, make_user, "admin")
    use_settings(settings, free_port())
    body = client.get("/health/details").json()
    assert body["app"] == "TwinSight"
    assert body["version"]


def test_health_details_need_a_session(client, settings):
    use_settings(settings, free_port())
    assert client.get("/health/details").status_code == 401


def test_health_details_are_refused_to_an_analyst(client, settings, make_user):
    sign_in(client, make_user, "analyst")
    use_settings(settings, free_port())
    assert client.get("/health/details").status_code == 403
