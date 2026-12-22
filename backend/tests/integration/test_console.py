import pytest, secrets
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from app import main
from app.core.config import settings

P = "/api/v1/"


@pytest.fixture
def client(tmp_path, monkeypatch):
    pw = secrets.token_hex(18)
    monkeypatch.setenv("INITIAL_ADMIN_PASSWORD", pw)
    monkeypatch.setattr(settings, "INITIAL_ADMIN_PASSWORD", pw)
    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "test.db"))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    import app.core.database as database

    monkeypatch.setattr(main, "engine", engine)
    monkeypatch.setattr(main, "AsyncSessionLocal", maker)
    monkeypatch.setattr(database, "AsyncSessionLocal", maker)
    with TestClient(main.app) as c:
        assert c.get(P + "overview?demo=true").status_code == 401
        assert (
            c.post(
                P + "auth/login", json={"username": "admin", "password": pw}
            ).status_code
            == 200
        )
        yield c


def snapshot(c, mode="true"):
    return c.get(P + "overview?demo=" + mode).json()


def test_session(client):
    c = client
    assert (
        c.post(
            P + "auth/logout", headers={"Origin": "https://other.invalid"}
        ).status_code
        == 403
    )
    assert c.get(P + "auth/me").json()["username"] == "admin"
    cookie = c.cookies.get("secbyte")
    assert c.post(P + "auth/logout").is_success
    c.cookies.set("secbyte", cookie)
    assert c.get(P + "auth/me").status_code == 401


def test_agent_isolation(client):
    c = client
    assert not snapshot(c, "false")["assets"]
    h = {"name": "Mac", "kind": "Workstation", "zone": "Lab", "ip": "127.0.0.1"}
    url = P + "assets?demo=false"
    assert c.post(url, json=h).is_success
    assert c.post(url, json=h).status_code == 409
    aid = snapshot(c, "false")["assets"][0]["id"]
    path = P + "agents/" + aid + "/key"
    k = c.post(path).json()["key"]

    def sample():
        return c.post(
            P + "agents/metrics",
            headers={"Authorization": "Bearer " + k},
            json={"cpu": 94, "ram": 40, "disk": 12},
        )

    assert sample().is_success
    assert len(snapshot(c, "false")["alerts"]) == 1
    assert len(snapshot(c)["assets"]) == 15
    assert c.post(path + "?revoke=true").is_success
    assert sample().status_code == 401


def test_triage(client):
    c = client
    aid = snapshot(c)["alerts"][0]["id"]
    url = P + "alerts/" + aid + "/incident?demo="
    assert c.post(url + "false").status_code == 404
    assert c.post(url + "true").is_success
    assert c.post(url + "true").status_code == 409
    case = snapshot(c)["cases"][0]
    assert c.post(
        P + "incidents/" + case["id"] + "?demo=true&status=Resolved",
        json={"text": "Reviewed"},
    ).is_success
    assert snapshot(c)["alerts"][0]["status"] == "Resolved"
    assert not snapshot(c, "false")["cases"]


def test_reports(client):
    assert client.get(P + "reports/pdf?demo=true").content.startswith(b"%PDF")
    assert "WEB01" in client.get(P + "reports/csv?demo=true").text
    assert "WEB01" not in client.get(P + "reports/csv?demo=false").text


def test_wazuh(client):
    c = client
    h = snapshot(c)["assets"][0]["id"]
    j = {
        "asset": h,
        "records": [
            {
                "timestamp": "2025-01-01T00:00:00Z",
                "rule": {"level": 11, "id": "12345", "description": "Sample alert"},
            }
        ],
    }
    for n in (1, 0):
        assert c.post(P + "wazuh/import?demo=true", json=j).json()["count"] == n
    assert c.post(P + "wazuh/import?demo=false", json=j).status_code == 404
    assert any(a["source"] == "Wazuh import" for a in snapshot(c)["alerts"])


def test_engine(client):
    c = client
    d = snapshot(c)
    alerts = [a["finding"] for a in d["alerts"] if a["finding"]]
    assert len(alerts) == len(d["policies"]) == 8
    assert all(a["samples"] and 0 < a["risk"] <= 100 for a in alerts)
    asset = d["assets"][0]["id"]
    records = [
        {
            "timestamp": f"2025-01-01T00:00:0{i}Z",
            "kind": "login_failure",
            "user": "demo",
            "src": "192.0.2.1",
        }
        for i in range(6)
    ]

    def post(rows, mode="true"):
        return c.post(
            P + "detections/import?demo=" + mode, json={"asset": asset, "records": rows}
        )

    assert post(records, "false").status_code == 404
    assert post(records[:4]).json() == {"count": 4, "hits": 0}
    assert post(records[4:][::-1]).json() == {"count": 2, "hits": 1}
    assert post(records).json() == {"count": 0, "hits": 0}
    assert (
        post(
            [dict(records[0], kind="login_success", timestamp="2025-01-01T00:00:10Z")]
        ).json()["hits"]
        == 1
    )
    assert post([dict(records[0], src="invalid")]).status_code == 422
    assert not snapshot(c, "false")["alerts"]


def test_engine_negative(client):
    c = client
    asset = snapshot(c)["assets"][0]["id"]
    records = [
        dict(
            timestamp=f"2025-01-01T00:{i:02d}:00Z",
            kind="connection_denied",
            src="192.0.2.1",
            port=22,
        )
        for i in range(20)
    ]
    records.extend(
        dict(
            timestamp=f"2025-01-01T00:00:{i:02d}Z",
            kind="login_failure",
            src=f"192.0.2.{i}",
            user="one",
        )
        for i in range(10)
    )
    assert (
        c.post(
            P + "detections/import?demo=true", json=dict(asset=asset, records=records)
        ).json()["hits"]
        == 0
    )


def test_windows_import(client):
    c = client
    asset = snapshot(c)["assets"][0]["id"]
    records = [
        dict(
            timestamp=f"2025-01-01T00:00:{i:02d}Z",
            rule=dict(id="123", level=3, description="Login"),
            windows_id="4625" if i < 3 else "4624",
            src="192.0.2.1",
            user="one",
        )
        for i in range(4)
    ]
    res = c.post(P + "wazuh/import?demo=true", json=dict(asset=asset, records=records))
    assert res.json() == {"count": 4, "hits": 1, "normalized": 4}


def test_detection_live_boundaries(client):
    c = client
    h = {"name": "EventLab", "kind": "Workstation", "zone": "Lab", "ip": "127.0.0.1"}
    assert c.post(P + "assets?demo=false", json=h).is_success
    aid = snapshot(c, "false")["assets"][0]["id"]

    def send(records):
        return c.post(
            P + "detections/import?demo=false", json={"asset": aid, "records": records}
        ).json()

    from app.detection import training
    from datetime import datetime, timezone

    rows = [
        s.model_dump(mode="json", exclude_none=True)
        for s in training(datetime(2025, 2, 1, tzinfo=timezone.utc))
    ]
    # One below each threshold, no admin grant, no successful sign-in.
    short = [x for i, x in enumerate(rows) if i not in (4, 5, 15, 16, 19, 34, 54, 56)]
    assert send(short)["hits"] == 0
    assert send(rows)["hits"] == 8
    assert len(snapshot(c, "false")["alerts"]) == 8
    repeated = [
        dict(
            kind="file_encrypted",
            target="same-file",
            timestamp=f"2025-03-01T00:00:{i:02d}Z",
        )
        for i in range(20)
    ]
    assert send(repeated)["hits"] == 0
    spread = [
        dict(
            kind="login_failure",
            src="192.0.2.1",
            user="one",
            timestamp=f"2025-03-01T00:{2 * i:02d}:00Z",
        )
        for i in range(6)
    ]
    assert send(spread)["hits"] == 0
