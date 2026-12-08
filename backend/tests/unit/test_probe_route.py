"""Which host the unauthenticated probe is allowed to reach.

The probe answers before anyone has signed in and opens an SMB connection on
the caller's behalf. With SAMFSCON_ALLOW_CUSTOM_SERVERS=0 the only hosts it may
touch are the ones the installation names: its profiles and its default server.

The check used to ask only whether a profile id had been *sent*, and then took
the host from the request anyway. Any profile id — and the list is handed out
by GET /servers — was therefore a pass for any address.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from samfscon.config import get_settings
from samfscon.core import ratelimit
from samfscon.main import app
from samfscon.srv import discovery
from samfscon.srv.discovery import ServerProbe


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every host the probe was asked to reach."""
    hosts: list[str] = []

    def fake(host: str, _settings) -> ServerProbe:
        hosts.append(host)
        return ServerProbe(host=host, reachable=True)

    monkeypatch.setattr(discovery, "probe", fake)
    monkeypatch.setattr(ratelimit.probe_limiter, "check", lambda _key: None)
    return hosts


@pytest.fixture
def configure(monkeypatch: pytest.MonkeyPatch, tmp_path):
    def apply(*, custom: bool, default_host: str = "") -> None:
        profiles = tmp_path / "servers.json"
        profiles.write_text(
            json.dumps([{"id": "fs1", "host": "fs1.example.lan"}]), encoding="utf-8"
        )
        monkeypatch.setenv("SAMFSCON_SERVERS_FILE", str(profiles))
        monkeypatch.setenv("SAMFSCON_ALLOW_CUSTOM_SERVERS", "1" if custom else "0")
        if default_host:
            monkeypatch.setenv("SAMFSCON_SERVER_HOST", default_host)
        get_settings.cache_clear()

    return apply


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def probe(client: TestClient, **body):
    return client.post("/api/v1/servers/probe", json=body)


def test_a_profile_id_does_not_license_another_address(client, configure, probed) -> None:
    configure(custom=False)
    response = probe(client, profile_id="fs1", host="192.0.2.10")
    assert response.status_code == 200
    assert probed == ["fs1.example.lan"]


def test_a_profile_decides_the_host_even_with_free_addresses_on(
    client, configure, probed
) -> None:
    """Naming a profile means that server. Somebody who wants another address
    sends none."""
    configure(custom=True)
    probe(client, profile_id="fs1", host="192.0.2.10")
    assert probed == ["fs1.example.lan"]


def test_a_bare_address_is_refused_with_the_switch_off(client, configure, probed) -> None:
    configure(custom=False)
    response = probe(client, host="192.0.2.10")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "custom_servers_disabled"
    assert probed == []


def test_a_bare_address_is_probed_with_the_switch_on(client, configure, probed) -> None:
    configure(custom=True)
    assert probe(client, host="192.0.2.10").status_code == 200
    assert probed == ["192.0.2.10"]


def test_the_default_server_is_named_by_its_own_id(client, configure, probed) -> None:
    """What the form sends when the default server is selected. It used to be
    looked up as a profile and answered 404."""
    configure(custom=False, default_host="fs0.example.lan")
    response = probe(client, profile_id="__default__", host="192.0.2.10")
    assert response.status_code == 200
    assert probed == ["fs0.example.lan"]


def test_the_default_id_without_a_default_server_is_refused(client, configure, probed) -> None:
    configure(custom=False)
    response = probe(client, profile_id="__default__", host="192.0.2.10")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "no_target"
    assert probed == []


# ---------------------------------------------------------------------------
# Whether the realm the server named needs somebody to look at it
# ---------------------------------------------------------------------------


@pytest.fixture
def answering(monkeypatch: pytest.MonkeyPatch):
    def apply(realm: str | None) -> None:
        monkeypatch.setattr(
            discovery,
            "probe",
            lambda host, _settings: ServerProbe(host=host, reachable=True, realm=realm),
        )
        monkeypatch.setattr(ratelimit.probe_limiter, "check", lambda _key: None)

    return apply


def test_an_unknown_realm_is_reported_as_unsettled(client, configure, answering) -> None:
    configure(custom=False)
    answering("ATTACKER.EXAMPLE")
    body = probe(client, profile_id="fs1").json()
    assert body["realm"] == "ATTACKER.EXAMPLE"
    assert body["realm_settled"] is False


def test_a_trusted_realm_is_settled(client, configure, answering, monkeypatch) -> None:
    monkeypatch.setenv("SAMFSCON_TRUSTED_REALMS", "EXAMPLE.LAN")
    configure(custom=False)
    answering("EXAMPLE.LAN")
    assert probe(client, profile_id="fs1").json()["realm_settled"] is True


def test_a_configured_realm_is_settled_whatever_the_server_says(
    client, configure, answering, monkeypatch
) -> None:
    monkeypatch.setenv("SAMFSCON_REALM", "EXAMPLE.LAN")
    configure(custom=False, default_host="fs0.example.lan")
    answering("ATTACKER.EXAMPLE")
    assert probe(client, profile_id="__default__").json()["realm_settled"] is True


def test_no_realm_at_all_is_unsettled(client, configure, answering) -> None:
    configure(custom=False)
    answering(None)
    assert probe(client, profile_id="fs1").json()["realm_settled"] is False
