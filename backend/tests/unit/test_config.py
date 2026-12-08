"""Configuration, and the environment shapes docker compose actually produces."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from samfscon.config import MODE_AD_MEMBER, MODE_AUTO, MODE_STANDALONE, Settings


def test_defaults_need_no_server() -> None:
    """An empty configuration is a valid one — and a closed one.

    It starts without complaint, and the sign-in form says that nothing is
    configured and what to set, rather than offering an address field the
    server will refuse.
    """
    settings = Settings()
    assert settings.server_host == ""
    assert settings.server_mode == MODE_AUTO
    assert settings.default_target is None


def test_the_risky_switches_are_off_unless_switched_on() -> None:
    """Secure by default, as the review of 4da4144 asked.

    Free entry lets anybody who reaches the sign-in page make this container
    open SMB connections to a host of their choosing, before signing in.
    Standalone sign-ins hold the password in memory for the life of the
    session. The API documentation is a map of every route, without a session.
    Each is a trade somebody should decide to make, not inherit.
    """
    settings = Settings()
    assert settings.allow_custom_servers is False
    assert settings.allow_standalone is False
    assert settings.api_docs is False


def test_realm_and_workgroup_are_upper_cased(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SAMFSCON_REALM", " example.lan ")
    monkeypatch.setenv("SAMFSCON_WORKGROUP", "wrkgrp")
    settings = Settings()
    assert settings.realm == "EXAMPLE.LAN"
    assert settings.workgroup == "WRKGRP"


def test_kdc_hosts_take_a_comma_separated_string(monkeypatch: pytest.MonkeyPatch) -> None:
    """Compose passes a plain string; pydantic would otherwise try JSON on it.

    This is the failure that stops the container at startup rather than at use,
    which is why it has a test of its own.
    """
    monkeypatch.setenv("SAMFSCON_KDC_HOSTS", "dc1.example.lan, dc2.example.lan ,")
    settings = Settings()
    assert settings.kdc_hosts == ["dc1.example.lan", "dc2.example.lan"]


def test_an_empty_servers_file_is_not_a_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Compose substitutes an unset variable with "", and Path("") is Path(".").

    Without this, an unset SAMFSCON_SERVERS_FILE would make the container try to
    read its working directory as JSON.
    """
    monkeypatch.setenv("SAMFSCON_SERVERS_FILE", "  ")
    assert Settings().servers_file is None


def test_an_unknown_mode_falls_back_to_auto(monkeypatch: pytest.MonkeyPatch) -> None:
    """A typo in the environment must not stop the container from starting."""
    monkeypatch.setenv("SAMFSCON_SERVER_MODE", "kerberos-please")
    assert Settings().server_mode == MODE_AUTO


def test_default_target_carries_the_configured_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SAMFSCON_SERVER_HOST", "fs1.example.lan")
    monkeypatch.setenv("SAMFSCON_SERVER_MODE", "ad_member")
    monkeypatch.setenv("SAMFSCON_REALM", "example.lan")

    target = Settings().default_target
    assert target is not None
    assert target.host == "fs1.example.lan"
    assert target.mode == MODE_AD_MEMBER
    assert target.realm == "EXAMPLE.LAN"
    assert target.uses_kerberos is True


def test_profiles_survive_one_broken_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One malformed profile must not cost the administrator the other three."""
    path = tmp_path / "servers.json"
    path.write_text(
        json.dumps(
            [
                {"id": "fs1", "host": "fs1.example.lan", "mode": "ad_member"},
                {"id": "broken", "host": "nas.example.lan", "mode": "telepathy"},
                {"id": "nas", "host": "nas.example.lan", "mode": "standalone"},
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SAMFSCON_SERVERS_FILE", str(path))

    profiles = Settings().load_profiles()
    assert [p.id for p in profiles] == ["fs1", "nas"]
    assert profiles[1].mode == MODE_STANDALONE


def test_an_unreadable_profile_file_is_logged_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "servers.json"
    path.write_text("{ this is not json", encoding="utf-8")
    monkeypatch.setenv("SAMFSCON_SERVERS_FILE", str(path))
    assert Settings().load_profiles() == []


def test_a_missing_profile_file_is_not_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SAMFSCON_SERVERS_FILE", "/nonexistent/servers.json")
    assert Settings().load_profiles() == []


# ---------------------------------------------------------------------------
# Configured server addresses are cleaned like typed ones
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("configured", "host"),
    [
        ("fs1.example.lan.", "fs1.example.lan"),
        ("fs1.example.lan:445", "fs1.example.lan"),
        ("//fs1.example.lan/projects", "fs1.example.lan"),
        ("  fs1.example.lan  ", "fs1.example.lan"),
        ("dateiserver.müller.example", "dateiserver.xn--mller-kva.example"),
        ("192.168.1.50", "192.168.1.50"),
    ],
)
def test_the_default_server_is_cleaned_like_a_typed_address(
    monkeypatch: pytest.MonkeyPatch, configured: str, host: str
) -> None:
    """The shape check added in 0.3.1 met a configured value as it stood. A
    trailing dot or a port that a typed address has removed made every use of
    the default server fail — starting with the list the sign-in form loads."""
    monkeypatch.setenv("SAMFSCON_SERVER_HOST", configured)
    settings = Settings()

    assert settings.server_host == host
    assert settings.default_target.host == host


def test_an_unusable_default_server_is_dropped_and_said(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A form with no default works. A form that cannot load its server list
    does not."""
    from samfscon.srv import targets

    monkeypatch.setenv("SAMFSCON_SERVER_HOST", "fs1[seal].example.lan")
    with caplog.at_level("ERROR"):
        settings = Settings()

    assert settings.server_host == ""
    assert settings.default_target is None
    assert "SAMFSCON_SERVER_HOST" in caplog.text
    assert targets.describe_profiles(settings)["default"] is None


def test_a_profile_host_is_cleaned_and_an_unusable_profile_is_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    import json

    path = tmp_path / "servers.json"
    path.write_text(
        json.dumps(
            [
                {"id": "fs1", "host": "fs1.example.lan.:445"},
                {"id": "bad", "host": "fs2,evil"},
                {"id": "fs3", "host": "smb://fs3.example.lan/share"},
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SAMFSCON_SERVERS_FILE", str(path))
    with caplog.at_level("ERROR"):
        profiles = Settings().load_profiles()

    assert [(profile.id, profile.host) for profile in profiles] == [
        ("fs1", "fs1.example.lan"),
        ("fs3", "fs3.example.lan"),
    ]
    assert "fs2,evil" in caplog.text
