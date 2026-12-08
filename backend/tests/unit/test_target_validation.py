"""What may reach the Kerberos configuration, and what a profile owns.

A realm travels from an unauthenticated request body into a file this process
writes and the Kerberos library reads (`auth/krb5conf.py`): the value is
rendered into `[realms]` and, lower-cased, into `[domain_realm]`. Nothing
between the two ends was checking what it contained — `max_length=255` in the
schema and `strip().upper()` in the target, and that is all. A newline there
puts a line of the caller's choosing into a process-wide configuration file
that keeps it until restart.

The second half is this console's own: a sign-in that names a *profile* was
letting the request body override the profile's realm. A profile exists so an
administrator decides where the console may go; a field in the request that
quietly replaces part of it undoes that.
"""

from __future__ import annotations

import pytest

from samfscon.core.errors import InvalidRequest
from samfscon.srv.target import ServerTarget


def refusal(**kwargs) -> InvalidRequest:
    with pytest.raises(InvalidRequest) as raised:
        ServerTarget(host="fs1.example.lan", **kwargs)
    return raised.value


# ---------------------------------------------------------------------------
# What a realm may be
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "realm",
    [
        "EXAMPLE.LAN",
        "A.B.C.EXAMPLE.CO.UK",
        "EXAMPLE-WEST.LAN",
        "X",
        "123.EXAMPLE.LAN",
    ],
)
def test_ordinary_realms_are_accepted(realm: str) -> None:
    """The check must not cost anybody a realm they really have."""
    assert ServerTarget(host="fs1.example.lan", realm=realm).realm == realm.upper()


@pytest.mark.parametrize(
    ("realm", "what"),
    [
        ("A\nB", "a newline, which writes a second line into krb5.conf"),
        ("A\r\nB", "the same with a carriage return"),
        ("A B", "a space, which ends the value in the file's grammar"),
        ("A = B", "an assignment of the caller's choosing"),
        ("A}", "a brace, which closes the realm block early"),
        ("A{", "and one that opens another"),
        ("A#B", "a comment marker"),
        ("A\tB", "a tab"),
        ("-A.LAN", "a leading dash"),
        (".A.LAN", "a leading dot"),
        ("A..LAN", "an empty label"),
        ("A/B", "a separator that is not one here"),
        ("A" * 254, "longer than a realm can be"),
    ],
)
def test_a_realm_that_could_write_a_line_is_refused(realm: str, what: str) -> None:
    error = refusal(realm=realm)
    assert error.code == "invalid_realm", what


def test_the_refusal_names_the_value() -> None:
    """So somebody who typed a realm with a stray space can see which one."""
    error = refusal(realm="EXAMPLE LAN")
    assert "EXAMPLE LAN" in str(error.context.get("realm", ""))


# ---------------------------------------------------------------------------
# The same gate for everything else that reaches that file
# ---------------------------------------------------------------------------


def test_a_kdc_host_is_checked_too() -> None:
    """KDCs are rendered into the same file, one `kdc = …` line each."""
    error = refusal(realm="EXAMPLE.LAN", kdcs=("dc1.example.lan", "dc2\n    admin_server = evil"))
    assert error.code == "invalid_kdc_host"


def test_an_ordinary_kdc_list_is_accepted() -> None:
    target = ServerTarget(
        host="fs1.example.lan",
        realm="EXAMPLE.LAN",
        kdcs=("dc1.example.lan", "192.168.1.10", "[2001:db8::1]"),
    )
    assert len(target.kdcs) == 3


def test_a_workgroup_is_checked() -> None:
    """It is rendered into smb.conf-shaped settings by the same kind of code."""
    error = refusal(workgroup="A\nB")
    assert error.code == "invalid_workgroup"


@pytest.mark.parametrize("workgroup", ["EXAMPLE", "WORKGROUP", "ZMB-MEMBER", "A1"])
def test_ordinary_workgroups_are_accepted(workgroup: str) -> None:
    assert ServerTarget(host="fs1.example.lan", workgroup=workgroup).workgroup == workgroup


# ---------------------------------------------------------------------------
# Whose realm wins
# ---------------------------------------------------------------------------


def test_a_profile_keeps_its_own_realm(monkeypatch: pytest.MonkeyPatch) -> None:
    """A profile is where an administrator says where the console may go.

    Letting the request body replace half of it means the profile decided the
    host and the caller decided the realm — which is not a profile, it is a
    form with one field pre-filled.
    """
    from samfscon.config import ServerProfile, get_settings
    from samfscon.srv import targets

    profile = ServerProfile(
        id="fs1", label="File server", host="fs1.example.lan", mode="ad_member", realm="EXAMPLE.LAN"
    )
    monkeypatch.setattr(targets, "find_profile", lambda _s, _i: profile)
    monkeypatch.setattr(targets, "_enrich", lambda _s, target, required=False: target)

    target = targets._from_profile(
        get_settings(), "fs1", mode=None, realm="ATTACKER.EXAMPLE.COM"
    )
    assert target.realm == "EXAMPLE.LAN"


def test_a_profile_without_a_realm_still_takes_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refusing outright would break the profile that names only a host —
    which is the shape the documentation shows for a standalone server."""
    from samfscon.config import ServerProfile, get_settings
    from samfscon.srv import targets

    profile = ServerProfile(id="nas", label="NAS", host="nas.example.lan", mode="auto", realm=None)
    monkeypatch.setattr(targets, "find_profile", lambda _s, _i: profile)
    monkeypatch.setattr(targets, "_enrich", lambda _s, target, required=False: target)

    target = targets._from_profile(get_settings(), "nas", mode=None, realm="EXAMPLE.LAN")
    assert target.realm == "EXAMPLE.LAN"


# ---------------------------------------------------------------------------
# The file protects itself, whoever calls
# ---------------------------------------------------------------------------


def krb5(tmp_path):
    from samfscon.auth.krb5conf import Krb5Configuration

    return Krb5Configuration(path=tmp_path / "krb5.conf")


def test_a_bad_realm_never_reaches_the_file(tmp_path) -> None:
    """ServerTarget checks every realm from a request, and one of the two
    callers passes the container's own setting straight through. A module that
    writes a configuration file should not depend on everybody upstream
    remembering."""
    configuration = krb5(tmp_path)
    configuration.ensure_realm("A\n    admin_server = evil.example.com")

    assert configuration.known_realms() == []
    assert "evil.example.com" not in configuration.render()


def test_a_bad_kdc_is_dropped_and_the_realm_survives(tmp_path) -> None:
    """One unusable KDC must not cost the realm its other ones."""
    configuration = krb5(tmp_path)
    configuration.ensure_realm("EXAMPLE.LAN", ("dc1.example.lan", "x\n kdc = evil"))

    rendered = configuration.render()
    assert "kdc = dc1.example.lan" in rendered
    assert "evil" not in rendered


def test_an_address_is_still_a_usable_kdc(tmp_path) -> None:
    """Naming the KDC by address is what makes this module work against a
    domain the container cannot resolve — the reason given at the top of it.
    An IPv6 address carries colons and brackets and passes no name check."""
    configuration = krb5(tmp_path)
    configuration.ensure_realm("EXAMPLE.LAN", ("192.168.1.10", "[2001:db8::1]"))

    rendered = configuration.render()
    assert "kdc = 192.168.1.10" in rendered
    assert "kdc = [2001:db8::1]" in rendered


def test_a_refused_realm_does_not_become_the_default(tmp_path) -> None:
    configuration = krb5(tmp_path)
    configuration.set_default_realm("A}\n[libdefaults]\n    rdns = true")

    assert "rdns = true" not in configuration.render()


def test_the_rendered_file_has_no_line_nobody_wrote(tmp_path) -> None:
    """The end-to-end shape of the finding: every line of the file is one this
    module composed, not one a caller smuggled in."""
    configuration = krb5(tmp_path)
    configuration.ensure_realm("EXAMPLE.LAN", ("dc1.example.lan",))
    configuration.ensure_realm("B\nC")

    for line in configuration.render().splitlines():
        stripped = line.strip()
        assert stripped != "C", "a second line arrived from one value"


# ---------------------------------------------------------------------------
# Starting with a configured realm
# ---------------------------------------------------------------------------


def test_a_configured_realm_is_registered_at_first_use(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """The path every Kerberos sign-in takes when SAMFSCON_REALM is set.

    It read a settings field that does not exist, so the first call raised and
    left nothing behind — and so did every call after it. No test had ever
    started the process-wide configuration with a realm.
    """
    from samfscon.auth import krb5conf
    from samfscon.config import get_settings

    monkeypatch.setenv("SAMFSCON_REALM", "EXAMPLE.LAN")
    monkeypatch.setenv("SAMFSCON_KDC_HOSTS", "dc1.example.lan,192.0.2.5")
    monkeypatch.setenv("SAMFSCON_KRB5_CONFIG", str(tmp_path / "krb5.conf"))
    monkeypatch.setenv("SAMFSCON_CCACHE_DIR", str(tmp_path / "cc"))
    # Set, so that monkeypatch restores it: registering a realm points the
    # process at the file, and the next test must not inherit that.
    monkeypatch.setenv("KRB5_CONFIG", "")
    get_settings.cache_clear()
    krb5conf.reset_krb5_configuration()
    try:
        configuration = krb5conf.get_krb5_configuration()
        assert configuration.known_realms() == ["EXAMPLE.LAN"]
        written = (tmp_path / "krb5.conf").read_text(encoding="utf-8")
        assert "default_realm = EXAMPLE.LAN" in written
        assert "kdc = dc1.example.lan" in written
        assert "kdc = 192.0.2.5" in written
    finally:
        krb5conf.reset_krb5_configuration()


# ---------------------------------------------------------------------------
# The names that are not realms: host, reported names, the realm in a user name
# ---------------------------------------------------------------------------


def test_the_configured_realm_of_the_default_server_wins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What the profile fix did for profiles, for the default server.

    The request body's realm used to replace SAMFSCON_REALM, so anybody at the
    sign-in page could have the container look up the KDCs of a realm of their
    choosing — with typed addresses switched off.
    """
    from samfscon.config import Settings
    from samfscon.srv import targets
    from samfscon.srv.discovery import ServerProbe

    monkeypatch.setenv("SAMFSCON_SERVER_HOST", "fs1.example.lan")
    monkeypatch.setenv("SAMFSCON_SERVER_MODE", "ad_member")
    monkeypatch.setenv("SAMFSCON_REALM", "EXAMPLE.LAN")
    monkeypatch.setattr(
        targets.discovery, "probe", lambda host, _s: ServerProbe(host=host, reachable=True)
    )

    target = targets.resolve_target(Settings(), realm="OTHER.EXAMPLE")

    assert target.realm == "EXAMPLE.LAN"


def test_the_request_may_supply_a_realm_the_default_server_lacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from samfscon.config import Settings
    from samfscon.srv import targets
    from samfscon.srv.discovery import ServerProbe

    monkeypatch.setenv("SAMFSCON_SERVER_HOST", "fs1.example.lan")
    monkeypatch.setenv("SAMFSCON_SERVER_MODE", "ad_member")
    monkeypatch.setattr(
        targets.discovery, "probe", lambda host, _s: ServerProbe(host=host, reachable=True)
    )

    assert targets.resolve_target(Settings(), realm="example.lan").realm == "EXAMPLE.LAN"


@pytest.mark.parametrize(
    "host",
    [
        "fs1.example.lan[seal,krb5]",
        "fs1,print",
        "fs1 .example.lan",
        "fs1\nINFO forged line",
        "fs1\x00",
        "-fs1",
        "fs1..example.lan",
    ],
)
def test_a_host_that_is_not_a_host_is_refused(host: str) -> None:
    """It goes into `ncacn_np:<host>[…]` and into log lines."""
    from samfscon.srv.target import ServerTarget

    with pytest.raises(InvalidRequest) as caught:
        ServerTarget(host=host)
    assert caught.value.code == "invalid_server"


@pytest.mark.parametrize(
    "host", ["fs1", "fs1.example.lan", "file_server.example.lan", "192.168.1.50", "[fe80::1]"]
)
def test_hosts_people_really_have_are_accepted(host: str) -> None:
    from samfscon.srv.target import ServerTarget

    assert ServerTarget(host=host).host == host


def test_the_address_field_refuses_binding_syntax() -> None:
    """The same rule where the typed address is cleaned up, which is also what
    the probe is handed."""
    from samfscon.srv import discovery

    with pytest.raises(InvalidRequest):
        discovery.normalise_host("fs1.example.lan[seal]")
    with pytest.raises(InvalidRequest):
        discovery.normalise_host("fs1\r\nx")


@pytest.mark.parametrize(
    "fields",
    [
        {"server_fqdn": "other.example.lan[seal]"},
        {"server_fqdn": "192.0.2.7"},
        {"netbios_name": "FS1,X"},
        {"netbios_name": "A" * 16},
    ],
)
def test_a_reported_name_is_checked_in_the_value_object(fields: dict[str, str]) -> None:
    from samfscon.srv.target import ServerTarget

    with pytest.raises(InvalidRequest):
        ServerTarget(host="192.168.1.50", **fields)


def test_an_unusable_reported_name_is_dropped_not_fatal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """These are the server's words. A sign-in that works without the name
    should not fail because the server said something odd."""
    from samfscon.config import Settings
    from samfscon.srv import targets
    from samfscon.srv.discovery import ServerProbe

    monkeypatch.setenv("SAMFSCON_SERVER_HOST", "fs1.example.lan")
    monkeypatch.setenv("SAMFSCON_SERVER_MODE", "ad_member")
    monkeypatch.setenv("SAMFSCON_REALM", "EXAMPLE.LAN")
    monkeypatch.setattr(
        targets.discovery,
        "probe",
        lambda host, _s: ServerProbe(
            host=host, reachable=True, netbios_name="FS1[x]", server_fqdn="a b.example.lan"
        ),
    )

    target = targets.resolve_target(Settings())

    assert target.netbios_name is None
    assert target.server_fqdn is None
    assert target.kerberos_host == "fs1.example.lan"


@pytest.mark.parametrize("name", ["x@a b[c", "x@EXAMPLE.LAN\nkdc = evil", "x@", "x@a,b"])
def test_the_realm_in_a_user_name_is_checked(name: str) -> None:
    from samfscon.auth.kerberos import parse_principal
    from samfscon.core.errors import AuthenticationError

    with pytest.raises(AuthenticationError) as caught:
        parse_principal(name, "EXAMPLE.LAN")
    assert caught.value.code == "invalid_realm"


@pytest.mark.parametrize(
    ("name", "realm"),
    [("admin@example.lan", "EXAMPLE.LAN"), ("admin@FS1", "FS1"), ("admin", "EXAMPLE.LAN")],
)
def test_realms_people_really_type_are_accepted(name: str, realm: str) -> None:
    from samfscon.auth.kerberos import parse_principal

    assert parse_principal(name, "EXAMPLE.LAN").realm == realm


@pytest.mark.parametrize("name", ["a@b@c", "x@EXAMPLE.LAN@"])
def test_the_part_after_the_at_sign_holds_no_at_sign(name: str) -> None:
    from samfscon.auth.kerberos import parse_principal
    from samfscon.core.errors import AuthenticationError

    with pytest.raises(AuthenticationError):
        parse_principal(name, "EXAMPLE.LAN")


def test_a_trailing_line_break_does_not_slip_past_a_name_check(tmp_path) -> None:
    """`$` matches before a final line break. Every caller strips first, so
    nothing came of it; the patterns no longer rely on that."""
    from samfscon.auth import kerberos, krb5conf
    from samfscon.srv import target

    assert target._DNS_NAME_RE.match("EXAMPLE.LAN\n") is None
    assert target._HOST_NAME_RE.match("fs1.example.lan\n") is None
    assert target._NETBIOS_RE.match("FS1\n") is None
    assert krb5conf._SAFE_NAME.match("EXAMPLE.LAN\n") is None
    assert kerberos._PRINCIPAL_RE.match("admin\n") is None
