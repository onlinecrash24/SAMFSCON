"""The kinit fallback, which takes the principal as an argument.

It runs only where the Samba bindings cannot obtain the ticket themselves —
probably never in the shipped image. The principal still must not be readable
as an option: a user name of "-k" made `kinit -f -r 7d -k`.
"""

from __future__ import annotations

import pytest


def test_a_user_name_cannot_be_an_option_to_kinit() -> None:
    from samfscon.auth.kerberos import parse_principal
    from samfscon.core.errors import AuthenticationError

    with pytest.raises(AuthenticationError):
        parse_principal("-k", "EXAMPLE.LAN")
    with pytest.raises(AuthenticationError):
        parse_principal("-k@EXAMPLE.LAN", "EXAMPLE.LAN")
    assert parse_principal("anna-lena", "EXAMPLE.LAN").username == "anna-lena"


def test_kinit_is_told_where_its_options_end(monkeypatch, tmp_path) -> None:
    import subprocess

    from samfscon.auth import kerberos

    seen: list[list[str]] = []

    def run(argv, **_kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(kerberos.subprocess, "run", run)
    monkeypatch.setattr(kerberos, "_krb5_env", lambda _ccache: {})
    kerberos._acquire_via_kinit(
        kerberos.Principal("admin", "EXAMPLE.LAN"), "x", tmp_path / "cc"
    )

    assert seen[0][-2:] == ["--", "admin@EXAMPLE.LAN"]
