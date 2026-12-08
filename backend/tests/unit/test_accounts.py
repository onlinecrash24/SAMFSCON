"""Local accounts: which ones belong to the server."""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Accounts the server owns, whatever they are called
# ---------------------------------------------------------------------------


def test_a_renamed_built_in_account_is_still_protected() -> None:
    """Recognised by name alone, a renamed administrator was an ordinary
    account. RID 500 and 501 are what they are under any name."""
    from samfscon.srv.accounts import Account

    def account(name: str, rid: int) -> Account:
        return Account(name=name, rid=rid, sid=None, full_name=None, description=None, flags=0)

    assert account("boss", 500).protected is True
    assert account("visitor", 501).protected is True
    assert account("administrator", 1000).protected is True
    assert account("anna", 1001).protected is False
