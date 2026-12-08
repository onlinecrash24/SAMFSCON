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


def test_deleting_a_renamed_built_in_account_is_refused(monkeypatch) -> None:
    """The branch in delete_user itself, not only the property: the name check
    passes for a renamed administrator, and the RID has to stop it before the
    account is opened."""
    import pytest

    from samfscon.core.errors import InvalidRequest
    from samfscon.srv import accounts

    class Domain:
        pipe = None

        def __init__(self, _conn) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def rid_of(self, _name: str) -> int:
            return 500

    def opened(*_args):
        raise AssertionError("the account was opened for deletion")

    monkeypatch.setattr(accounts, "_require_standalone", lambda _conn: None)
    monkeypatch.setattr(accounts, "_Domain", Domain)
    monkeypatch.setattr(accounts, "_open_user", opened)

    with pytest.raises(InvalidRequest) as caught:
        accounts.delete_user(object(), "boss")

    assert caught.value.code == "protected_account"
    assert caught.value.context["rid"] == 500


def test_the_old_name_of_the_inheritance_flag_is_refused_not_ignored() -> None:
    """Ignored, it meant `protected=False` and an answer of "saved"."""
    import pytest
    from pydantic import ValidationError

    from samfscon.schemas.requests import SecurityDescriptorRequest

    with pytest.raises(ValidationError):
        SecurityDescriptorRequest(sddl="O:BAG:BAD:", apply_to_children=True)
    assert SecurityDescriptorRequest(sddl="O:BAG:BAD:", protected=True).protected is True
