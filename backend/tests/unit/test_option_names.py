"""How an option's name is spelled on its way into the registry.

Samba compares option names without regard to case and white space
(`strwicmp`), and nothing else: an underscore is a character like any other.
A VFS module asks for its options under its own name — `full_audit:success` —
so that underscore has to survive.
"""

from __future__ import annotations

import contextlib
from typing import Any

import pytest

from samfscon.srv import registry, shareconf

MODULE_OPTIONS = [
    "full_audit:success",
    "full_audit:failure",
    "full_audit:facility",
    "full_audit:priority",
    "streams_xattr:prefix",
    "acl_xattr:ignore system acls",
    "full_audit:log_secdesc",
]


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """A registry key held in a dict, behind the three calls that touch it."""
    values: dict[str, str] = {}

    @contextlib.contextmanager
    def open_section(_conn: Any, _section: str, **_kwargs: Any):
        yield object()

    monkeypatch.setattr(registry, "open_section", open_section)
    monkeypatch.setattr(registry, "_enumerate_values", lambda _pipe, _key: list(values.items()))
    monkeypatch.setattr(
        registry, "_set_value", lambda _pipe, _key, name, value: values.__setitem__(name, value)
    )
    monkeypatch.setattr(registry, "_delete_value", lambda _pipe, _key, name: values.pop(name))
    return values


class _Conn:
    winreg = object()


@pytest.mark.parametrize("name", MODULE_OPTIONS)
def test_a_module_option_keeps_its_underscores(name: str) -> None:
    assert registry.normalise_option(name) == name
    assert registry.normalise_option(name.upper()) == name


def test_an_underscore_in_one_of_samba_s_own_options_is_a_space() -> None:
    assert registry.normalise_option("VFS_Objects") == "vfs objects"
    assert registry.normalise_option(" create_mask ") == "create mask"


@pytest.mark.parametrize(
    "name",
    [*MODULE_OPTIONS, "vfs_objects", "Some_Future Option", "recycle:keeptree", "READ ONLY"],
)
def test_what_is_checked_is_what_is_written(name: str) -> None:
    """Two functions spell a name; they must not disagree about any of them."""
    (checked,) = shareconf.validate({name: None})
    assert registry.normalise_option(checked) == checked


@pytest.mark.parametrize("name", [n for n in shareconf.BY_NAME if ":" in n])
def test_every_catalogued_module_option_is_written_under_its_own_name(
    name: str, stored: dict[str, str]
) -> None:
    registry.write_options(_Conn(), "data", {name: "x"})
    assert stored == {name: "x"}


def test_the_catalogue_has_module_options_with_an_underscore() -> None:
    """Otherwise the test above proves nothing about the case it is for."""
    assert any("_" in name for name in shareconf.BY_NAME if ":" in name)


def test_a_module_option_typed_with_a_space_is_the_catalogue_s() -> None:
    assert shareconf.validate({"Full Audit:Success": "open"}) == {"full_audit:success": "open"}


def test_an_uncatalogued_module_option_is_written_as_the_module_spells_it(
    stored: dict[str, str],
) -> None:
    checked = shareconf.validate({"Streams_Xattr:Prefix": "user."})
    assert checked == {"streams_xattr:prefix": "user."}
    registry.write_options(_Conn(), "data", checked)
    assert stored == {"streams_xattr:prefix": "user."}


def test_setting_an_option_takes_the_misspelt_one_away(stored: dict[str, str]) -> None:
    """What 0.3.3 and earlier stored, and Samba never read."""
    stored["full audit:success"] = "open"
    applied = registry.write_options(_Conn(), "data", {"full_audit:success": "open unlink"})
    assert stored == {"full_audit:success": "open unlink"}
    assert applied == {"full_audit:success": {"old": "open", "new": "open unlink"}}


def test_saving_the_same_value_still_moves_it_to_the_right_name(stored: dict[str, str]) -> None:
    stored["full audit:success"] = "open"
    applied = registry.write_options(_Conn(), "data", {"full_audit:success": "open"})
    assert stored == {"full_audit:success": "open"}
    assert applied == {"full_audit:success": {"old": "open", "new": "open"}}


def test_clearing_an_option_clears_the_misspelt_one_too(stored: dict[str, str]) -> None:
    stored.update({"full audit:failure": "none", "full_audit:failure": "open"})
    applied = registry.write_options(_Conn(), "data", {"full_audit:failure": None})
    assert stored == {}
    assert applied == {"full_audit:failure": {"old": "open", "new": None}}


def test_an_unchanged_option_is_still_not_a_change(stored: dict[str, str]) -> None:
    stored["full_audit:success"] = "open"
    assert registry.write_options(_Conn(), "data", {"full_audit:success": "open"}) == {}
    assert registry.write_options(_Conn(), "data", {"read only": None}) == {}
