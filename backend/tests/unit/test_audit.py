"""What an audit entry says was done, not only that something was.

`operation()` hands the call site a dict to fill in and used to read two keys
of it. Six routes set others. Their entries recorded an action, a target and
"ok" — a permission change without the permissions, a new share without its
path or options, a group change without the member.
"""

from __future__ import annotations

import json

import pytest

from samfscon.core.audit import AuditLog


@pytest.fixture
def log(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def entries(log: AuditLog) -> list[dict]:
    return [json.loads(line) for line in log.path.read_text(encoding="utf-8").splitlines()]


# One case per route that sets a key of its own, with the key it sets.
ROUTE_DETAILS = [
    ("share.create", {"path": "/srv/t1", "options": {"read only": "no"}}),
    ("permissions.share", {"sddl": {"old": "O:BAG:BAD:", "new": "O:BAG:BAD:(A;;FA;;;BA)"}}),
    ("permissions.path", {"sddl": {"old": "O:BAG:BAD:", "new": "O:BAG:BAD:(A;;FR;;;AU)"}}),
    ("file.close", {"path": "projects/plan.odt", "user": "EXAMPLE\\anna"}),
    ("account.create", {"disabled": False, "password_never_expires": True}),
    ("group.members", {"applied": {"added": ["S-1-5-21-1-2-3-1104"], "removed": []}}),
]


@pytest.mark.parametrize(("action", "detail"), ROUTE_DETAILS)
def test_what_a_route_puts_on_the_record_is_in_the_entry(
    log: AuditLog, action: str, detail: dict
) -> None:
    with log.operation(action, actor="admin@EXAMPLE.LAN", target="x") as record:
        for key, value in detail.items():
            record[key] = value

    (entry,) = entries(log)
    assert entry["result"] == "ok"
    for key, value in detail.items():
        assert entry[key] == value


def test_a_failed_operation_keeps_what_was_set_before_it_failed(log: AuditLog) -> None:
    """Which is why the routes now say what was asked for before the write."""
    with pytest.raises(RuntimeError), log.operation(
        "group.members", actor="admin", target="staff"
    ) as record:
        record["requested"] = {"add": ["S-1-5-21-1-2-3-1104"], "remove": []}
        raise RuntimeError("the third member failed")

    (entry,) = entries(log)
    assert entry["result"] == "error"
    assert entry["requested"] == {"add": ["S-1-5-21-1-2-3-1104"], "remove": []}


def test_changes_and_extra_still_work_as_before(log: AuditLog) -> None:
    with log.operation("config.update", actor="admin", target="global") as record:
        record["changes"] = {"log level": {"old": "1", "new": "2"}}
        record["extra"]["confirmed"] = ["log level"]

    (entry,) = entries(log)
    assert entry["changes"] == {"log level": {"old": "1", "new": "2"}}
    assert entry["confirmed"] == ["log level"]
    assert "extra" not in entry


def test_a_detail_cannot_replace_a_field_of_the_entry(log: AuditLog) -> None:
    """They are merged into one object. A call site that named its detail
    "result" or "actor" would otherwise rewrite the entry's own."""
    with log.operation("x", actor="admin", target="t") as record:
        record["result"] = "whatever"
        record["actor"] = "somebody else"

    (entry,) = entries(log)
    assert entry["result"] == "ok"
    assert entry["actor"] == "admin"
    assert entry["detail_result"] == "whatever"
    assert entry["detail_actor"] == "somebody else"


def test_a_password_among_the_details_is_still_redacted(log: AuditLog) -> None:
    with log.operation("x", actor="admin", target="t") as record:
        record["password"] = "hunter2"

    assert "hunter2" not in log.path.read_text(encoding="utf-8")


def test_every_route_that_fills_a_record_is_covered_above() -> None:
    """The list above is written by hand. This reads the routes and fails when
    one starts setting a key no case here names."""
    import re
    from pathlib import Path

    import samfscon.api.v1 as routes

    covered = {key for _action, detail in ROUTE_DETAILS for key in detail}
    covered |= {"changes", "extra", "requested"}
    found: set[str] = set()
    for source in Path(routes.__file__).parent.glob("*.py"):
        found |= set(re.findall(r'record\["([a-z_]+)"\]', source.read_text(encoding="utf-8")))

    assert found, "no route fills an audit record — the pattern no longer matches"
    assert found <= covered, f"not covered by a case: {sorted(found - covered)}"
