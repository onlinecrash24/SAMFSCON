"""The sign-in throttle, and what it has to stop before anything else runs.

Signing in resolves its target first, and resolving may probe the network — an
unauthenticated SMB and LSA exchange with whatever host the form named. Two
things were wrong with the order. The throttle was consulted only after that
probe, so a caller already over the limit still made the container talk to a
host of its choosing. And a failure *during* resolution had no account name to
count against, so it was not counted at all: the form could be used to probe
host after host without ever meeting the throttle.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from samfscon.auth.session import LoginThrottle, get_throttle, reset_auth_state
from samfscon.core.errors import InvalidRequest
from samfscon.main import app


@pytest.fixture
def client():
    reset_auth_state()
    with TestClient(app) as test_client:
        yield test_client
    reset_auth_state()


@pytest.fixture
def resolutions(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Counts every attempt to resolve a target — the step that probes."""
    from samfscon.srv import targets

    attempts: list[str] = []

    def refuse(*_args, **kwargs):
        attempts.append(kwargs.get("server") or "")
        raise InvalidRequest("No such server.", code="server_unreachable")

    monkeypatch.setattr(targets, "resolve_target", refuse)
    return attempts


def sign_in(client: TestClient, server: str = "fs1.example.lan"):
    return client.post(
        "/api/v1/auth/login",
        json={"username": "x", "password": "x", "server": server},
    )


# ---------------------------------------------------------------------------
# The throttle itself
# ---------------------------------------------------------------------------


def _refused(call) -> bool:
    try:
        call()
    except Exception as exc:  # noqa: BLE001 — the code is what is asserted
        assert getattr(exc, "code", None) == "login_throttled"
        return True
    return False


def test_an_address_over_the_limit_is_refused_on_its_own() -> None:
    throttle = LoginThrottle(max_attempts=2, lockout_minutes=5)
    throttle.reserve_address("10.0.0.9")
    throttle.reserve_address("10.0.0.9")

    assert _refused(lambda: throttle.reserve_address("10.0.0.9"))


def test_another_address_is_not_affected() -> None:
    throttle = LoginThrottle(max_attempts=2, lockout_minutes=5)
    throttle.reserve_address("10.0.0.9")
    throttle.reserve_address("10.0.0.9")
    throttle.reserve_address("10.0.0.10")


def test_an_attempt_is_counted_when_it_starts() -> None:
    """The whole point: nothing has to fail first for the next one to be seen."""
    throttle = LoginThrottle(max_attempts=3, lockout_minutes=5)
    for _ in range(3):
        throttle.reserve_account("alice", "10.0.0.9")

    assert _refused(lambda: throttle.reserve_account("alice", "10.0.0.9"))


def test_a_refusal_counts_nothing() -> None:
    """Otherwise knocking on a closed door would keep it closed for ever, and a
    refused account attempt would still use up the account-wide budget."""
    throttle = LoginThrottle(max_attempts=1, lockout_minutes=5)
    throttle.reserve_account("alice", "10.0.0.9")
    for _ in range(10):
        assert _refused(lambda: throttle.reserve_account("alice", "10.0.0.9"))

    # The account-wide counter saw one attempt, not eleven.
    throttle.reserve_account("alice", "10.0.0.10")
    assert _refused(lambda: throttle.reserve_account("alice", "10.0.0.11"))


def test_failures_from_one_address_do_not_close_the_account_elsewhere() -> None:
    """Five wrong passwords from anywhere used to lock the name for everyone,
    which made the throttle a way to keep an administrator out."""
    throttle = LoginThrottle(max_attempts=2, lockout_minutes=5)
    throttle.reserve_account("admin", "10.0.0.9")
    throttle.reserve_account("admin", "10.0.0.9")
    assert _refused(lambda: throttle.reserve_account("admin", "10.0.0.9"))

    throttle.reserve_account("admin", "10.0.0.10")


def test_an_account_has_a_limit_across_all_addresses() -> None:
    """The one that protects the account on the server from guesses spread
    over many addresses — and so the one the operator sets."""
    throttle = LoginThrottle(max_attempts=2, lockout_minutes=5, account_max_attempts=3)
    for index in range(3):
        throttle.reserve_account("admin", f"10.0.1.{index}")

    assert _refused(lambda: throttle.reserve_account("admin", "10.0.2.1"))


def test_the_account_wide_limit_comes_from_its_own_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """It was four times the per-address limit, fixed in code: 20 with the
    shipped settings, which a domain that locks at 20 or fewer does not
    survive. The number that has to sit below the domain's threshold is one
    only the operator knows."""
    from samfscon.config import get_settings

    assert get_settings().login_account_max_attempts == 10

    monkeypatch.setenv("SAMFSCON_LOGIN_ACCOUNT_MAX_ATTEMPTS", "3")
    get_settings.cache_clear()
    reset_auth_state()
    try:
        throttle = get_throttle()
        for index in range(3):
            throttle.reserve_account("admin", f"10.0.1.{index}")
        assert _refused(lambda: throttle.reserve_account("admin", "10.0.2.1"))
    finally:
        reset_auth_state()


def test_zero_switches_the_account_wide_counter_off() -> None:
    throttle = LoginThrottle(max_attempts=2, lockout_minutes=5, account_max_attempts=0)
    for index in range(50):
        throttle.reserve_account("admin", f"10.0.1.{index}")


def test_success_clears_the_account_and_not_the_address() -> None:
    """A valid account of one's own must not be a reset button for guessing at
    somebody else's."""
    throttle = LoginThrottle(max_attempts=3, lockout_minutes=5)
    for _ in range(2):
        throttle.reserve_address("10.0.0.9")
        throttle.reserve_account("victim", "10.0.0.9")

    # The attacker signs in as themselves, successfully.
    throttle.reserve_address("10.0.0.9")
    throttle.reserve_account("mallory", "10.0.0.9")
    throttle.record_success("mallory", "10.0.0.9")

    # Two guesses are still on the address; the third closes it.
    throttle.reserve_address("10.0.0.9")
    assert _refused(lambda: throttle.reserve_address("10.0.0.9"))


def test_success_gives_back_its_own_reservation() -> None:
    """Signing in and out all morning is not a string of failures."""
    throttle = LoginThrottle(max_attempts=2, lockout_minutes=5)
    for _ in range(10):
        throttle.reserve_address("10.0.0.9")
        throttle.reserve_account("admin", "10.0.0.9")
        throttle.record_success("admin", "10.0.0.9")


# ---------------------------------------------------------------------------
# Through the sign-in route
# ---------------------------------------------------------------------------


def test_a_failed_resolution_is_counted(client: TestClient, resolutions: list[str]) -> None:
    """Before: no account name, no record — the probe loop never met the throttle."""
    limit = get_throttle().max_attempts
    for index in range(limit):
        assert sign_in(client, f"host{index}.example.lan").status_code != 429

    assert sign_in(client, "one-more.example.lan").status_code == 429


def test_a_throttled_caller_causes_no_probe(client: TestClient, resolutions: list[str]) -> None:
    """Over the limit, the request stops before the step that talks to a host."""
    limit = get_throttle().max_attempts
    for index in range(limit):
        sign_in(client, f"host{index}.example.lan")
    probed = len(resolutions)

    assert sign_in(client, "after-the-limit.example.lan").status_code == 429
    assert len(resolutions) == probed, "a throttled sign-in still resolved its target"


# ---------------------------------------------------------------------------
# One answer for an unknown account and a wrong password
# ---------------------------------------------------------------------------


@pytest.fixture
def kerberos_refuses(monkeypatch: pytest.MonkeyPatch):
    """A member server that resolves, and a KDC that refuses with *status*."""
    from samfscon.api.v1 import auth as auth_route
    from samfscon.auth import kerberos
    from samfscon.core import audit as audit_module
    from samfscon.srv import targets
    from samfscon.srv.target import ServerTarget

    recorded: list[dict] = []

    class Audit:
        def record(self, **kwargs):
            recorded.append(kwargs)

    monkeypatch.setattr(
        targets,
        "resolve_target",
        lambda *_a, **_k: ServerTarget(
            host="fs1.example.lan", mode="ad_member", realm="EXAMPLE.LAN",
            server_fqdn="fs1.example.lan",
        ),
    )
    monkeypatch.setattr(auth_route, "get_audit", lambda: Audit())
    monkeypatch.setattr(audit_module, "get_audit", lambda: Audit())

    def arrange(raw: str) -> None:
        from samfscon.core.errors import translate

        def refuse(*_args, **_kwargs):
            raise translate(RuntimeError(raw))

        monkeypatch.setattr(kerberos, "acquire_ticket", refuse)

    return arrange, recorded


@pytest.mark.parametrize(
    "raw",
    [
        "Client 'nobody@EXAMPLE.LAN' not found in Kerberos database",
        "kinit: Preauthentication failed while getting initial credentials",
        "NT_STATUS_NO_SUCH_USER",
        "NT_STATUS_WRONG_PASSWORD",
    ],
)
def test_the_answer_does_not_say_whether_the_account_exists(
    client: TestClient, kerberos_refuses, raw: str
) -> None:
    """Otherwise the sign-in page lists the domain's accounts, one guess at a
    time, without anybody knowing a password."""
    arrange, _recorded = kerberos_refuses
    arrange(raw)

    response = sign_in(client)
    body = response.json()
    assert response.status_code == 401, body
    error = body.get("error", body)
    assert error["code"] == "invalid_credentials"
    assert error["message"] == "Wrong user name or password."
    # Nothing beside it that names the real cause.
    assert raw not in response.text
    assert "not found" not in response.text.lower()


def test_the_real_cause_still_reaches_the_audit_log(client: TestClient, kerberos_refuses) -> None:
    """Merged for the caller, never for the operator."""
    arrange, recorded = kerberos_refuses
    arrange("Client 'nobody@EXAMPLE.LAN' not found in Kerberos database")

    sign_in(client)
    assert any(entry.get("error_code") == "kerberos_principal_unknown" for entry in recorded)


# ---------------------------------------------------------------------------
# Attempts sent together
# ---------------------------------------------------------------------------


def test_parallel_attempts_do_not_all_reach_the_kdc(
    kerberos_refuses, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Twenty at once for one account, against a KDC that takes its time.

    Checked before and counted after, with an await between, every one of them
    saw a counter of zero. The limit is what may reach the KDC, however the
    requests are timed.
    """
    import asyncio
    import time

    import httpx

    from samfscon.auth import kerberos
    from samfscon.core.errors import AuthenticationError

    arrange, _recorded = kerberos_refuses
    arrange("unused")
    reached: list[float] = []

    def slow_refusal(*_args, **_kwargs):
        reached.append(time.monotonic())
        time.sleep(0.2)
        raise AuthenticationError("Wrong password.", code="invalid_credentials")

    monkeypatch.setattr(kerberos, "acquire_ticket", slow_refusal)
    reset_auth_state()
    limit = get_throttle().max_attempts

    async def burst() -> list[int]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://test") as http:
            responses = await asyncio.gather(
                *(
                    http.post(
                        "/api/v1/auth/login",
                        json={"username": "admin", "password": "x", "server": "fs1.example.lan"},
                    )
                    for _ in range(20)
                )
            )
        return [response.status_code for response in responses]

    try:
        statuses = asyncio.run(burst())
    finally:
        reset_auth_state()

    assert len(reached) == limit, f"{len(reached)} attempts reached the KDC"
    assert statuses.count(401) == limit
    assert statuses.count(429) == 20 - limit


# ---------------------------------------------------------------------------
# Signing in again from the same browser
# ---------------------------------------------------------------------------


def test_signing_in_again_ends_the_session_the_cookie_named(
    kerberos_refuses, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """The cookie is overwritten, so nothing could end the old session any
    more — it kept its ticket until it idled out."""
    from samfscon.api.v1 import auth as auth_route
    from samfscon.auth import kerberos
    from samfscon.auth.session import get_store
    from samfscon.config import get_settings

    arrange, _recorded = kerberos_refuses
    arrange("unused")
    monkeypatch.setenv("SAMFSCON_CCACHE_DIR", str(tmp_path))
    monkeypatch.setenv("SAMFSCON_COOKIE_SECURE", "0")
    get_settings.cache_clear()
    monkeypatch.setattr(kerberos, "acquire_ticket", lambda *_a, **_k: None)
    monkeypatch.setattr(kerberos, "ticket_expiry", lambda _ccache: None)

    async def connected(_worker, _session, _call, **_kwargs):
        return {"server": {}, "connection": {"auth": "kerberos", "encrypted": True}}

    monkeypatch.setattr(auth_route, "srv_read", connected)
    reset_auth_state()
    cookie = get_settings().cookie_name

    try:
        with TestClient(app) as client:
            first = sign_in(client)
            assert first.status_code == 200, first.text
            first_id = client.cookies.get(cookie)
            assert get_store().get(first_id) is not None

            second = sign_in(client)
            assert second.status_code == 200, second.text
            second_id = client.cookies.get(cookie)

            assert second_id != first_id
            assert get_store().get(second_id) is not None
            with pytest.raises(Exception) as gone:
                get_store().get(first_id)
            assert type(gone.value).__name__ == "SessionExpired"
    finally:
        reset_auth_state()


# ---------------------------------------------------------------------------
# The realm in the user name
# ---------------------------------------------------------------------------


@pytest.fixture
def kdc_calls(kerberos_refuses, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The realm of every ticket request that got as far as the KDC."""
    from samfscon.auth import kerberos
    from samfscon.core.errors import AuthenticationError

    arrange, _recorded = kerberos_refuses
    arrange("unused")
    asked: list[str] = []

    def refuse(principal, *_args, **_kwargs):
        asked.append(principal.realm)
        raise AuthenticationError("Wrong password.", code="invalid_credentials")

    monkeypatch.setattr(kerberos, "acquire_ticket", refuse)
    return asked


def as_user(client: TestClient, username: str):
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "x", "server": "fs1.example.lan"},
    )


def test_a_realm_in_the_user_name_cannot_send_the_request_elsewhere(
    client: TestClient, kdc_calls: list[str]
) -> None:
    """`name@REALM` chose the realm the ticket was asked for, and so which KDC
    the container looked up and spoke to — for anybody at the sign-in page,
    with every switch closed."""
    response = as_user(client, "admin@ATTACKER.EXAMPLE")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "realm_not_allowed"
    assert kdc_calls == []


def test_the_servers_own_realm_may_be_spelled_out(
    client: TestClient, kdc_calls: list[str]
) -> None:
    as_user(client, "admin@example.lan")
    assert kdc_calls == ["EXAMPLE.LAN"]


def test_a_trusted_realm_may_sign_in(
    client: TestClient, kdc_calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from samfscon.config import get_settings

    monkeypatch.setenv("SAMFSCON_TRUSTED_REALMS", "partner.example")
    get_settings.cache_clear()

    as_user(client, "admin@PARTNER.EXAMPLE")
    assert kdc_calls == ["PARTNER.EXAMPLE"]


def test_a_refused_realm_does_not_count_against_the_account(
    client: TestClient, kdc_calls: list[str]
) -> None:
    """Or naming a foreign realm would be a way to use up somebody's attempts."""
    throttle = get_throttle()
    for _ in range(3):
        as_user(client, "admin@ATTACKER.EXAMPLE")

    assert not any(key.startswith("user:admin") for key in throttle._failures)
