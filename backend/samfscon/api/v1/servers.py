"""Choosing which file server to sign in to.

Both endpoints answer before authentication, because the sign-in form needs
them. The probe therefore opens outbound connections for an unauthenticated
caller — it is rate limited, and the port it touches is fixed in code so it
cannot be turned into a port scanner.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from samfscon.auth.deps import client_ip
from samfscon.config import Settings, get_settings
from samfscon.core.errors import InvalidRequest
from samfscon.core.ratelimit import probe_limiter
from samfscon.schemas.requests import ProbeRequest
from samfscon.srv import discovery, targets

router = APIRouter(prefix="/servers", tags=["servers"])

# What the sign-in form sends for "the default server". Not a profile, so it is
# not looked up as one.
DEFAULT_PROFILE_ID = "__default__"


def _host_to_probe(settings: Settings, payload: ProbeRequest) -> tuple[str, str | None]:
    """The one host this request may make the container connect to, and the
    realm the installation configured for it, if it did.

    A profile id *names* the host; it is not a pass that lets the request name
    another. The earlier check asked only whether an id had been sent and then
    took the address from the body anyway, so with free addresses switched off
    any id from GET /servers still bought a probe of any host. An address in
    the body is read in exactly one case: no profile was named, and the
    installation allows typed addresses.
    """
    if payload.profile_id == DEFAULT_PROFILE_ID:
        default = settings.default_target
        if default is None:
            raise InvalidRequest(
                "This installation has no default server.",
                code="no_target",
            )
        return default.host, default.realm

    if payload.profile_id:
        profile = targets.find_profile(settings, payload.profile_id)
        if not profile.host:
            raise InvalidRequest(
                "The server profile names no host.",
                code="incomplete_server_profile",
                context={"profile_id": payload.profile_id},
            )
        return profile.host, profile.realm

    if not settings.allow_custom_servers:
        raise InvalidRequest(
            "This installation only allows the configured servers.",
            code="custom_servers_disabled",
        )
    if not payload.host:
        raise InvalidRequest("No server address was given.", code="missing_server")
    return payload.host, None


@router.get("")
def list_servers() -> dict[str, Any]:
    """Configured profiles and the default server, for the sign-in form."""
    return targets.describe_profiles(get_settings())


@router.post("/probe")
async def probe_server(payload: ProbeRequest, request: Request) -> dict[str, Any]:
    """Identify the server behind an address.

    Reads the LSA policy without authenticating, which yields the server's own
    name, its account domain and — for a domain member — the Kerberos realm.
    That is what makes entering a bare IP work: Kerberos needs a realm and a
    service principal, and neither can be derived from an address.

    The answer also says whether the mode could be decided at all. A server
    that refuses unauthenticated queries leaves it open, and the form then asks
    rather than guessing — the notes explain why, so "choose one" is not a
    prompt somebody answers by coin flip.
    """
    settings = get_settings()
    host, configured_realm = _host_to_probe(settings, payload)

    probe_limiter.check(client_ip(request) or "unknown")

    found = await run_in_threadpool(discovery.probe, discovery.normalise_host(host), settings)

    result = found.describe()
    # The form greys the standalone option out rather than letting somebody
    # fill the whole thing in and be refused at the end.
    result["allow_standalone"] = settings.allow_standalone
    # Whether the sign-in will find a realm without being handed one: it is
    # configured for this server, or the one the server named is a realm this
    # installation knows. If neither, the form shows the field — filled in with
    # what the server said and marked as unverified — because a realm from an
    # unauthenticated answer is only used once somebody has looked at it.
    result["realm_settled"] = bool(configured_realm) or targets.realm_is_known(
        settings, found.realm
    )
    return result
