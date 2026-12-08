"""What it takes to reach one file server.

A target travels with the session rather than living in the process-wide
settings: two administrators may be signed in to two different servers, one a
domain member and one standalone, and neither may see anything of the other's.

A target comes from one of three places, in this order of precedence:

1. a server the user typed into the sign-in form (its mode and realm discovered
   from the server itself — see :mod:`samfscon.srv.discovery`),
2. a profile from the server configuration file,
3. the container's default server, if one is configured at all.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from dataclasses import dataclass, replace

from samfscon.config import MODE_AD_MEMBER, MODE_AUTO, MODE_STANDALONE
from samfscon.core.errors import InvalidRequest

# A realm, and the hosts that serve it, end up as lines in the krb5.conf this
# process writes (:mod:`samfscon.auth.krb5conf`) — rendered into `[realms]` and,
# lower-cased, into `[domain_realm]`. Until this check existed, the only thing
# between an unauthenticated request body and that file was `max_length=255` in
# the schema and `strip().upper()` here. A newline was enough to put a line of
# the caller's choosing into a process-wide configuration file, where it stayed
# until restart.
#
# So the shape is pinned here, in the value object, rather than at one of the
# three call sites that build one. A DNS label: letters, digits and inner
# hyphens, joined by single dots. That is what a realm is (RFC 1035 §2.3.1 by
# way of RFC 4120 §6.1), and nothing of that alphabet can open a line, close a
# block, start a comment or make an assignment.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_DNS_NAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*\Z")
# 253 is the length of a domain name in presentation form (RFC 1035 §2.3.4 as
# 255 octets, which is 253 characters once the length bytes are accounted for).
_MAX_NAME = 253

# Every pattern here ends in \Z and not in $. A $ also matches just before a
# trailing line break, so "EXAMPLE.LAN\n" satisfied a pattern written to keep
# line breaks out. Each caller strips first, which is why nothing came of it;
# a check should not depend on its callers for the one thing it is for.
#
# NetBIOS, which is a different alphabet and a much shorter one: 15 characters,
# no dots. Checked for the same reason — it reaches smb.conf-shaped settings.
_NETBIOS_RE = re.compile(r"^[A-Za-z0-9!@#$%^()\-'{}.~_]{1,15}\Z")


# A host is where the connection goes, and it is written into the DCE/RPC
# binding string — ``ncacn_np:<host>[sign,krb5]`` — and into log lines. A
# bracket or a comma there is binding syntax, a newline a forged log line.
# Looser than a realm by one character: machines named with an underscore exist
# and resolve, whatever RFC 1035 says about them.
_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
_HOST_NAME_RE = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*\Z")


def is_host(value: str | None) -> bool:
    """Whether *value* can be connected to: a literal address or a host name."""
    text = (value or "").strip()
    if not text or len(text) > _MAX_NAME:
        return False
    return _is_address(text) or bool(_HOST_NAME_RE.match(text))


def normalise_host(value: str) -> str:
    """Clean up a server address, typed or configured.

    People paste URLs, UNC paths and trailing share names, because that is what
    they have in front of them. Stripping the decoration here means the error
    for a genuinely wrong address says so, instead of reporting a host name with
    two backslashes in it that nobody would have typed on purpose.
    """
    text = (value or "").strip()
    if not text:
        raise InvalidRequest("No server address was given.", code="missing_server")

    for prefix in ("smb://", "cifs://", "//", "\\\\"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break

    # Anything after the host is a share or a path, and this field is neither.
    for separator in ("/", "\\"):
        head, sep, _ = text.partition(separator)
        if sep:
            text = head

    # A port would be a second way to say 445, which is the only port these
    # protocols use. Dropped rather than honoured, so nobody believes SAMFSCON
    # will follow it. IPv6 literals keep their brackets and their colons.
    if text.count(":") == 1 and not text.startswith("["):
        text = text.split(":", 1)[0]

    text = text.strip().rstrip(".")
    # A name with letters outside ASCII is written in its ASCII form, which is
    # the one DNS and the KDC know it by.
    if not text.isascii():
        # A name that will not encode is refused just below, as what it is.
        with contextlib.suppress(UnicodeError):
            text = text.encode("idna").decode("ascii")
    # What is left has to be a host. It goes into a binding string and into
    # log lines, and a bracket, a comma or a line break is syntax in one of
    # them.
    if not is_host(text):
        raise InvalidRequest(
            "The server address contains nothing usable.",
            code="invalid_server",
            context={"value": value},
        )
    return text


def is_netbios_name(value: str | None) -> bool:
    return bool(_NETBIOS_RE.match((value or "").strip()))


def is_account_qualifier(value: str | None) -> bool:
    """Whether *value* can stand behind the ``@`` of an account name.

    A Kerberos realm for a domain member, the server's NetBIOS name for a
    standalone one — so either shape, and nothing outside both.
    """
    text = (value or "").strip()
    # The NetBIOS alphabet has an @ in it, and this is the part after one:
    # `a@b@c` would otherwise be the account `a` in the "realm" `B@C`.
    if not text or len(text) > _MAX_NAME or "@" in text:
        return False
    return bool(_DNS_NAME_RE.match(text)) or bool(_NETBIOS_RE.match(text))


def _checked_name(value: str, *, code: str, field: str, what: str) -> str:
    text = value.strip()
    if not text or len(text) > _MAX_NAME or not _DNS_NAME_RE.match(text):
        raise InvalidRequest(
            f"{what} is not a usable name.",
            code=code,
            hint=(
                "Letters, digits and hyphens, in parts separated by single "
                "dots — the shape of a DNS name."
            ),
            context={field: value},
        )
    return text


def _is_address(host: str) -> bool:
    """Whether *host* is a literal address rather than a name.

    Duplicated from :mod:`samfscon.srv.discovery` rather than imported: this
    module is the one everything else imports, and a dependency on the probe
    would put a network module underneath a value object.
    """
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class ServerTarget:
    """One file server, and how to authenticate against it."""

    host: str
    # ad_member, standalone, or auto until discovery has decided.
    mode: str = MODE_AUTO
    realm: str | None = None
    workgroup: str | None = None
    # Explicit KDCs for the realm. Empty means DNS SRV discovery. Only ever
    # used in ad_member mode.
    kdcs: tuple[str, ...] = ()
    label: str | None = None
    profile_id: str | None = None
    # Resolved during discovery, kept for display and for Kerberos.
    netbios_name: str | None = None
    server_fqdn: str | None = None
    os_version: str | None = None

    def __post_init__(self) -> None:
        host = (self.host or "").strip()
        if not host:
            raise InvalidRequest(
                "No file server was given.",
                code="missing_server",
                hint="Enter a server address, or configure SAMFSCON_SERVER_HOST.",
            )
        if not is_host(host):
            raise InvalidRequest(
                "The server address is neither a host name nor an address.",
                code="invalid_server",
                context={"value": self.host},
            )
        object.__setattr__(self, "host", host)

        # The two names discovery supplies. They are checked like the host
        # because one of them becomes the host: for an address, the reported
        # name is what the connection is built on.
        if self.server_fqdn and not (
            is_host(self.server_fqdn) and not _is_address(self.server_fqdn)
        ):
            raise InvalidRequest(
                "The server's reported name is not a usable host name.",
                code="invalid_server",
                context={"value": self.server_fqdn},
            )
        if self.netbios_name and not is_netbios_name(self.netbios_name):
            raise InvalidRequest(
                "The server's reported NetBIOS name is not usable.",
                code="invalid_server",
                context={"value": self.netbios_name},
            )

        if self.realm:
            checked = _checked_name(
                self.realm, code="invalid_realm", field="realm", what="The realm"
            )
            object.__setattr__(self, "realm", checked.upper())

        if self.workgroup:
            workgroup = self.workgroup.strip()
            if not _NETBIOS_RE.match(workgroup):
                raise InvalidRequest(
                    "The workgroup is not a usable NetBIOS name.",
                    code="invalid_workgroup",
                    hint="At most 15 characters, and no dots or spaces.",
                    context={"workgroup": self.workgroup},
                )
            object.__setattr__(self, "workgroup", workgroup.upper())

        if self.kdcs:
            # Each becomes its own `kdc = …` line beside the realm. A literal
            # address is a legitimate KDC and is not a DNS name, so it is
            # checked as what it is rather than forced through the same regex.
            checked_kdcs = []
            for kdc in self.kdcs:
                text = (kdc or "").strip()
                if _is_address(text):
                    checked_kdcs.append(text)
                    continue
                checked_kdcs.append(
                    _checked_name(
                        text, code="invalid_kdc_host", field="kdc", what="A key distribution centre"
                    )
                )
            object.__setattr__(self, "kdcs", tuple(checked_kdcs))

    @property
    def uses_kerberos(self) -> bool:
        return self.mode == MODE_AD_MEMBER

    @property
    def is_standalone(self) -> bool:
        return self.mode == MODE_STANDALONE

    @property
    def decided(self) -> bool:
        """Whether discovery has settled which mode this server is in."""
        return self.mode in (MODE_AD_MEMBER, MODE_STANDALONE)

    @property
    def display_name(self) -> str:
        # The name the connection is made to — not the one the server reported
        # about itself where the two can differ.
        return self.label or self.kerberos_host

    @property
    def kerberos_host(self) -> str:
        """The name to build the SMB connection on in ad_member mode.

        Kerberos issues tickets for ``cifs/<hostname>@REALM``, and for a bare
        address no such principal exists — the bind then fails with
        NT_STATUS_INVALID_PARAMETER long after the ticket was obtained without
        complaint. This is the same trap SAMADCON hits on the LDAP side, for
        the same reason.

        A name that was configured or typed is the name used, and nothing the
        server says replaces it. What the server reports about itself comes
        from an unauthenticated, unsigned exchange: a taken-over server, or
        anybody on the path to it, can answer with the name of another machine
        in the domain. That answer used to win, so the session was built to the
        other machine while the interface showed the profile somebody picked —
        and the share they then deleted was on a server they never chose.

        Only for an address is there nothing to keep, and then, in descending
        order of trust:

        1. the name the server reported (or that reverse DNS supplied),
        2. its NetBIOS name in its realm — and the realm may well come from the
           administrator rather than from the probe, which is exactly the case
           on a server that answers srvsvc and refuses the LSA policy query,
        3. the address itself, which Kerberos cannot use and the caller refuses.

        For an address the reported name is therefore still trusted, because
        there is no other source. An installation that wants the target pinned
        names its server by name.
        """
        if not _is_address(self.host):
            return self.host
        if self.server_fqdn:
            return self.server_fqdn
        if self.netbios_name and self.realm and _is_address(self.host):
            return f"{self.netbios_name.lower()}.{self.realm.lower()}"
        return self.host

    @property
    def kdc_hosts(self) -> tuple[str, ...]:
        """Hosts to use as key distribution centres.

        Only meaningful for a domain member. A file server is not a KDC, so
        unlike SAMADCON the server's own address is *not* a candidate here: the
        realm's DCs are, and without an explicit list they are found over DNS.
        """
        return tuple(host for host in self.kdcs if host)

    def with_discovery(
        self,
        *,
        mode: str | None = None,
        realm: str | None = None,
        workgroup: str | None = None,
        netbios_name: str | None = None,
        server_fqdn: str | None = None,
        os_version: str | None = None,
    ) -> ServerTarget:
        """Return a copy enriched with what the server told us about itself."""
        return replace(
            self,
            mode=mode or self.mode,
            realm=(realm or self.realm or "").upper() or None,
            workgroup=(workgroup or self.workgroup or "").upper() or None,
            netbios_name=netbios_name or self.netbios_name,
            server_fqdn=server_fqdn or self.server_fqdn,
            os_version=os_version or self.os_version,
        )

    def describe(self) -> dict[str, object]:
        """Safe to hand to the front end and the audit log.

        Nothing secret passes through here — in particular not the standalone
        password, which lives on the session and never on the target.
        """
        return {
            "host": self.host,
            "mode": self.mode,
            "realm": self.realm,
            "workgroup": self.workgroup,
            "label": self.label,
            "profile_id": self.profile_id,
            "netbios_name": self.netbios_name,
            "server_fqdn": self.server_fqdn,
            "os_version": self.os_version,
            "uses_kerberos": self.uses_kerberos,
        }
