"""Request bodies.

Kept in one place so the shapes the API accepts can be read without opening
every router, and so the validation that protects the Samba layer sits in front
of it rather than scattered through it.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from samfscon.config import MODE_AD_MEMBER, MODE_AUTO, MODE_STANDALONE

# The share-name rule lives with the share logic, which applies it to changes
# and deletions as well; this module applies it to creation.
from samfscon.srv.shareconf import share_name_problem


class LoginRequest(BaseModel):
    """Sign in to one file server.

    ``server``, ``profile_id`` and neither-of-them are the three ways to say
    which server; they are resolved in that order by
    :func:`samfscon.srv.targets.resolve_target`.
    """

    username: str = Field(min_length=1, max_length=256)
    password: str = Field(min_length=1, max_length=1024)
    server: str | None = Field(default=None, max_length=255)
    profile_id: str | None = Field(default=None, max_length=64)
    # What the administrator picked when the probe could not decide. Wins over
    # discovery — see samfscon.srv.targets.
    mode: str | None = Field(default=None)
    realm: str | None = Field(default=None, max_length=255)

    @field_validator("mode", mode="after")
    @classmethod
    def _known_mode(cls, value: str | None) -> str | None:
        if value is None:
            return None
        mode = value.strip().lower()
        if mode not in (MODE_AUTO, MODE_AD_MEMBER, MODE_STANDALONE):
            raise ValueError(f"mode must be {MODE_AD_MEMBER}, {MODE_STANDALONE} or {MODE_AUTO}")
        return mode


class ProbeRequest(BaseModel):
    """Ask a server what it is, before signing in."""

    host: str | None = Field(default=None, max_length=255)
    profile_id: str | None = Field(default=None, max_length=64)


class ShareCreateRequest(BaseModel):
    """A new share.

    ``path`` must already exist on the server. SAMFSCON manages it over the
    network and has no way to create a directory that is not inside a share it
    can already reach — which is a limit worth failing on clearly rather than
    working around badly.
    """

    name: str = Field(min_length=1, max_length=80)
    path: str = Field(min_length=1, max_length=4096)
    comment: str | None = Field(default=None, max_length=256)
    # The options every console offers on the first tab. Everything beyond this
    # goes through `options`, which is validated against the catalogue.
    read_only: bool = False
    browseable: bool = True
    guest_ok: bool = False
    options: dict[str, str] = Field(default_factory=dict)

    @field_validator("name", mode="after")
    @classmethod
    def _usable_name(cls, value: str) -> str:
        name = value.strip()
        # Checked here so the refusal names the problem, rather than arriving
        # from the server as WERR_INVALID_NAME with nothing to go on.
        problem = share_name_problem(name)
        if problem:
            raise ValueError(problem)
        return name

    @field_validator("path", mode="after")
    @classmethod
    def _absolute_path(cls, value: str) -> str:
        path = value.strip().replace("\\", "/")
        if not path.startswith("/"):
            raise ValueError("the path must be absolute on the server, e.g. /srv/shares/projects")
        return path.rstrip("/") or "/"


class ShareUpdateRequest(BaseModel):
    """A change to an existing share. Only what is sent is changed."""

    path: str | None = Field(default=None, max_length=4096)
    comment: str | None = Field(default=None, max_length=256)
    read_only: bool | None = None
    browseable: bool | None = None
    guest_ok: bool | None = None
    # A key set to null is removed from the share's configuration, which is how
    # an option goes back to the server's default. An empty dict changes nothing.
    options: dict[str, str | None] | None = None

    @field_validator("path", mode="after")
    @classmethod
    def _absolute_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return ShareCreateRequest._absolute_path(value)


class GlobalConfigUpdateRequest(BaseModel):
    """A change to the server's global configuration.

    ``options`` mirrors :class:`ShareUpdateRequest`'s: a key set to null removes
    the option, which is how it goes back to the server's default —
    deliberately different from an empty string, which the smb.conf parser
    honours as a value.
    """

    options: dict[str, str | None] = Field(default_factory=dict)
    # The risky options the caller is accepting, by name. Named rather than one
    # boolean so a form that grows a new risky option next month cannot be
    # blanket-confirmed by a client written today that never knew about it.
    confirm: list[str] = Field(default_factory=list, max_length=64)
    # Create the registry global section if the server has none. Refused
    # without this, because a global section the server does not read is the
    # one outcome worse than no change at all.
    create_section: bool = False

    @field_validator("options", mode="after")
    @classmethod
    def _bounded(cls, value: dict[str, str | None]) -> dict[str, str | None]:
        if len(value) > 64:
            raise ValueError("too many options in one change")
        for name, item in value.items():
            if not name.strip() or len(name) > 128:
                raise ValueError(f"{name!r} is not a usable option name")
            if item is not None and len(item) > 4096:
                raise ValueError(f"the value for {name!r} is too long")
        return value


class SecurityDescriptorRequest(BaseModel):
    """Replace a security descriptor, share-level or on a file.

    SDDL rather than a structure of our own: it is the format Samba parses and
    renders losslessly, it is what ``smbcacls`` prints, and it is therefore the
    one an administrator can check the result against outside this console.
    """

    # Unknown fields are refused here, where everywhere else they are ignored.
    # The flag below was renamed, and a client still sending the old name would
    # otherwise be answered "saved" with the flag quietly off — a descriptor
    # written unprotected by somebody who asked for the opposite.
    model_config = ConfigDict(extra="forbid")

    sddl: str = Field(min_length=1, max_length=65536)
    # Whether the DACL is written as protected: the parent's entries stop
    # flowing in. Files and directories only. It was called `apply_to_children`,
    # which is close to the opposite of what it does — nothing here walks the
    # tree, and the flag cuts inheritance from above rather than pushing
    # anything down.
    protected: bool = False


class CloseFileRequest(BaseModel):
    """Close one file another session has open."""

    file_id: int = Field(ge=0)


class AccountCreateRequest(BaseModel):
    """A new local account on a standalone server."""

    name: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    full_name: str | None = Field(default=None, max_length=256)
    description: str | None = Field(default=None, max_length=256)
    disabled: bool = False
    password_never_expires: bool = False

    @field_validator("name", mode="after")
    @classmethod
    def _usable_name(cls, value: str) -> str:
        name = value.strip()
        forbidden = set('\\/:*?"<>|[];,+=') & set(name)
        if forbidden:
            raise ValueError(f"the account name must not contain {' '.join(sorted(forbidden))}")
        return name


class AccountUpdateRequest(BaseModel):
    """A change to a local account. Only what is sent is changed."""

    full_name: str | None = Field(default=None, max_length=256)
    description: str | None = Field(default=None, max_length=256)
    disabled: bool | None = None
    password_never_expires: bool | None = None


class PasswordRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class MembershipRequest(BaseModel):
    """Add or remove group members, by SID."""

    add: list[str] = Field(default_factory=list)
    remove: list[str] = Field(default_factory=list)


class LookupRequest(BaseModel):
    """Resolve names to SIDs, for the permission editor's object picker."""

    names: list[str] = Field(default_factory=list, max_length=64)
    sids: list[str] = Field(default_factory=list, max_length=64)


def as_dict(model: BaseModel) -> dict[str, Any]:
    """Only the fields that were actually sent.

    ``exclude_unset`` is what makes a partial update partial: without it, every
    unmentioned field arrives as its default and a request that meant to change
    a comment would also switch browsing off.
    """
    return model.model_dump(exclude_unset=True)
