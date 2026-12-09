"""The share options srvsvc does not know about.

srvsvc carries a share's name, path, comment and a couple of counters. Almost
everything that makes a Samba share what it is — read-only, browseable, who may
connect, the recycle bin, shadow copies, auditing, the masks new files get — is
an smb.conf option, and there is no RPC interface for smb.conf. There is one for
the registry, and Samba can read its configuration from there; that is what
:mod:`samfscon.srv.registry` writes and what this module describes.

**A curated catalogue, not the whole manual.** smb.conf has several hundred
per-share options and a console that offered a free-text field for all of them
would be a worse `vi`. What is here is what a file server actually gets
configured with, each with a type the interface can render as a control and a
sentence saying what it does. Anything outside the catalogue can still be read
and shown — a server configured by hand is not wrong — it just cannot be
invented in a form.

Validation happens here rather than at the server, for one reason: Samba
accepts a nonsense value for many options and simply behaves oddly afterwards.
``create mask = 999`` is not an error to the parser and is not what anyone
meant. Refusing it here, with the reason, is the only place that refusal can be
useful.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from samfscon.core.errors import InvalidRequest

# What kind of control the interface should draw, and how the value is checked.
TYPE_BOOL = "bool"
TYPE_TEXT = "text"
TYPE_LIST = "list"
TYPE_MODE = "mode"  # an octal permission mask
TYPE_INT = "int"
TYPE_CHOICE = "choice"

# Where the option belongs in the interface. The groups are the tabs.
GROUP_BASIC = "basic"
GROUP_ACCESS = "access"
GROUP_FILES = "files"
GROUP_VFS = "vfs"
GROUP_ADVANCED = "advanced"

_MODE_RE = re.compile(r"^0?[0-7]{3,4}$")
_YES = {"yes", "true", "1", "on"}
_NO = {"no", "false", "0", "off"}


@dataclass(frozen=True)
class Option:
    """One smb.conf option, as the interface should present it."""

    name: str
    type: str
    group: str
    # What Samba does when the option is absent. Shown as the placeholder, so
    # an empty field reads as "the server's default" rather than as "empty".
    default: str | None = None
    choices: tuple[str, ...] = ()
    # One sentence. Long enough to say what it does, short enough to sit under
    # a form field without becoming a manual page.
    doc: str = ""
    doc_de: str = ""
    # Options that only mean anything when a VFS module is loaded. The
    # interface greys them out until it is, rather than letting somebody
    # configure a recycle bin that is not running.
    requires_vfs: str | None = None


CATALOGUE: tuple[Option, ...] = (
    # -- the first tab -------------------------------------------------------
    Option(
        name="read only",
        type=TYPE_BOOL,
        group=GROUP_BASIC,
        default="yes",
        doc="Whether the share refuses every write, whatever the file permissions say.",
        doc_de="Ob die Freigabe jeden Schreibzugriff ablehnt, unabhängig von den Dateirechten.",
    ),
    Option(
        name="browseable",
        type=TYPE_BOOL,
        group=GROUP_BASIC,
        default="yes",
        doc="Whether the share appears in network browsing. Hiding it is not access control.",
        doc_de=(
            "Ob die Freigabe beim Durchsuchen des Netzes erscheint. "
            "Verstecken ist keine Zugriffskontrolle."
        ),
    ),
    Option(
        name="guest ok",
        type=TYPE_BOOL,
        group=GROUP_BASIC,
        default="no",
        doc="Whether connecting without a password is allowed. Rarely what anyone wants.",
        doc_de=(
            "Ob eine Verbindung ohne Passwort erlaubt ist. Fast nie das, was gemeint war."
        ),
    ),
    Option(
        name="available",
        type=TYPE_BOOL,
        group=GROUP_BASIC,
        default="yes",
        doc="Set to no to switch the share off without deleting its configuration.",
        doc_de=(
            "Auf „nein“ setzen, um die Freigabe abzuschalten, ohne ihre Konfiguration "
            "zu löschen."
        ),
    ),
    # -- who may connect -----------------------------------------------------
    Option(
        name="valid users",
        type=TYPE_LIST,
        group=GROUP_ACCESS,
        doc=(
            "Only these accounts and groups may connect at all. A group is written "
            "with a leading @. Empty means everyone the file permissions allow."
        ),
        doc_de=(
            "Nur diese Konten und Gruppen dürfen sich überhaupt verbinden. Eine Gruppe "
            "wird mit führendem @ geschrieben. Leer heißt: alle, die die Dateirechte "
            "zulassen."
        ),
    ),
    Option(
        name="invalid users",
        type=TYPE_LIST,
        group=GROUP_ACCESS,
        doc="These accounts are refused even when everything else would allow them.",
        doc_de=(
            "Diese Konten werden abgewiesen, auch wenn alles andere sie zulassen würde."
        ),
    ),
    Option(
        name="write list",
        type=TYPE_LIST,
        group=GROUP_ACCESS,
        doc="Accounts that may write even on a read-only share.",
        doc_de="Konten, die auch auf einer nur lesbaren Freigabe schreiben dürfen.",
    ),
    Option(
        name="read list",
        type=TYPE_LIST,
        group=GROUP_ACCESS,
        doc="Accounts that may only read, even on a writable share.",
        doc_de="Konten, die nur lesen dürfen, auch auf einer beschreibbaren Freigabe.",
    ),
    Option(
        name="hosts allow",
        type=TYPE_LIST,
        group=GROUP_ACCESS,
        doc="Addresses or networks that may connect. Everything else is refused.",
        doc_de="Adressen oder Netze, die sich verbinden dürfen. Alles andere wird abgewiesen.",
    ),
    Option(
        name="hosts deny",
        type=TYPE_LIST,
        group=GROUP_ACCESS,
        doc="Addresses or networks that are refused. Checked after hosts allow.",
        doc_de="Adressen oder Netze, die abgewiesen werden. Wird nach „hosts allow“ geprüft.",
    ),
    Option(
        name="max connections",
        type=TYPE_INT,
        group=GROUP_ACCESS,
        default="0",
        doc="How many clients may be connected at once. 0 means no limit.",
        doc_de="Wie viele Clients gleichzeitig verbunden sein dürfen. 0 heißt: unbegrenzt.",
    ),
    # -- what files look like ------------------------------------------------
    Option(
        name="create mask",
        type=TYPE_MODE,
        group=GROUP_FILES,
        default="0744",
        doc="The most permissive Unix mode a new file may get.",
        doc_de="Die weitesten Unix-Rechte, die eine neue Datei bekommen darf.",
    ),
    Option(
        name="directory mask",
        type=TYPE_MODE,
        group=GROUP_FILES,
        default="0755",
        doc="The most permissive Unix mode a new directory may get.",
        doc_de="Die weitesten Unix-Rechte, die ein neues Verzeichnis bekommen darf.",
    ),
    Option(
        name="force create mode",
        type=TYPE_MODE,
        group=GROUP_FILES,
        default="0000",
        doc="Bits every new file gets, whatever the client asked for.",
        doc_de="Bits, die jede neue Datei bekommt, unabhängig vom Wunsch des Clients.",
    ),
    Option(
        name="force directory mode",
        type=TYPE_MODE,
        group=GROUP_FILES,
        default="0000",
        doc="Bits every new directory gets, whatever the client asked for.",
        doc_de="Bits, die jedes neue Verzeichnis bekommt, unabhängig vom Wunsch des Clients.",
    ),
    Option(
        name="force user",
        type=TYPE_TEXT,
        group=GROUP_FILES,
        doc=(
            "Every connection acts as this Unix account. Convenient and blunt: "
            "the file permissions then no longer tell people apart."
        ),
        doc_de=(
            "Jede Verbindung handelt als dieses Unix-Konto. Bequem und grob: die "
            "Dateirechte unterscheiden die Benutzer dann nicht mehr."
        ),
    ),
    Option(
        name="force group",
        type=TYPE_TEXT,
        group=GROUP_FILES,
        doc="Every connection acts with this Unix group as its primary one.",
        doc_de="Jede Verbindung handelt mit dieser Unix-Gruppe als primärer Gruppe.",
    ),
    Option(
        name="hide unreadable",
        type=TYPE_BOOL,
        group=GROUP_FILES,
        default="no",
        doc="Leave out of listings what the user may not read. Costs a stat per entry.",
        doc_de=(
            "Aus Auflistungen weglassen, was der Benutzer nicht lesen darf. "
            "Kostet einen stat-Aufruf pro Eintrag."
        ),
    ),
    Option(
        name="veto files",
        type=TYPE_TEXT,
        group=GROUP_FILES,
        doc=(
            "Patterns of files that do not exist as far as clients are concerned, "
            "separated by slashes: /.DS_Store/Thumbs.db/"
        ),
        doc_de=(
            "Muster für Dateien, die es für Clients nicht gibt, durch Schrägstriche "
            "getrennt: /.DS_Store/Thumbs.db/"
        ),
    ),
    Option(
        name="follow symlinks",
        type=TYPE_BOOL,
        group=GROUP_FILES,
        default="yes",
        doc="Whether symlinks are followed. Turning it off is a containment measure.",
        doc_de=(
            "Ob symbolischen Links gefolgt wird. Abschalten ist eine Eingrenzungsmaßnahme."
        ),
    ),
    # -- modules -------------------------------------------------------------
    Option(
        name="vfs objects",
        type=TYPE_LIST,
        group=GROUP_VFS,
        doc=(
            "Modules layered over the file system, in order. The order matters: "
            "each sees what the one before it passed on."
        ),
        doc_de=(
            "Module, die über das Dateisystem gelegt werden, in dieser Reihenfolge. "
            "Die Reihenfolge zählt: jedes sieht, was das vorige durchgereicht hat."
        ),
    ),
    Option(
        name="recycle:repository",
        type=TYPE_TEXT,
        group=GROUP_VFS,
        default=".recycle",
        requires_vfs="recycle",
        doc="Where deleted files go, relative to the share root.",
        doc_de="Wohin gelöschte Dateien wandern, relativ zur Wurzel der Freigabe.",
    ),
    Option(
        name="recycle:keeptree",
        type=TYPE_BOOL,
        group=GROUP_VFS,
        default="no",
        requires_vfs="recycle",
        doc="Keep the directory structure inside the recycle bin.",
        doc_de="Die Verzeichnisstruktur im Papierkorb erhalten.",
    ),
    Option(
        name="recycle:versions",
        type=TYPE_BOOL,
        group=GROUP_VFS,
        default="no",
        requires_vfs="recycle",
        doc="Keep several deleted versions of the same name instead of overwriting.",
        doc_de=(
            "Mehrere gelöschte Fassungen desselben Namens behalten, statt zu überschreiben."
        ),
    ),
    Option(
        name="recycle:exclude",
        type=TYPE_LIST,
        group=GROUP_VFS,
        requires_vfs="recycle",
        doc="Patterns that are deleted outright rather than moved to the bin.",
        doc_de="Muster, die sofort gelöscht statt in den Papierkorb verschoben werden.",
    ),
    Option(
        name="recycle:maxsize",
        type=TYPE_INT,
        group=GROUP_VFS,
        default="0",
        requires_vfs="recycle",
        doc="Files larger than this many bytes are deleted outright. 0 means no limit.",
        doc_de=(
            "Dateien über dieser Größe in Bytes werden sofort gelöscht. 0 heißt: keine Grenze."
        ),
    ),
    Option(
        name="shadow:snapdir",
        type=TYPE_TEXT,
        group=GROUP_VFS,
        default=".snapshots",
        requires_vfs="shadow_copy2",
        doc="Where the snapshots live, so Windows can offer 'Previous Versions'.",
        doc_de=(
            "Wo die Snapshots liegen, damit Windows „Vorgängerversionen“ anbieten kann."
        ),
    ),
    Option(
        name="shadow:format",
        type=TYPE_TEXT,
        group=GROUP_VFS,
        default="@GMT-%Y.%m.%d-%H.%M.%S",
        requires_vfs="shadow_copy2",
        doc="How a snapshot directory's name encodes its timestamp.",
        doc_de="Wie der Name eines Snapshot-Verzeichnisses seinen Zeitstempel kodiert.",
    ),
    Option(
        name="shadow:sort",
        type=TYPE_CHOICE,
        group=GROUP_VFS,
        choices=("asc", "desc"),
        default="desc",
        requires_vfs="shadow_copy2",
        doc="The order snapshots are offered in.",
        doc_de="Die Reihenfolge, in der Snapshots angeboten werden.",
    ),
    Option(
        name="full_audit:success",
        type=TYPE_LIST,
        group=GROUP_VFS,
        requires_vfs="full_audit",
        doc="Which successful operations are logged, e.g. open unlink rename rmdir.",
        doc_de=(
            "Welche erfolgreichen Vorgänge protokolliert werden, z. B. open unlink "
            "rename rmdir."
        ),
    ),
    Option(
        name="full_audit:failure",
        type=TYPE_LIST,
        group=GROUP_VFS,
        requires_vfs="full_audit",
        doc="Which failed operations are logged.",
        doc_de="Welche fehlgeschlagenen Vorgänge protokolliert werden.",
    ),
    Option(
        name="full_audit:facility",
        type=TYPE_TEXT,
        group=GROUP_VFS,
        default="USER",
        requires_vfs="full_audit",
        doc="The syslog facility the audit lines go to.",
        doc_de="Die syslog-Facility, in die die Protokollzeilen gehen.",
    ),
    Option(
        name="full_audit:priority",
        type=TYPE_TEXT,
        group=GROUP_VFS,
        default="NOTICE",
        requires_vfs="full_audit",
        doc="The syslog priority the audit lines go to.",
        doc_de="Die syslog-Priorität, mit der die Protokollzeilen geschrieben werden.",
    ),
    # -- the rest ------------------------------------------------------------
    Option(
        name="inherit acls",
        type=TYPE_BOOL,
        group=GROUP_ADVANCED,
        default="no",
        doc="New files and directories inherit the parent's ACL rather than the masks.",
        doc_de=(
            "Neue Dateien und Verzeichnisse erben die ACL des übergeordneten "
            "Verzeichnisses statt der Masken."
        ),
    ),
    Option(
        name="inherit permissions",
        type=TYPE_BOOL,
        group=GROUP_ADVANCED,
        default="no",
        doc="New entries inherit the parent's Unix mode instead of using the masks.",
        doc_de=(
            "Neue Einträge erben die Unix-Rechte des übergeordneten Verzeichnisses, "
            "statt die Masken zu benutzen."
        ),
    ),
    Option(
        name="inherit owner",
        type=TYPE_CHOICE,
        group=GROUP_ADVANCED,
        choices=("no", "windows and unix", "unix only"),
        default="no",
        doc="New entries take the parent directory's owner rather than the creator's.",
        doc_de=(
            "Neue Einträge übernehmen den Besitzer des übergeordneten Verzeichnisses "
            "statt den des Erzeugers."
        ),
    ),
    Option(
        name="access based share enum",
        type=TYPE_BOOL,
        group=GROUP_ADVANCED,
        default="no",
        doc="Hide the share from anyone who could not open it anyway.",
        doc_de="Die Freigabe vor allen verbergen, die sie ohnehin nicht öffnen könnten.",
    ),
    Option(
        name="store dos attributes",
        type=TYPE_BOOL,
        group=GROUP_ADVANCED,
        default="yes",
        doc="Keep the DOS attribute bits in an extended attribute rather than in the mode.",
        doc_de=(
            "Die DOS-Attributbits in einem erweiterten Attribut halten statt in den "
            "Unix-Rechten."
        ),
    ),
    Option(
        name="strict allocate",
        type=TYPE_BOOL,
        group=GROUP_ADVANCED,
        default="no",
        doc="Allocate the blocks for a file up front. Slower, but no sparse files.",
        doc_de=(
            "Die Blöcke einer Datei sofort belegen. Langsamer, dafür keine "
            "Sparse-Dateien."
        ),
    ),
)

BY_NAME: dict[str, Option] = {option.name: option for option in CATALOGUE}

# Options the interface gives their own field, on the first tab, because every
# console does. They are ordinary registry values like all the others — this
# set exists so the generic option list does not show them a second time, not
# because anything else writes them.
SHOWN_SEPARATELY = frozenset({"path", "comment"})

# Kept under its old name for the validator, which still refuses them as
# free-form options: they have a route through the interface already, and two
# routes to one value is two routes that can disagree.
SRVSVC_OWNED = SHOWN_SEPARATELY


# Options that make the server run something, or read configuration from
# somewhere else. Never written by this console, whoever asks.
#
# The account could set them anyway — `net rpc conf setparm` reaches the same
# registry key — so this is not a privilege boundary. It is about what a flaw at
# the *session* boundary is worth. With these writable through the API, any
# future cross-site request or script injection in this console is one POST
# away from a command running as root on the file server (`root preexec` runs
# when anybody connects to the share). Without them it is a configuration
# change, which is bad and bounded.
#
# Compared with whitespace removed, because that is how Samba compares option
# names: `rootpreexec` and `root  preexec` are the same option to the parser.
# `exec` is Samba's synonym for `preexec`.
_RUNS_COMMANDS = (
    "preexec",
    "exec",
    "root preexec",
    "postexec",
    "root postexec",
    "magic script",
    "magic output",
    "admin users",
    "include",
    "copy",
    "config file",
    "dfree command",
    "print command",
    "lpq command",
    "lprm command",
    "lppause command",
    "lpresume command",
    "queuepause command",
    "queueresume command",
)


def _squeeze(name: str) -> str:
    return "".join(name.lower().replace("_", " ").split())


_RUNS_COMMANDS_SQUEEZED = frozenset(_squeeze(name) for name in _RUNS_COMMANDS)


# The list above is the options Samba itself defines. Modules define their own,
# under names this console cannot enumerate — `virusfilter:infected file
# command`, `tsmsm:hsm script` — and those run a program just the same. They
# are caught by what such options are called: no option in the catalogue has
# one of these words in its name, and one that is refused wrongly can still be
# set at the server's shell, which is the direction to be wrong in.
_COMMAND_WORDS = ("command", "script", "exec", "program")

# An option name, as far as this console will write one: letters, digits,
# spaces, and the punctuation module options use. Nothing else — in particular
# no control character. A name ending in NUL is a different string to every
# check here and, if the RPC binding cuts a string at NUL, the same option to
# the server.
_OPTION_NAME_RE = re.compile(r"^[A-Za-z0-9 _:.\-]+$")

# A VFS module, optionally with an instance name: `recycle`, `shadow_copy2`,
# `full_audit:archive`. Samba loads a module name that is a path as that file,
# so a path here is a shared object of somebody's choosing loaded into smbd —
# `root preexec` by another route.
_VFS_MODULE_RE = re.compile(r"^[A-Za-z0-9_]+(?::[A-Za-z0-9_.\-]+)?$")


# One spelling per option, whatever was sent. Samba compares option names
# without regard to case or white space, so `vfsobjects`, `vfs  objects` and
# `VFS Objects` are one option to the server. An underscore it does not skip;
# the squeezed form does, which only makes the lookup and the deny list match
# more than Samba would. Compared as written, each was a
# different name here: not in the catalogue, therefore "unknown", therefore
# written as sent with none of the catalogue's checks on its value. That is how
# a path got past the `vfs objects` check under a name spelled without its
# space. Every lookup goes through the squeezed form, and what is written is
# the catalogue's own spelling.
#
# Samba's synonyms are a second way to spell an option, and the ones that
# matter for a check are listed. `vfs object` is one.
_SYNONYMS = {"vfs object": "vfs objects"}

_CANONICAL: dict[str, str] = {
    **{_squeeze(name): name for name in (*BY_NAME, *SRVSVC_OWNED)},
    **{_squeeze(synonym): name for synonym, name in _SYNONYMS.items()},
}


def canonical_name(raw: str) -> str:
    """The name an option is known by here, for any spelling Samba accepts.

    A catalogued option comes back in the catalogue's spelling. Anything else
    comes back lower-cased, with underscores as spaces unless it is a module's
    option — the rule, and the reason, are registry.normalise_option's, and a
    test holds the two together.
    """
    known = _CANONICAL.get(_squeeze(raw))
    if known is not None:
        return known
    name = raw.strip().lower()
    if ":" in name:
        return name
    return name.replace("_", " ")


def stored_vfs_objects(stored: dict[str, str]) -> str:
    """The `vfs objects` value of a share, under whatever spelling it is stored.

    Joined if there is more than one: a key written by `net conf` or by hand
    need not be spelled the way this console writes it.
    """
    return " ".join(
        value
        for name, value in stored.items()
        if canonical_name(name) == "vfs objects" and (value or "").strip()
    )


def runs_commands(name: str) -> bool:
    """Whether *name* is an option that executes or includes something."""
    squeezed = _squeeze(name)
    return squeezed in _RUNS_COMMANDS_SQUEEZED or any(
        word in squeezed for word in _COMMAND_WORDS
    )


def unloadable_vfs_modules(value: str) -> list[str]:
    """The entries of a `vfs objects` value that are not plain module names."""
    return [
        item
        for item in re.split(r"[,\s]+", value or "")
        if item and not _VFS_MODULE_RE.fullmatch(item)
    ]


# Share names Samba will not accept, and two it accepts but SAMFSCON will not
# touch: IPC$ and ADMIN$ are the server's own, and a console that offers to
# redefine them is offering to lock its user out. `global` is the one that
# matters most: it is a section of the same registry, and a share operation
# reaching it would be editing the server's settings past every guard the
# settings view has.
RESERVED_SHARES = frozenset({"ipc$", "admin$", "global", "printers", "print$"})

# The characters SMB itself cannot carry in a share name.
_FORBIDDEN_IN_NAME = frozenset('\\/:*?"<>|')


def share_name_problem(name: str) -> str | None:
    """Why *name* cannot be a share this console manages, or None.

    One rule for creating, changing and deleting. It used to be applied only
    when creating; the other two relied on the server refusing the name.
    """
    text = name.strip()
    if not text:
        return "the share name is empty"
    if text.lower() in RESERVED_SHARES:
        return f"{text} is reserved by the server"
    forbidden = _FORBIDDEN_IN_NAME & set(text)
    if forbidden:
        return f"the share name must not contain {' '.join(sorted(forbidden))}"
    if any(ord(char) < 32 for char in text):
        return "the share name must not contain control characters"
    return None


@dataclass
class ShareOptions:
    """A share's stored options, split into what we know and what we do not."""

    known: dict[str, str] = field(default_factory=dict)
    # Options the server has that the catalogue does not describe. Shown
    # read-only rather than hidden: a share configured by hand is not wrong,
    # and hiding half its configuration would make this console a liar.
    extra: dict[str, str] = field(default_factory=dict)

    def describe(self) -> dict[str, Any]:
        return {"known": dict(self.known), "extra": dict(self.extra)}


def split(stored: dict[str, str]) -> ShareOptions:
    """Sort what the registry holds into catalogued and uncatalogued."""
    result = ShareOptions()
    for name, value in stored.items():
        if name in BY_NAME:
            result.known[name] = value
        elif name in SRVSVC_OWNED:
            continue  # srvsvc reports these; showing them twice invites disagreement
        else:
            result.extra[name] = value
    return result


def describe_catalogue(language: str = "en") -> list[dict[str, Any]]:
    """The catalogue, for the interface to build its forms from."""
    return [
        {
            "name": option.name,
            "type": option.type,
            "group": option.group,
            "default": option.default,
            "choices": list(option.choices),
            "doc": option.doc_de if language == "de" and option.doc_de else option.doc,
            "requires_vfs": option.requires_vfs,
        }
        for option in CATALOGUE
    ]


def validate(options: dict[str, str | None]) -> dict[str, str | None]:
    """Check and normalise what a form sent.

    Returns the values as Samba should store them. Raises on the first one that
    cannot mean anything — with the option's name and what was wrong with it,
    because "invalid request" against a form of thirty fields is not an error
    message, it is a puzzle.

    Values for options outside the catalogue pass through unchanged. Refusing
    them would make this console unable to preserve a configuration it did not
    write, which is worse than not validating them. The exception is the
    options that run commands — see ``_RUNS_COMMANDS``. Those are refused
    whatever their value; removing one is always allowed.
    """
    checked: dict[str, str | None] = {}

    for raw_name, value in options.items():
        if not raw_name.strip():
            continue
        # Before anything is compared: every check below is a comparison of
        # names, and a name with something invisible in it passes them all.
        if not _OPTION_NAME_RE.fullmatch(raw_name) or len(raw_name) > 128:
            raise InvalidRequest(
                "This is not the name of an option.",
                code="invalid_option_name",
                hint="Letters, digits, spaces and : . - _ only.",
                context={"option": raw_name},
            )
        name = canonical_name(raw_name)
        if name in SRVSVC_OWNED:
            raise InvalidRequest(
                f"{name!r} is set through the share itself, not through its options.",
                code="option_not_editable",
                context={"option": name},
            )

        if value is None:
            checked[name] = None  # a deletion needs no checking
            continue

        if runs_commands(name):
            raise InvalidRequest(
                f"{name!r} makes the server run a command, and is not set from here.",
                code="option_runs_commands",
                hint=(
                    "Set it in the server's own configuration, by somebody at "
                    "its shell. SAMFSCON will remove such an option, and will "
                    "not write one."
                ),
                context={"option": name},
            )

        option = BY_NAME.get(name)
        if option is None:
            checked[name] = value.strip()
            continue

        checked[name] = _validate_one(option, value)
        if name == "vfs objects":
            paths = unloadable_vfs_modules(checked[name] or "")
            if paths:
                raise InvalidRequest(
                    "A VFS module is named, not given as a path.",
                    code="vfs_module_not_a_name",
                    hint=(
                        "Samba loads a module given as a path from that file. "
                        "Name an installed module — recycle, shadow_copy2, "
                        "full_audit — optionally as module:instance."
                    ),
                    context={"option": name, "modules": paths},
                )

    return checked


def _validate_one(option: Option, value: str) -> str:
    return validate_value(option.name, option.type, option.choices, value)


def validate_value(name: str, type: str, choices: Sequence[str], value: str) -> str:
    """Normalise one option value, or refuse it.

    Primitives rather than an :class:`Option`, so the settings catalogue can
    reach it without ``globalconf.GlobalOption`` having to inherit from this
    module's dataclass and pick up a coupling neither of them wants. One
    normaliser and not two, because two would let ``Yes`` round-trip
    differently between the share sheet and the settings sheet.
    """
    text = value.strip()

    if type == TYPE_BOOL:
        lowered = text.lower()
        if lowered in _YES:
            return "yes"
        if lowered in _NO:
            return "no"
        raise InvalidRequest(
            f"{name!r} takes yes or no.",
            code="invalid_option_value",
            context={"option": name, "value": value},
        )

    if type == TYPE_MODE:
        if not _MODE_RE.match(text):
            raise InvalidRequest(
                f"{name!r} takes an octal permission mask such as 0750.",
                code="invalid_option_value",
                context={"option": name, "value": value},
            )
        # Normalised to four digits, the way smb.conf writes them, so a value
        # that came back from the server compares equal to the one sent.
        return text.zfill(4) if not text.startswith("0") else text.rjust(4, "0")

    if type == TYPE_INT:
        try:
            number = int(text)
        except ValueError as exc:
            raise InvalidRequest(
                f"{name!r} takes a number.",
                code="invalid_option_value",
                context={"option": name, "value": value},
            ) from exc
        if number < 0:
            raise InvalidRequest(
                f"{name!r} cannot be negative.",
                code="invalid_option_value",
                context={"option": name, "value": value},
            )
        return str(number)

    if type == TYPE_CHOICE:
        # Matched without regard to case, and returned in the catalogue's own
        # spelling rather than lower-cased. Behaviour-preserving for the share
        # options, whose choices are all lower case already, and correct for
        # the globals: SMB3_11 stored as smb3_11 is the same value to the
        # parser and a different one to every document and every `net conf
        # list` output somebody compares it against.
        for choice in choices:
            if choice.lower() == text.lower():
                return choice
        raise InvalidRequest(
            f"{name!r} takes one of: {', '.join(choices)}.",
            code="invalid_option_value",
            context={"option": name, "value": value, "allowed": list(choices)},
        )

    if type == TYPE_LIST:
        # Samba separates these with spaces, and accepts commas. Normalised to
        # spaces so a value written here reads the same as one `net conf` shows.
        items = [item for item in re.split(r"[,\s]+", text) if item]
        return " ".join(items)

    return text


def vfs_modules(options: dict[str, str]) -> list[str]:
    """The VFS modules a share has loaded, in order.

    Used by the interface to grey out the options that depend on one. A recycle
    bin configured on a share without the module is not an error anyone gets
    told about — it simply never runs.
    """
    raw = stored_vfs_objects(options)
    return [item for item in re.split(r"[,\s]+", raw) if item]
