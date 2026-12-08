"""The lock the image installs from agrees with what pyproject.toml declares.

The image installs its dependencies with ``pip install --require-hashes -r
backend/requirements.lock``: exactly those versions, byte for byte. That is
only worth something while the lock still satisfies what the project says it
needs — a floor raised in pyproject.toml and forgotten in the lock would ship
the old version anyway, and nothing would say so.

So two things are checked, and deliberately not a third:

* every runtime dependency declared in pyproject.toml has a pin in the lock
  that its specifier accepts;
* every pin in the lock carries at least one hash, so --require-hashes can
  hold the build to it.

What is not checked is whether the lock is the *newest* resolution. Doing that
would mean re-resolving against PyPI on every push and failing whenever
anything upstream released — which is noise, not a finding. Newer versions
come in by regenerating the lock, deliberately:

    uv pip compile backend/pyproject.toml --generate-hashes --python-version 3.13 \\
        --python-platform x86_64-unknown-linux-gnu -o backend/requirements.lock

The build tools have a lock of their own, backend/build-requirements.lock,
held to ``[build-system] requires`` the same way. It is regenerated with:

    printf 'setuptools>=68\nwheel\n' | uv pip compile - --generate-hashes \
        --python-version 3.13 --python-platform x86_64-unknown-linux-gnu \
        -o backend/build-requirements.lock

Needs ``packaging``, which the lint job has through pip-audit.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "backend" / "pyproject.toml"
LOCK = ROOT / "backend" / "requirements.lock"
# What builds the project inside the image: [build-system] requires, pinned.
# The image installs it with --require-hashes and then builds with
# --no-index --no-build-isolation, so this lock is all the build may use.
BUILD_LOCK = ROOT / "backend" / "build-requirements.lock"

# The image: Debian trixie, Python 3.13, amd64. Markers are judged for it.
TARGET = {
    "python_version": "3.13",
    "python_full_version": "3.13.5",
    "sys_platform": "linux",
    "platform_system": "Linux",
    "platform_machine": "x86_64",
    "os_name": "posix",
    "implementation_name": "cpython",
    "platform_python_implementation": "CPython",
    "extra": "",
}

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")


def pins(text: str) -> tuple[dict[str, str], list[str]]:
    """The pinned versions by canonical name, and the pins without a hash."""
    found: dict[str, str] = {}
    unhashed: list[str] = []
    current: str | None = None
    hashed = False
    for line in text.splitlines():
        stripped = line.strip()
        match = _PIN.match(stripped)
        if match:
            if current is not None and not hashed:
                unhashed.append(current)
            current = canonicalize_name(match.group(1))
            found[current] = match.group(2)
            hashed = False
        elif stripped.startswith("--hash="):
            hashed = True
    if current is not None and not hashed:
        unhashed.append(current)
    return found, unhashed


def problems() -> list[str]:
    declared = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["dependencies"]
    if not LOCK.exists():
        return [f"{LOCK.relative_to(ROOT)} is missing; the image installs from it"]
    locked, unhashed = pins(LOCK.read_text(encoding="utf-8"))

    found: list[str] = []
    for text in declared:
        requirement = Requirement(text)
        if requirement.marker is not None and not requirement.marker.evaluate(TARGET):
            continue
        name = canonicalize_name(requirement.name)
        version = locked.get(name)
        if version is None:
            found.append(f"{requirement.name} is declared and not in the lock")
        elif not requirement.specifier.contains(Version(version), prereleases=True):
            found.append(
                f"{requirement.name}: the lock has {version}, pyproject.toml asks for "
                f"{requirement.specifier}"
            )
    for name in unhashed:
        found.append(f"{name} is pinned without a hash; --require-hashes would refuse the build")
    return found + build_problems(locked)


def build_problems(runtime: dict[str, str]) -> list[str]:
    """The same two questions for the build tools, and a third.

    The third: no build tool may also be a runtime dependency. The image
    uninstalls the build tools by name once the project is built, and a
    package that is in both locks would be removed from under the application.
    """
    requires = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["build-system"]["requires"]
    if not BUILD_LOCK.exists():
        return [f"{BUILD_LOCK.relative_to(ROOT)} is missing; the image builds from it"]
    locked, unhashed = pins(BUILD_LOCK.read_text(encoding="utf-8"))

    found: list[str] = []
    for text in requires:
        requirement = Requirement(text)
        name = canonicalize_name(requirement.name)
        version = locked.get(name)
        if version is None:
            found.append(f"{requirement.name} is a build requirement and not in the build lock")
        elif not requirement.specifier.contains(Version(version), prereleases=True):
            found.append(
                f"{requirement.name}: the build lock has {version}, pyproject.toml asks for "
                f"{requirement.specifier}"
            )
    for name in unhashed:
        found.append(f"{name} is pinned in the build lock without a hash")
    for name in sorted(set(locked) & set(runtime)):
        found.append(
            f"{name} is in both locks; the image removes the build tools after the build"
        )

    # The Dockerfile names what it removes. A tool added to the lock and not to
    # that line would stay in the image.
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    removed = re.search(r"pip uninstall -y ([^\n\\&]+)", dockerfile)
    named = set(removed.group(1).split()) if removed else set()
    for name in sorted(set(locked) - {canonicalize_name(item) for item in named}):
        found.append(f"{name} is in the build lock and the Dockerfile does not uninstall it")
    return found


def main() -> int:
    found = problems()
    if found:
        print("The lock and pyproject.toml disagree:\n", file=sys.stderr)
        for problem in found:
            print(f"  - {problem}", file=sys.stderr)
        print(
            "\nRegenerate the lock (the command is at the top of scripts/check_lock.py).",
            file=sys.stderr,
        )
        return 1
    locked, _ = pins(LOCK.read_text(encoding="utf-8"))
    print(f"lock agrees with pyproject.toml — {len(locked)} pins, all hashed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
