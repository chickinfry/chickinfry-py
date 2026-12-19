#!/usr/bin/env python3
"""Assert the publishable file set of one wheel and one sdist.

The allowlist is the public boundary of the package: runtime sources, package
metadata, and legal files. Any other entry fails the build instead of reaching
the registry.
"""

from __future__ import annotations

import sys
import tarfile
import zipfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NoReturn

PACKAGE = "chickinfry"
LEGAL = {"LICENSE", "LICENSE.txt", "README.md"}
ROOT_METADATA = {"pyproject.toml", "PKG-INFO", "requirements-dev.txt", ".gitignore"}


def fail(message: str) -> NoReturn:
    raise ValueError(message)


def check_path(name: str) -> None:
    if "\\" in name or any(part in ("", ".", "..") for part in name.split("/")):
        fail("noncanonical package path")


def wheel_allowed(name: str) -> bool:
    if name in LEGAL:
        return True
    if name.startswith(PACKAGE + "/"):
        return True
    if name.startswith(PACKAGE + "-") and ".dist-info/" in name:
        return True
    return False


def sdist_allowed(name: str) -> bool:
    if name in ROOT_METADATA or name in LEGAL:
        return True
    return name.startswith("src/" + PACKAGE + "/")


def wheel_entries(path: Path) -> Iterator[str]:
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            name = entry.filename
            check_path(name)
            if not wheel_allowed(name):
                fail("unexpected wheel entry: " + name)
            yield name


def sdist_entries(path: Path) -> Iterator[str]:
    with tarfile.open(path, mode="r:gz") as archive:
        roots: set[str] = set()
        for member in archive:
            name = member.name.rstrip("/")
            check_path(name)
            if not member.isfile():
                fail("nonregular sdist entry")
            roots.add(name.split("/", 1)[0])
            yield name
    if len(roots) != 1:
        fail("sdist must contain exactly one top-level directory")


def relative_sdist_names(path: Path) -> Iterator[str]:
    for name in sdist_entries(path):
        relative = name.split("/", 1)[1] if "/" in name else ""
        if not relative:
            fail("sdist entry outside the top-level directory")
        if not sdist_allowed(relative):
            fail("unexpected sdist entry: " + relative)
        yield relative


def distribution_files(directory: Path) -> tuple[Path, Path]:
    if not directory.is_dir():
        fail("expected a distribution directory")
    entries = sorted(directory.iterdir())
    wheels: list[Path] = []
    sdists: list[Path] = []
    extras: list[str] = []
    for entry in entries:
        if entry.is_symlink() or not entry.is_file():
            fail("unexpected nonregular distribution entry: " + entry.name)
        if not entry.name.startswith(".") and entry.name.endswith(".whl"):
            wheels.append(entry)
        elif not entry.name.startswith(".") and entry.name.endswith(".tar.gz"):
            sdists.append(entry)
        else:
            extras.append(entry.name)
    if extras:
        fail("unexpected distribution entries: " + ", ".join(extras))
    if len(wheels) != 1:
        fail("expected exactly one *.whl")
    if len(sdists) != 1:
        fail("expected exactly one *.tar.gz")
    if len(entries) != 2:
        fail("expected exactly one wheel and one sdist")
    return wheels[0], sdists[0]


def main(argv: Sequence[str]) -> None:
    if len(argv) != 2:
        fail("usage: assert_dist.py DIST_DIRECTORY")
    directory = Path(argv[1])
    wheel, sdist = distribution_files(directory)
    names = list(wheel_entries(wheel))
    if not any(name.startswith(PACKAGE + "/") for name in names):
        fail("wheel does not contain the package")
    relative = list(relative_sdist_names(sdist))
    if not any(name.startswith("src/" + PACKAGE + "/") for name in relative):
        fail("sdist does not contain the package sources")
    print(wheel)
    print(sdist)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        print(
            "distribution assertion failed: %s" % (error or type(error).__name__),
            file=sys.stderr,
        )
        sys.exit(1)
