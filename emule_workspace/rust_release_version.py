"""Source-bound Rust release identities used before build dependencies are installed."""

from __future__ import annotations

import re


_NUMBERED_VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
STABLE_VERSION_PATTERN = re.compile(_NUMBERED_VERSION)
RUST_NIGHTLY_VERSION_PATTERN = re.compile(
    rf"(?:(?P<beta>{_NUMBERED_VERSION}-beta\.[0-9]+)\.|(?P<numbered>{_NUMBERED_VERSION})-)"
    r"nightly\.(?P<date>[0-9]{8})\.g(?P<source>[0-9a-f]{7,40})"
)


def matches_rust_nightly(version: str, *, base: str | None = None, source: str | None = None) -> bool:
    """Check a Nightly version against the selected Cargo version and source, when supplied."""
    match = RUST_NIGHTLY_VERSION_PATTERN.fullmatch(version)
    return (match is not None
            and (base is None or base == (match["beta"] or match["numbered"]))
            and (source is None or source.startswith(match["source"])))


def rust_nightly_version(base: str, date: str, source: str) -> str:
    """Form the source-bound Nightly version for a numbered or beta Cargo version."""
    separator = "-" if STABLE_VERSION_PATTERN.fullmatch(base) else "."
    version = f"{base}{separator}nightly.{date}.g{source}"
    if RUST_NIGHTLY_VERSION_PATTERN.fullmatch(version) is None:
        raise ValueError("Rust Nightly identity requires a numbered or beta version, date and Git SHA")
    return version
