"""Check fixed, SHA-256-pinned Maven metadata from the Gradle execution network."""

import hashlib
import json
from pathlib import Path
import re
import socket
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, build_opener
import xml.etree.ElementTree as ET


MAVEN_CENTRAL = "repo.maven.apache.org"
MAVEN_MIRROR = "maven-central.storage-download.googleapis.com"
SENTINELS = (("org.jetbrains", "annotations", "13.0"), ("org.ow2.asm", "asm", "9.9"))
UNAVAILABLE_STATUSES = {404, 429, 502, 503, 504}
POM_LIMIT = 1024 * 1024


class Unavailable(Exception):
    """The fixed repository could not supply a requested sentinel."""

    def __init__(self, status: int | None = None):
        self.status = status


class Rejected(ValueError):
    """A sentinel did not meet the endpoint or transport trust conditions."""

    def __init__(self, category: str, status: int | None = None):
        super().__init__(category)
        self.category = category
        self.status = status


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _sentinel_pins(metadata: Path) -> dict[str, str]:
    with metadata.open("rb") as file:
        data = file.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024:
        raise ValueError("Verification metadata exceeds its bound")
    document = ET.fromstring(data)
    pins = {}
    for group, name, version in SENTINELS:
        artifact = f"{name}-{version}.pom"
        components = document.findall(
            f"./{{*}}components/{{*}}component[@group='{group}'][@name='{name}'][@version='{version}']")
        matches = components[0].findall(f"./{{*}}artifact[@name='{artifact}']/{{*}}sha256") if len(components) == 1 else []
        if len(matches) != 1 or re.fullmatch(r"[a-f0-9]{64}", matches[0].get("value", "")) is None:
            raise ValueError("Sentinel requires a unique reviewed SHA-256 pin")
        pins[f"{group.replace('.', '/')}/{name}/{version}/{artifact}"] = matches[0].attrib["value"]
    return pins


def _read_pom(url: str) -> bytes:
    try:
        with build_opener(NoRedirect).open(url, timeout=10) as response:
            return response.read(POM_LIMIT + 1)
    except HTTPError as error:
        if error.code in UNAVAILABLE_STATUSES:
            raise Unavailable(error.code) from None
        raise Rejected("http-rejected", error.code) from None
    except URLError as error:
        if isinstance(error.reason, (TimeoutError, ConnectionError, socket.gaierror)):
            raise Unavailable() from None
        raise Rejected("transport-rejected") from None
    except (TimeoutError, ConnectionError):
        raise Unavailable() from None


def _observe(endpoint: str, category: str, status: int | None = None) -> None:
    details = {"endpoint": endpoint, "category": category}
    if status is not None:
        details["httpStatus"] = status
    print(json.dumps(details, sort_keys=True), file=sys.stderr, flush=True)


def select_endpoint(metadata: Path) -> str:
    pins = _sentinel_pins(metadata)
    for endpoint, host in (("central", MAVEN_CENTRAL), ("mirror", MAVEN_MIRROR)):
        unavailable = False
        for relative, pin in pins.items():
            try:
                data = _read_pom(f"https://{host}/maven2/{relative}")
            except Unavailable as error:
                _observe(endpoint, "http-unavailable" if error.status is not None else "transport-unavailable",
                         error.status)
                unavailable = True
                continue
            except Rejected as error:
                _observe(endpoint, error.category, error.status)
                raise
            if len(data) > POM_LIMIT or hashlib.sha256(data).hexdigest() != pin:
                _observe(endpoint, "integrity-mismatch")
                raise ValueError("Maven sentinel integrity check failed")
        if not unavailable:
            return endpoint
    raise Unavailable()


if __name__ == "__main__":
    try:
        print(select_endpoint(Path(sys.argv[1])))
    except (IndexError, OSError, ValueError, ET.ParseError, Unavailable):
        print("Pinned Maven Central preflight failed", file=sys.stderr)
        raise SystemExit(1) from None
