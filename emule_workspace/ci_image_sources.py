"""Upstream image authorities kept independent from optional consumer mirrors."""
from types import MappingProxyType

NAMESPACE = "ghcr.io/emulebb/emulebb-build-ci"
UPSTREAM_ALPINE = "docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
UPSTREAM_RUST = MappingProxyType({
    "gnu": "docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d",
    "musl": "docker.io/library/rust:1.100.1-alpine3.24@sha256:8dff9d92dbf2ec89a5f1dca2cc9f1e8fff245268023e8697a1c219c5c175f31d",
})
UPSTREAM_RUNTIME = MappingProxyType({
    "musl": UPSTREAM_ALPINE,
    "gnu": "docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd",
})


def select_image(role: str, upstream: str, enabled: bool) -> str:
    """An explicit mirror selection preserves the upstream digest, with no fallback."""
    expected = {"rust-gnu": UPSTREAM_RUST["gnu"], "rust-musl": UPSTREAM_RUST["musl"],
                "ubuntu-runtime": UPSTREAM_RUNTIME["gnu"], "alpine-runtime": UPSTREAM_ALPINE}
    if role not in expected or upstream != expected[role]:
        raise ValueError("Consumer image must match its maintained upstream authority")
    return NAMESPACE + "/" + role + "@" + upstream.rsplit("@", 1)[1] if enabled else upstream
