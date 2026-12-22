"""Read and retain GitHub Actions evidence without producing release authority."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


REPOSITORY = "emulebb/emulebb-rust"
BUILDER = "emulebb/emulebb-build"
WORKFLOW_REPOSITORIES = {
    "branch-check.yml": REPOSITORY,
    "ci.yml": REPOSITORY,
    "optional-platforms.yml": REPOSITORY,
    "release.yml": REPOSITORY,
    "nightly.yml": REPOSITORY,
    "rust-distribution-candidates.yml": BUILDER,
    "rust-loongarch-media-intake.yml": BUILDER,
}


def github(resource: str, *, repository: str = REPOSITORY) -> dict:
    response = subprocess.run(
        ["gh", "api", f"repos/{repository}/actions/{resource}"],
        check=True, capture_output=True, encoding="utf-8", timeout=60,
    )
    return json.loads(response.stdout)


def artifact_inventory(run_id: int, *, repository: str = REPOSITORY) -> dict:
    resource = f"runs/{run_id}/artifacts?per_page=100"
    listing = github(resource, repository=repository)
    total = listing.get("total_count")
    artifacts = listing.get("artifacts")
    if type(total) is not int or total < 0 or not isinstance(artifacts, list):
        raise RuntimeError("Actions artifact inventory is incomplete")
    for page in range(2, (total + 99) // 100 + 1):
        more = github(f"{resource}&page={page}", repository=repository)
        if more.get("total_count") != total or not isinstance(more.get("artifacts"), list):
            raise RuntimeError("Actions artifact inventory changed during pagination")
        artifacts.extend(more["artifacts"])
    if (len(artifacts) != total or any(not isinstance(item, dict) or type(item.get("id")) is not int
                                      or item["id"] < 1 for item in artifacts)
            or len({item["id"] for item in artifacts}) != total):
        raise RuntimeError("Actions artifact inventory is incomplete")
    return listing


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _check_metadata(artifact: dict) -> None:
    if (type(artifact.get("id")) is not int or artifact["id"] < 1
            or type(artifact.get("size_in_bytes")) is not int or artifact["size_in_bytes"] < 1
            or not isinstance(artifact.get("digest"), str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"])):
        raise RuntimeError("Actions archive requires a positive ID, size and GitHub digest")


def archive(artifact: dict, cache: Path, *, repository: str = REPOSITORY) -> Path:
    _check_metadata(artifact)
    digest = artifact["digest"].removeprefix("sha256:")
    path = cache / f"{artifact['id']}-{digest}.zip"

    def verify(candidate: Path) -> None:
        if candidate.stat().st_size != artifact["size_in_bytes"] or sha256(candidate) != digest:
            raise RuntimeError(f"{artifact['name']} archive differs from its GitHub SHA-256 or size")

    if path.exists():
        verify(path)
        return path
    if shutil.disk_usage(cache).free < artifact["size_in_bytes"]:
        raise RuntimeError(f"Insufficient disk space for Actions archive {artifact['id']}")
    with tempfile.TemporaryDirectory(dir=cache, prefix="download-") as scratch:
        partial = Path(scratch) / "artifact.zip"
        with partial.open("xb") as stream:
            subprocess.run(
                ["gh", "api", f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"],
                stdout=stream, stderr=subprocess.PIPE, check=True,
            )
        verify(partial)
        partial.replace(path)
    return path


def _observe(run_id: int, attempt: int, source_sha: str, workflow: str) -> dict:
    repository = WORKFLOW_REPOSITORIES[workflow]
    run = github(f"runs/{run_id}", repository=repository)
    if (run.get("id") != run_id or run.get("run_attempt") != attempt or run.get("head_sha") != source_sha
            or run.get("path") != f".github/workflows/{workflow}"
            or (run.get("repository") or {}).get("full_name") != repository
            or (run.get("head_repository") or {}).get("full_name") != repository):
        raise RuntimeError("Select the current attempt of the requested same-repository workflow and exact source")
    return run


def retain(*, output: Path, run_id: int, attempt: int, source_sha: str, workflow: str,
           artifact_ids: tuple[int, ...]) -> Path:
    """Index a Rust Actions run and optionally retain specific verified archives, never release proof."""
    if (workflow not in WORKFLOW_REPOSITORIES or not re.fullmatch(r"[a-f0-9]{40}", source_sha)
            or any(type(value) is not int or value < 1 for value in (run_id, attempt, *artifact_ids))
            or len(set(artifact_ids)) != len(artifact_ids)):
        raise ValueError("Require a supported workflow, full source SHA, positive run and attempt, and distinct artifact IDs")
    repository = WORKFLOW_REPOSITORIES[workflow]
    _observe(run_id, attempt, source_sha, workflow)
    rows = artifact_inventory(run_id, repository=repository)["artifacts"]
    indexed_at = datetime.now(timezone.utc).isoformat()
    items = {}
    for row in rows:
        owner = row.get("workflow_run") or {}
        identity = row.get("id")
        if (not isinstance(row.get("name"), str) or not isinstance(owner, dict)
                or owner.get("id") != run_id or owner.get("head_sha") != source_sha):
            raise RuntimeError("Artifact inventory differs from the selected run or source")
        items[identity] = row
    for identity in artifact_ids:
        item = items.get(identity)
        if not item or item.get("expired") is not False:
            raise RuntimeError(f"Artifact {identity} is missing or expired")
        _check_metadata(item)

    root = output / "reports/rust-actions-evidence" / repository.split("/")[-1] / str(run_id)
    cache = root / "archives"
    cache.mkdir(parents=True, exist_ok=True)
    # WHY: reruns can carry earlier artifacts. Only an artifact ID and its
    # independently verified digest identify these bytes. Names are display
    # data and never form a path or establish the attempt of production.
    files = {i: archive(items[i], cache, repository=repository).name for i in artifact_ids}
    observed = _observe(run_id, attempt, source_sha, workflow)
    report = {
        "repository": repository, "workflow": workflow,
        # A Builder run identifies its workflow code. It does not attest the Rust source inside the archive.
        ("sourceSha" if repository == REPOSITORY else "builderSha"): source_sha,
        "runId": run_id, "observedAttempt": attempt, "inventoryAt": indexed_at,
        "observedAt": datetime.now(timezone.utc).isoformat(),
        "status": observed["status"], "conclusion": observed.get("conclusion"),
        "url": f"https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}",
        "publishable": False,
        "artifacts": [
            {"id": i, "name": item["name"], "sizeBytes": item.get("size_in_bytes"), "digest": item.get("digest"),
             "expired": item.get("expired"), "createdAt": item.get("created_at"), "archive": files.get(i)}
            for i, item in sorted(items.items())
        ],
    }
    receipt = Path(tempfile.mkdtemp(prefix=f"observation-{attempt}-", dir=root)) / "inventory.json"
    pending = receipt.with_suffix(".pending")
    pending.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    pending.replace(receipt)
    return receipt
