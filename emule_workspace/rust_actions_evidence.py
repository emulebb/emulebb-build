"""Read and retain GitHub Actions evidence without producing release authority."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
from itertools import islice
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile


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


def _github_object(endpoint: str) -> dict:
    response = subprocess.run(
        ["gh", "api", endpoint], check=True, capture_output=True, encoding="utf-8", timeout=60,
    )
    result = json.loads(response.stdout)
    if not isinstance(result, dict):
        raise RuntimeError("Expected a GitHub object")
    return result


def github(resource: str, *, repository: str = REPOSITORY) -> dict:
    return _github_object(f"repos/{repository}/actions/{resource}")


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


_LOG_LIMIT = 32 * 1024 * 1024
_TARGETS = {
    "ubuntu-24.04": "Linux-X64-build-linux", "ubuntu-24.04-arm": "Linux-ARM64-build-test",
    "windows-latest": "Windows-X64-build-test", "windows-11-arm": "Windows-ARM64-build-test",
    "macos-26": "macOS-ARM64-build-macos", "macos-15-intel": "macOS-X64-build-macos",
    "musl-amd64": "musl-amd64", "musl-arm64": "musl-arm64",
}
_PREFIX = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z\s+")
_COLOR = re.compile(r"\x1b\[[\d;]*m")
_CASE = re.compile(r"test ([A-Za-z_0-9:]+) \.\.\.(?: (.*))?")
_NATIVE_INFO = re.compile(r"\s*\d+s \d+ms \d+us INFO\s+: .+")
# A loopback PCP trace and libtest can write before either emits its newline.
# Anchor the whole diagnostic. Arbitrary test text in a message is not a result.
_PCP_TEST = re.compile(
    r"\d+s \d+ms \d+us INFO\s+: Received PCP packet from server at 127\.0\.0\.1, "
    r"size \d{1,5}, result_code \d{1,3}, epoch \d{1,10}(test .+)"
)
_PCP_INFO = r"\d+s \d+ms \d+us INFO\s+: "
_PCP_FLOW = (
    _PCP_INFO + r"Added new flow\(PCP server: ::ffff:127\.0\.0\.1; Int\. addr: \[::ffff:127\.0\.0\.1\]:41000; "
    r"ScopeId: 0; Dest\. addr: \[::\]:0; Key bucket: %s\)"
)
_SUMMARY = re.compile(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;.*")


def _job_log(job_id: int) -> bytes:
    """Read a bounded log from the selected job. Never print or retain its contents."""
    with subprocess.Popen(
        ["gh", "api", "--allow-escape-sequences", f"repos/{REPOSITORY}/actions/jobs/{job_id}/logs"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as reader:
        assert reader.stdout is not None
        log = reader.stdout.read(_LOG_LIMIT + 1)
        if len(log) > _LOG_LIMIT:
            reader.kill()
            raise RuntimeError("The CI job log exceeds the evidence read limit")
        if reader.wait():
            raise RuntimeError("The selected CI job log is unavailable")
    return log


def _lines(log: bytes):
    for raw in log.splitlines():
        yield _PREFIX.sub("", _COLOR.sub("", raw.decode("utf-8", "replace"))).strip()


def _native_verdicts(outcome: str) -> tuple[tuple[str, ...], ...]:
    """Only the two observed loopback sequences may delay a Windows libtest verdict."""
    immediate = (("ok",),)
    diagnostic = outcome.lstrip()
    if sent := re.fullmatch(_PCP_INFO + r"Sent PCP MSG \(flow bucket:(\d{1,3})\)", diagnostic):
        # The native flow write shares the ok line. Require its second newline too.
        return (*immediate, (
            _PCP_INFO + r"Added PCP server 127\.0\.0\.1",
            r"ok[ ]+" + _PCP_FLOW % sent[1],
            "",
        ))
    if flow := re.fullmatch(_PCP_FLOW % r"(\d{1,3})", diagnostic):
        return (*immediate, (
            _PCP_INFO + rf"Initialized wait for result of flow: {flow[1]}, wait timeout (?:300|500) ms",
            _PCP_INFO + r"Pinging PCP server at address 127\.0\.0\.1",
            "ok",
        ))
    return immediate


def _workspace_cases(log: bytes, required: tuple[str, ...], *, window: tuple[int, int] | None = None) -> dict[str, str]:
    """Validate each selected suite independently, ignoring unrelated output."""
    wanted = set(required)
    results = {}
    count = None
    rows = {}
    selected = {}
    pending = None
    lines = _lines(log)
    if window is not None:
        lines = islice(lines, *window)
    for line in lines:
        if pending is not None:
            name, endings = pending
            pending = None
            matched = next((seq for seq in endings if re.fullmatch(seq[0], line)), None)
            if matched:
                if len(matched) == 1:
                    rows[name] = "split"
                else:
                    pending = name, (matched[1:],)
                continue
            # A mismatch leaves this verdict invalid. Process a new test or suite normally.
        joined = _PCP_TEST.fullmatch(line)
        if start := re.fullmatch(r"running (\d+) tests?", line):
            if selected:
                raise RuntimeError("Incomplete required test suite")
            count = int(start[1])
            rows.clear()
        elif case := _CASE.fullmatch(joined[1] if joined else line):
            name, outcome = case.groups()
            short = name.rsplit("::", 1)[-1]
            if short in wanted:
                if count is None or short in selected or short in results:
                    raise RuntimeError(f"Duplicate or unscoped required case: {short}")
                selected[short] = name
            # Preserve an invalid or repeated row even when the required name comes later.
            if name in rows:
                rows[name] = None
            elif joined:
                rows[name] = None
                if outcome == "ok":
                    pending = name, (("",),)
            elif outcome == "ok":
                rows[name] = "ok"
            elif re.fullmatch(r"ignored(?:, .+)?", outcome or ""):
                rows[name] = "ignored"
            else:
                rows[name] = None
                if _NATIVE_INFO.fullmatch(outcome or ""):
                    pending = name, _native_verdicts(outcome)
        elif line.startswith("test result:"):
            if selected:
                summary = _SUMMARY.fullmatch(line)
                totals = Counter(rows.values())
                passed = totals["ok"] + totals["split"]
                if (not summary or len(rows) != count or totals[None]
                        or tuple(map(int, summary.groups()[:3])) != (passed, totals["ignored"], 0)):
                    raise RuntimeError("Missing or inconsistent test suite summary")
                if totals["split"] and (passed != count or int(summary[4])):
                    raise RuntimeError("Cannot attribute a split test case without a complete passing suite")
                for short, name in selected.items():
                    if rows[name] == "ignored":
                        raise RuntimeError(f"Required case did not pass: {short}")
                    results[short] = rows[name]
                selected.clear()
            count = None
            rows.clear()
    if missing := wanted.difference(results):
        raise RuntimeError("Missing or unfinished test cases: " + ", ".join(sorted(missing)))
    return results


def _musl_log(path: Path, target: str) -> bytes:
    """Read only the verified musl workspace log, with no ZIP extraction."""
    try:
        with zipfile.ZipFile(path) as archive:
            entries = [info for info in archive.infolist() if info.filename.endswith("workspace-tests.log")]
            if (len(entries) != 1 or not re.fullmatch(target + r"/[a-f0-9]{32}/workspace-tests\.log", entries[0].filename)
                    or not 0 < entries[0].file_size <= _LOG_LIMIT):
                raise RuntimeError("Expected one bounded musl workspace test log")
            return archive.read(entries[0])
    except zipfile.BadZipFile as error:
        raise RuntimeError("Invalid CI evidence ZIP") from error


def _checkout_pattern(run: dict, tested: str) -> re.Pattern:
    """Require either a direct checkout or the exact GitHub merge of this PR onto its observed base."""
    source = run["head_sha"]
    if run.get("event") == "pull_request":
        pulls = run.get("pull_requests")
        if not isinstance(pulls, list) or len(pulls) != 1 or not isinstance(pulls[0], dict):
            raise RuntimeError("Expected one pull request for the CI checkout")
        base = pulls[0].get("base") or {}
        head = pulls[0].get("head") or {}
        if (not isinstance(base, dict) or not isinstance(head, dict) or head.get("sha") != source
                or not re.fullmatch("[a-f0-9]{40}", base.get("sha") or "")):
            raise RuntimeError("Cannot bind test cases to the PR source and base")
        commit = _github_object(f"repos/{REPOSITORY}/git/commits/{tested}")
        parents = commit.get("parents")
        if (commit.get("sha") != tested or not isinstance(parents, list)
                or not all(isinstance(p, dict) for p in parents)
                or [p.get("sha") for p in parents] != [base["sha"], source]):
            raise RuntimeError("The tested merge differs from the PR base and head")
        message = f"Merge {source} into {base['sha']}"
    elif tested == source:
        message = r".+"
    else:
        raise RuntimeError("CI checkout differs from the selected source")
    return re.compile(rf"HEAD is now at ([a-f0-9]{{7,40}}) {message}")


def _test_evidence(run: dict, job_id: int, artifact: dict, path: Path, required: tuple[str, ...]) -> dict:
    """Tie the checked-out revision, upload and named tests to the same successful job and attempt."""
    job = github(f"jobs/{job_id}", repository=REPOSITORY)
    attempt, source = run["run_attempt"], run["head_sha"]
    match = re.fullmatch(r"(?:extra-platforms / )?build\+test \(([\w.-]+)\)", job.get("name") or "")
    if (any(type(job.get(key)) is not int for key in ("id", "run_id", "run_attempt"))
            or job.get("id") != job_id or job.get("run_id") != run["id"] or job.get("run_attempt") != attempt
            or job.get("head_sha") != source or job.get("status") != "completed" or job.get("conclusion") != "success"
            or not match or match[1] not in _TARGETS):
        raise RuntimeError("Select a successful Rust build and test job on this exact run attempt")
    target = match[1]
    revision = re.fullmatch(rf"ci-evidence-{_TARGETS[target]}-([a-f0-9]{{40}})-{attempt}", artifact["name"])
    if not revision:
        raise RuntimeError("Selected archive differs from the CI target or attempt")
    tested = revision[1]
    checkout = _checkout_pattern(run, tested)
    log = _job_log(job_id)
    first = upload = window = None
    for index, line in enumerate(_lines(log)):
        if (head := checkout.fullmatch(line)) and tested.startswith(head[1]):
            if first is not None:
                raise RuntimeError("Ambiguous CI checkout")
            first = index + 1
        if digest := re.fullmatch(r"SHA256 digest of uploaded artifact is ([a-f0-9]{64})", line):
            upload = (index, "sha256:" + digest[1])
        if line.startswith("Artifact ") and " successfully finalized. Artifact ID " in line:
            if line == f"Artifact {artifact['name']} successfully finalized. Artifact ID {artifact['id']}":
                if (window is not None or first is None or upload is None
                        or upload[0] < first or upload[1] != artifact["digest"]):
                    raise RuntimeError("CI evidence upload differs from the checkout or archive digest")
                window = (first, upload[0])
            upload = None
    if window is None:
        raise RuntimeError("Missing checkout or CI evidence upload")
    # Native output belongs between checkout and upload. musl writes to the verified archive.
    if target.startswith("musl-"):
        cases = _workspace_cases(_musl_log(path, target), required)
    else:
        cases = _workspace_cases(log, required, window=window)
    return {"jobId": job_id, "target": target, "testedSha": tested, "artifactId": artifact["id"], "cases": cases}


def retain(*, output: Path, run_id: int, attempt: int, source_sha: str, workflow: str,
           artifact_ids: tuple[int, ...], test_job: int | None = None, required_tests: tuple[str, ...] = ()) -> Path:
    """Index a Rust Actions run and optionally retain specific verified archives, never release proof."""
    if (workflow not in WORKFLOW_REPOSITORIES or not re.fullmatch(r"[a-f0-9]{40}", source_sha)
            or any(type(value) is not int or value < 1 for value in (run_id, attempt, *artifact_ids))
            or len(set(artifact_ids)) != len(artifact_ids)):
        raise ValueError("Require a supported workflow, full source SHA, positive run and attempt, and distinct artifact IDs")
    if test_job is not None or required_tests:
        if (workflow not in {"ci.yml", "optional-platforms.yml"} or type(test_job) is not int or test_job < 1
                or len(artifact_ids) != 1 or not 1 <= len(required_tests) <= 1024
                or any(not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,255}", name) for name in required_tests)
                or len(set(required_tests)) != len(required_tests)):
            raise ValueError("Select one CI artifact, a positive test job and distinct test function names")
    repository = WORKFLOW_REPOSITORIES[workflow]
    run = _observe(run_id, attempt, source_sha, workflow)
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
        if test_job is not None and item["size_in_bytes"] > _LOG_LIMIT:
            raise RuntimeError("CI test evidence archive exceeds the read limit")

    root = output / "reports/rust-actions-evidence" / repository.split("/")[-1] / str(run_id)
    cache = root / "archives"
    cache.mkdir(parents=True, exist_ok=True)
    # WHY: reruns can carry earlier artifacts. Only an artifact ID and its
    # independently verified digest identify these bytes. Names are display
    # data and never form a path or establish the attempt of production.
    files = {i: archive(items[i], cache, repository=repository).name for i in artifact_ids}
    extra = {}
    if test_job is not None:
        identity, = artifact_ids
        extra["workspaceTests"] = _test_evidence(run, test_job, items[identity], cache / files[identity], required_tests)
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
        **extra,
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
