"""Remove reproducible CPython cache files from the selected managed checkouts."""

from __future__ import annotations

import errno
import importlib.util
import marshal
import stat
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .cleanup import CleanupCandidate
from .config import CleanupOptions
from .layout import WorkspaceLayout
from .storage import _held, _identity, _redirected
from .workstreams import CORE_REPOSITORY_FIELDS, _git, resolve_workstream


@dataclass(frozen=True, kw_only=True)
class _Bytecode(CleanupCandidate):
    repo: Path
    directory: tuple[int, int]
    source_stamp: tuple[int, ...]
    cache_stamp: tuple[int, ...]


def _direct_directory(root: Path, repo: Path, directory: Path) -> tuple[int, int]:
    # WHY: resolving a leaf first can visit a junction target. Check each
    # component in order, stopping before any redirected or held tree.
    current = root
    device = root.lstat().st_dev
    for component in ("", *directory.relative_to(root).parts):
        current /= component
        info = current.lstat()
        if _redirected(info) or not stat.S_ISDIR(info.st_mode) or info.st_dev != device:
            raise ValueError(f"indirect directory {current}")
        if _held(current):
            raise ValueError(f"retention marker at {current}")
        if current != repo and current.is_relative_to(repo):
            try:
                (current / ".git").lstat()
            except FileNotFoundError:
                pass
            else:
                raise ValueError(f"nested checkout {current}")
    return info.st_dev, info.st_ino


def _repositories(layout: WorkspaceLayout, options: CleanupOptions) -> Iterator[Path]:
    root = layout.emule_workspace_root
    selected = options.workstream_id
    if selected is not None:
        registration = resolve_workstream(root, layout.output_root, workstream_id=selected)
        names = registration["repositories"].keys() & CORE_REPOSITORY_FIELDS.keys()
        parent = root / "workspaces/agents" / selected
    else:
        names = CORE_REPOSITORY_FIELDS.keys()
        parent = root / "repos"
    for name in sorted(names):
        repo = getattr(layout, CORE_REPOSITORY_FIELDS[name], None)
        if repo is None and selected is None:
            continue
        if repo != parent / name:
            raise ValueError(f"Unexpected source path for bytecode cleanup: {repo}")
        _direct_directory(root, repo, repo)
        metadata = (repo / ".git").lstat()
        direct = (stat.S_ISDIR(metadata.st_mode) if selected is None else
                  stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1)
        if _redirected(metadata) or not direct:
            raise ValueError(f"Unexpected Git checkout metadata at {repo}")
        yield repo


def _cache_index(repo: Path) -> tuple[set[Path], dict[Path, dict[str, tuple[Path, int]]]]:
    """Index regular stage-zero Python sources, without walking unrelated trees."""
    tracked = set()
    caches = {}
    for record in _git(repo, "ls-files", "--stage", "-z", reject_warnings=True).split("\0"):
        if not record:
            continue
        fields, name = record.split("\t", 1)
        mode, _, stage = fields.split()
        source = repo / name
        tracked.add(source)
        if stage != "0" or mode not in {"100644", "100755"} or not name.endswith(".py"):
            continue
        if any(part.casefold() in {"", ".", "..", ".git", "__pycache__"} or part != part.rstrip(" .")
               or "\\" in part or ":" in part for part in name.split("/")):
            continue
        cache = caches.setdefault(source.parent / "__pycache__", {})
        for level in (0, 1, 2):
            target = importlib.util.cache_from_source(str(source), optimization=level or "")
            cache[Path(target).name] = source, level
    return tracked, caches


def _stamp(path: Path, device: int) -> tuple[int, ...]:
    info = path.lstat()
    if (_redirected(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_dev != device):
        raise ValueError("not a direct, single-link regular file")
    return (*_identity(info), info.st_size, info.st_ctime_ns)


def _verify(root: Path, repo: Path, path: Path, source: Path, level: int) -> _Bytecode:
    directory = _direct_directory(root, repo, path.parent)
    source_stamp = _stamp(source, directory[0])
    cache_stamp = _stamp(path, directory[0])
    content = source.read_bytes()
    with path.open("rb") as stream:
        header = stream.read(16)
        if len(header) != 16 or header[:4] != importlib.util.MAGIC_NUMBER:
            raise ValueError("unrecognized Python header")
        flags = int.from_bytes(header[4:8], "little")
        if flags == 0:
            expected = struct.pack("<II", (source_stamp[2] // 10**9) & 0xffffffff, len(content) & 0xffffffff)
        elif flags in (1, 3):
            expected = importlib.util.source_hash(content)
        else:
            raise ValueError("unknown Python cache flags")
        if header[8:] != expected:
            raise ValueError("stale source metadata")
        # WHY: a copied header cannot prove ownership. Compare a fresh compile
        # byte for byte without loading or executing untrusted cache contents.
        code = compile(content, str(source), "exec", dont_inherit=True, optimize=level)
        payload = marshal.dumps(code)
        cached = stream.read(len(payload) + 1)
        if cached != payload:
            # CPython's importer may retain a reference while serializing
            # the module. Reproduce that variant, including its reference
            # indices. Never mask a byte or deserialize the cached payload.
            retained = [code]
            if cached != marshal.dumps(retained[0]):
                raise ValueError("cache payload is not reproducible")
    if (_direct_directory(root, repo, path.parent) != directory
            or _stamp(source, directory[0]) != source_stamp or _stamp(path, directory[0]) != cache_stamp):
        raise ValueError("changed during verification")
    return _Bytecode(path, "file", "bytecode", "reproducible CPython cache", cache_stamp[3], 1,
                     repo=repo, directory=directory, source_stamp=source_stamp, cache_stamp=cache_stamp)


def _scan(layout: WorkspaceLayout, options: CleanupOptions, approved: set[Path] | None = None) -> Iterator[_Bytecode]:
    root = layout.emule_workspace_root
    for repo in _repositories(layout, options):
        if approved is not None and not any(path.is_relative_to(repo) for path in approved):
            continue
        tracked, caches = _cache_index(repo)
        for directory, sources in sorted(caches.items()):
            try:
                _direct_directory(root, repo, directory)
                entries = sorted(directory.iterdir())
            except FileNotFoundError:
                continue
            except (ValueError, OSError) as error:
                print(f"Preserved {directory}: {error}")
                continue
            if not entries:
                print(f"Preserved {directory}: no verified bytecode")
            for path in entries:
                if approved is not None and path not in approved:
                    continue
                if path in tracked or path.name not in sources:
                    print(f"Preserved {path}: tracked or unrecognized entry")
                    continue
                try:
                    yield _verify(root, repo, path, *sources[path.name])
                except (ValueError, OSError, SyntaxError, OverflowError, RecursionError) as error:
                    print(f"Preserved {path}: {error}")


def plan_bytecode(layout: WorkspaceLayout, options: CleanupOptions) -> list[CleanupCandidate]:
    """Preview only reproduced caches. Never enter the routine cleanup planner."""
    if options.model_fields_set - {"apply", "profile", "workstream_id"}:
        raise ValueError("Bytecode cleanup cannot be combined with broader cleanup flags.")
    return list(_scan(layout, options))


def remove_bytecode(layout: WorkspaceLayout, options: CleanupOptions,
                    candidates: list[CleanupCandidate]) -> list[CleanupCandidate]:
    """Recheck Git membership, identity, holds and contents immediately before unlink."""
    if options.profile != "bytecode" or not options.apply:
        raise ValueError("Removing bytecode requires the bytecode profile and --apply.")
    if not candidates:
        return []
    remaining = {item.path: item for item in candidates}
    removed = []
    parents = {}
    for item in _scan(layout, options, set(remaining)):
        if item != remaining.get(item.path):
            continue
        item.path.unlink()
        removed.append(remaining.pop(item.path))
        parents[item.path.parent] = item
    for path in remaining:
        print(f"Preserved {path}: changed or no longer verified")
    for directory, item in parents.items():
        try:
            if _direct_directory(layout.emule_workspace_root, item.repo, directory) != item.directory:
                print(f"Preserved {directory}: changed directory")
                continue
            directory.rmdir()
        except ValueError as error:
            print(f"Preserved {directory}: {error}")
        except OSError as error:
            if error.errno not in {errno.ENOTEMPTY, errno.EEXIST, errno.ENOENT}:
                raise
            print(f"Skipped {directory}: not empty or no longer present")
    return removed
