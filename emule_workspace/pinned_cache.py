"""Bind immutable downloads to the verified local cache for one Builder invocation."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
from functools import cache
import json
import os
from pathlib import Path
import shutil

from .storage_plan import INVENTORY, placement

_selected = ContextVar("pinned_cache", default=None)


@contextmanager
def input_session(layout):
    """Acquire the physical disk lazily and hold it through downstream consumers."""
    with ExitStack() as stack:
        @cache
        def select(output: Path) -> Path:
            if output != layout.output_root:
                raise ValueError("Pinned input output differs from the selected workspace")
            inventory = layout.emule_workspace_root / INVENTORY
            if not inventory.is_file() or "storage" not in json.loads(inventory.read_text(encoding="utf-8-sig")):
                if os.environ.get("EMULEBB_COLD_CACHE_ROOT"):
                    raise ValueError("A cold cache requires its registered local storage inventory")
                return output / "cache"
            doc, volumes, guest = placement(layout)
            plan = doc["storage"]
            path = Path(plan["environment"]["EMULEBB_COLD_CACHE_ROOT"])
            if not path.is_dir():
                raise ValueError("The registered cold cache is unavailable")
            volume = volumes[plan["cacheVolume"]]
            usage = shutil.disk_usage(volume)
            if usage.free * 100 <= usage.total * plan["reservePercent"]:
                raise ValueError("The pinned cache disk is below its free-space reserve")
            # This scope never launches a guest on the cache disk. Release the
            # lease on failed downloads too. Partial files never become pins.
            stack.enter_context(guest.mechanical_volume_lease(volume, read_only=True))
            return path

        token = _selected.set(select)
        try:
            yield
        finally:
            _selected.reset(token)


def input_directory(output: Path) -> Path:
    """Select the immutable input parent, leaving SDKs and scratch in output."""
    selector = _selected.get()
    if selector is not None:
        return selector(output)
    # Standalone test fixtures and unmanaged hosts have no local placement.
    workspace = os.environ.get("EMULEBB_WORKSPACE_ROOT")
    inherited = os.environ.get("EMULEBB_WORKSPACE_OUTPUT_ROOT")
    if workspace and inherited and Path(inherited) == output and (Path(workspace) / INVENTORY).is_file():
        raise RuntimeError("Use the locked Builder command to access managed pinned inputs")
    return output / "cache"
