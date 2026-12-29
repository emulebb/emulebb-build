# Rules

- Read `EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\WORKSPACE-POLICY.md`
  first; it is authoritative for workspace-wide rules.
- For materialization, topology, build orchestration, packaging, or generated
  workspace contracts, also read the routed
  `EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\reference\WORKSPACE-OPERATIONS-POLICY.md`
  annex. For a registered workstream with its own Tooling checkout, use
  that checkout's operations annex after the required core policy read.
  Check the selected Builder and Tooling together before regenerating files.

Everything below is this repo's local deltas only:

- `python -B -m emule_workspace` is the authoritative orchestration surface.
- Changes to workspace paths must update topology, the generated root agent
  instructions, the artifact audit and the operations policy together. Test
  clean setup and repeat sync. Run `audit-artifacts` before handoff and
  preserve unrecognized files for their owner.
- Keep orchestration topology-driven from the generated workspace manifest and
  repo-local `deps.json`.
- Check `workstream readiness <id> --json` for selected tool versions. Keep
  private installations versioned under `EMULEBB_WORKSPACE_OUTPUT_ROOT/tools`.
  Use the registered cold cache for pinned Android inputs. Follow the storage
  inventory and lease rules before moving VM disks or caches.
- Do not add direct app-project build instructions to docs; route operators
  through this repo's supported entrypoints.
