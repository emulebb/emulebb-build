# emulebb-build

`emulebb-build` owns workspace setup, builds, validation, and packaging for
[eMuleBB Rust](https://github.com/emulebb/emulebb-rust), the universal eMule daemon.
It also orchestrates interoperability and MFC diagnostics in the managed workspace.

`emulebb-build` owns workspace materialization, generated workspace topology, and
build/test orchestration. It is responsible for:

- canonical repo and worktree materialization
- dependency builds under `repos\third_party`
- app builds for the canonical workspace app worktrees
- shared test builds from `repos\emulebb-build-tests`
- parity, coverage, and live-diff execution against the canonical app variants

`python -B -m emule_workspace` is the authoritative orchestration surface.

After configuring the inherited workspace and output roots, run this from the
builder checkout once:

```powershell
python -B -m emule_workspace bootstrap-python
```

This installs the pinned stable Python from `.python-version` and the locked
development environment below `EMULEBB_WORKSPACE_OUTPUT_ROOT`. Workspace
commands, Python subprocesses, and Git hooks use that private environment.
System Python, global PATH, and Windows interpreter registration stay unchanged.
Use `bootstrap-python --update-lock` only when authoring dependency changes.
The private environment includes the pinned BSD media library.

## Workspace hygiene and tool selection

Keep the source root limited to `repos`, `workspaces`, `AGENTS.md` and
`workspace.props`. Use `EMULEBB_WORKSPACE_OUTPUT_ROOT` for generated output.
Follow the source hygiene and output storage sections of
`docs/reference/WORKSPACE-OPERATIONS-POLICY.md` in the registered Tooling
checkout when present, otherwise in `repos/emulebb-tooling`. Always read
the canonical core policy first. Retire workstreams from outside their
directories. Check for unexpected siblings before asking Builder to remove one.
Keep scratch in a unique run directory under `EMULEBB_WORKSPACE_OUTPUT_ROOT/tmp`
and logs under `logs/<producer>/<run>`. Clean your scratch before handoff.
Run `health` to detect loose files and changes against the locally pinned
directory inventory. Review new paths with `storage audit` before updating
the private `storage.directoryReview` entry as described in the operations policy.

Run checks from the registered Builder companion when present. Otherwise
use canonical Builder with the registered workstream selector where supported.
Use the first command for a registered workstream and the storage commands only on
hosts with registered storage. Check Git status separately from the audit.

```powershell
python -B -m emule_workspace workstream readiness <workstream-id> --json
python -B -m emule_workspace audit-artifacts
python -B -m emule_workspace health --online --save
python -B -m emule_workspace storage audit
python -B -m emule_workspace storage snapshots
python -B -m emule_workspace storage daily
```

Health reports dirty checkouts, artifact drift, reference receipts, pins,
registered storage, local checks and scheduled maintenance. Use `--json`
for automation and `--after-login` to check inherited storage settings.
The default reference comparison is offline. Use `--online` before qualification.
Run `python -B -m emule_workspace refresh-references` to rebuild stale managed
stages. Review source drift separately. See Tooling's
`docs/reference/GUIDE-WORKSPACE-RECOVERY.md` for the clean-disk and sign-in checks.

To check a registered batch, run
`python -B -m emule_workspace validate --workstream <workstream-id>`.
This checks registered sources and preserves canonical paths for everything
outside the registration. Validation checks source hygiene again on exit.
Repeat validation from canonical Builder after integration.

Use one Cargo invocation for related integration targets in the same package.
This shares the workspace lock, source check, dependency fetch and scratch
directory. Cargo can build independent targets in parallel. Use one target
for `--filter` or `--ignored`.

```powershell
python -B -m emule_workspace test rust-unit --package emulebb-core --test-target profile_persistence --test-target search_persistence --workstream <workstream-id>
```

Health reports CPU availability, available RAM and the automatic native
job budget. Local Windows Rust tests and Rust dev/full checks reduce jobs
when memory is tight. WSL container builds also check Docker capacity and
guest memory. Explicit job settings take precedence. See the operations
policy for limits and exceptions.

The storage audit verifies runtime receipts, direct cache directories and
tool ownership. Register additional host tool families in the private
inventory's `storage.toolOwners` before installation. Keep the inherited
Cargo target and its parents free of redirects.
The audit lists each disk's assigned workloads and capacity above
its reserve. Use that figure for planning new writes. A disk at its reserve
can still supply retained inputs. Recheck capacity under the disk lease
before migration. Never redirect a workload just because another disk is free.

The snapshot preview lists eligible temporary Linux source clones in a
private maintenance journal. It keeps the run receipts and preserves failed,
modified, held or unrecoverable clones. Review the journal before `--apply`.
The daily command previews maintenance unless passed `--apply`. Its working
directory must survive checkout retirement. Rebind scheduled tasks to the
integrated Builder and check the private inventory before removal. Inspect
`deliveryTools` for the resolved Go, Node, npm and cargo-deny versions and
paths. Rust owns the pins in `tools/ci-toolchain.json`. Keep private tools
under `EMULEBB_WORKSPACE_OUTPUT_ROOT/tools/<tool>/<version>` with executables
in `bin` on Unix. Gate tool updates on a matching version and a verified
installer or archive. Preserve global PATH and other checkouts' runtimes.

## Purpose

Clone this repo as `<workspace-root>\repos\emulebb-build`, then use the supported
`emule_workspace` command to materialize and operate the workspace. The package
owns typed command parsing, workspace topology loading, locking, subprocess
routing, build/test execution, live-test wrapping, and release packaging.

## Workspace Assumption

This repo is the source of truth for workspace materialization and the full
layout contract. A materialized workspace uses the standard
`EMULEBB_WORKSPACE_ROOT\repos\...` plus
`EMULEBB_WORKSPACE_ROOT\workspaces\workspace\...` layout.

In practice this repo needs:

- `repos\emulebb`
- `repos\emulebb-build`
- `repos\emulebb-build-tests`
- `repos\emulebb-tooling`
- `repos\amule`
- `repos\emule-stock`
- `repos\ed2k-server`
- `repos\emulebb-rust`
- `repos\third_party\...`
- `workspaces\workspace\app\emulebb-main`
- `workspaces\workspace\app\emulebb-community-baseline`

The default `core` profile includes the MFC diagnostic/release worktrees, their
third-party dependencies, the frozen stock 0.72 reference, official aMule
default branch, the Rust client, and the
official Rust eD2K server. Archived analysis and retired
product-family repositories are not declared or materialized by workspace
setup. The optional `public-presence` profile adds only the root
organization Pages site and organization profile repositories. The retired Go
server is not managed or materialized by any profile.

For Rust development, use `python -B -m emule_workspace materialize --profile rust-only`
on a fresh workspace. This selects the Rust sources and shared test tools,
including MiniUPnP and PCP/NAT-PMP. It omits the MFC worktrees and the six
MFC-only dependency forks. An ordinary `sync` retains the selected source
profile. Use `python -B -m emule_workspace sync --profile mfc-harness` when you
need the MFC builds, harness scenarios, or the full mixed-workspace audit.
Existing checkouts remain available on disk when switching profiles. Setup
without an explicit source profile keeps the legacy mixed default for
existing workflow callers.

`repos\emulebb` is not a normal development checkout. Python materialization owns
it as the canonical app anchor, and it is expected to stay detached at
`origin/main`. Active app development belongs in the managed worktrees under
`workspaces\workspace\app\...`, especially `emulebb-main` for the mainline branch.

Canonical managed app variants use short variant keys in
`python -B -m emule_workspace` commands. The worktree folder and branch names stay
descriptive, but they are not CLI variant keys:

| Variant key | Worktree | Branch |
| --- | --- | --- |
| `main` | `workspaces\workspace\app\emulebb-main` | `main` |
| `community` | `workspaces\workspace\app\emulebb-community-baseline` | `baseline/community-0.72a` |

Branch roles, release intent, and baseline rules are owned by
`EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\WORKSPACE-POLICY.md`.

The active app layout and workspace repo paths are topology-driven from
`workspaces\workspace\deps.json`, with build-specific settings kept in this repo's
`deps.json`. Test, coverage, and live-diff flows resolve their app roots from
configured variant names rather than duplicating hardcoded worktree paths.
The generated manifest records the selected repository profiles, exposes stock
eMule through `workspace.repos.emule_stock`, and places selected public repos in
`workspace.optional_repos`. `workspace.repos.ed2k_server` identifies the
official upstream source used by local deterministic test lanes.

## Supported Commands

Python-first commands:

```powershell
python -B -m emule_workspace materialize
python -B -m emule_workspace sync
python -B -m emule_workspace sync --profile public-presence --optional-only
python -B -m emule_workspace status
python -B -m emule_workspace dep-updates
python -B -m emule_workspace compare
python -B -m emule_workspace env-check
python -B -m emule_workspace dep-status
python -B -m emule_workspace validate
python -B -m emule_workspace cleanup
python -B -m emule_workspace build libs
python -B -m emule_workspace build app
python -B -m emule_workspace build tests
python -B -m emule_workspace build clients
python -B -m emule_workspace build all
python -B -m emule_workspace test python
python -B -m emule_workspace test public-presence --repo emulebb-pages
python -B -m emule_workspace test all
python -B -m emule_workspace test live-diff
python -B -m emule_workspace test protocol-parity
python -B -m emule_workspace test live-e2e
python -B -m emule_workspace test windows-vm
python -B -m emule_workspace test rust-webui
python -B -m emule_workspace test rust-network-proof --lane windows-consumer --help
python -B -m emule_workspace test community-core-coverage
python -B -m emule_workspace full
python -B -m emule_workspace package-release
python -B -m emule_workspace vm-lab prepare
```

For an existing workspace, `sync --profile public-presence --optional-only`
admits Pages and the organization profile and installs their shared hooks while
leaving core, app, analysis and third-party checkouts unchanged. Setup requires
the same validation/lifecycle guards used by workstream administration. New
workstream creation uses the short lifecycle guard and can run during validation;
adding or removing a repository remains serialized with validation.

After optional setup, `workstream create` and `workstream add-repo` accept
`emulebb-pages` and `emulebb-org-profile` alongside the four core repositories.
Use the same parent-owned branch, issue and cleanup rules for each. Their push
checks consume only the selected public repository, Tooling and Builder; core
product checks do not acquire an optional repository dependency.

`test public-presence --repo emulebb-pages|emulebb-org-profile` also accepts
`--workstream`. Reports and unique staging live under the inherited OUTPUT.

`workstream readiness <id> --json` reports the selected sources, dirty
companions, pinned delivery tools, registered Rust runtime, and recorded lock
owner. Preview overnight command order and time with repeated queue entries
such as `--queue stage-diagnostics=15 --queue stage-amule=45 --queue native-browse=20`.
Supply `--ed2k-server-exe` for native browse. For resource comparisons, use
entries such as `--queue resource-512m-fixed=90` with `--resource-archive`.
The estimates include teardown and the preview starts no jobs.
Pages requires a renderer advertising the safe external-staging protocol; an old
renderer blocks the check instead of writing into a source `.local` directory.

`build clients` defaults to the materialized `emulebb-rust` client. The
`--client amule` build fetches the official aMule default branch and builds
the resolved commit in a detached worktree using MSYS2 CLANG64 and wxWidgets 3.3.
The staged runtime records its source revision, build target, and executable
digests in a receipt.

`build ed2k-server` builds an archive of the official default branch from
`andrey23127/ed2k-server`. The managed multi-client preflight fetches both
official heads, verifies source URLs, revisions and executable hashes, and
refreshes stale default stages. An explicit external server must already match.
Keep `origin` pointed to the official repository in each checkout. When migrating
an older workspace, preserve the former server branch before switching to the
official default branch. Remove any obsolete fork remote from aMule.

## Suite Installer Examples

The packaged suite installer supports non-interactive app and language selection:

```powershell
.\Bootstrap-eMuleBBSuite.ps1 -Apps none-arr -Language English
.\Bootstrap-eMuleBBSuite.ps1 -Apps all-arr -Language Italian
.\Bootstrap-eMuleBBSuite.ps1 -Apps lidarr,whisparr -Language Portuguese
```

`-Apps` also accepts individual apps (`radarr`, `sonarr`, `lidarr`,
`whisparr`) and presets (`default-arr`, `all-arr`, `none-arr`, `controller`,
`all`). Whisparr is explicit opt-in through `whisparr` or `all-arr`; the full
suite default selects Prowlarr, Radarr, Sonarr, and Lidarr. If a media Arr app
is selected, Prowlarr is included automatically.

Release assets publish `suite-scripts-<version>.zip` and
`suite-scripts-<version>.manifest.json` beside the normal package ZIPs. The
bundle carries installer/runtime PowerShell plus suite config such as language
preferences. The bootstrapper auto-discovers matching bundle assets from the
selected GitHub Release, or adjacent files when `-EmulebbPackageZip` points at a
local package. Pass `-NoSuiteScriptsBundle` to use the scripts embedded in the
package instead.

Explicit bundle URLs or file paths still override auto-discovery:

```powershell
.\Bootstrap-eMuleBBSuite.ps1 `
  -SuiteScriptsZip https://github.com/emulebb/emulebb/releases/download/emulebb-v0.7.3-rc.1/suite-scripts-0.7.3-rc.1.zip `
  -SuiteScriptsManifest https://github.com/emulebb/emulebb/releases/download/emulebb-v0.7.3-rc.1/suite-scripts-0.7.3-rc.1.manifest.json
```

Command behavior:

- `help` prints supported commands and common options.
- `env-check` verifies the core toolchain discovery for Git, Visual Studio, and MSBuild.
- `dep-status` reports branch and worktree status for the dependency repos and canonical app worktrees that exist locally.
- `validate` verifies required workspace paths, canonical app worktree presence, branch alignment, required test helper scripts, modified tracked-file editorconfig compliance, the PowerShell boundary, and the shared static policy audits from `emulebb-tooling\ci`.
- `cleanup` dry-runs generated artifact pruning by default. Use `--apply` only after reviewing the candidate summary.
- The Python `package-release` command may reanchor a clean `repos\emulebb`
  checkout back to detached `origin/main` before building package artifacts.
- `build libs` builds the shared dependency set for the selected `--config` and `--platform`.
- `build libs` includes the CMake-built `libpcpnatpmp` static library, and the current `main` app build now links it for the PCP/NAT-PMP NAT-mapping backend.
- `build app` builds all canonical app variants for the selected `--config` and `--platform`.
- `build tests` builds the shared test harness against the configured build variant.
- `test python` runs the fast pytest harness suite from `emulebb-build-tests`; use `--path`, `--expression`, and `--quiet` to narrow the pytest selection.
- `test all` runs parity tests, native coverage, and live diff using the configured test target variants.
- `test live-diff` runs parity and divergence comparison directly against any two configured app variants.
- `test protocol-parity` runs the focused Kad/eD2K gate: protocol surface diff, protocol oracle golden validation, and `protocol-parity` native live-diff.
- `test live-e2e` runs the aggregate UI, REST API, and live-wire E2E suite from `emulebb-build-tests`.
- `test windows-vm` runs package-smoke proof inside clean local Hyper-V Windows guests restored from a configured checkpoint.
- `test rust-webui` stages the SPA under the external output root, installs the locked npm graph, and runs unit tests, stateful Playwright E2E, type checking, and the production build. Its full-workflow browser scenario covers `server.met` and stopped-Kad `nodes.dat` imports, independent server/Kad disconnect and reconnect, filtered `linux` PDF search, rendered-result download, activity, and stop state.
- `test rust-network-proof --lane windows-consumer` verifies an exact hosted Rust Windows ZIP with a fresh default profile and the rendered WebUI. It enables best-effort UPnP in Settings and verifies the restart, imports `server.met` and `nodes.dat`, proves server and Kad disconnect/reconnect independently, runs the explicit runtime-only `--search-term` through automatic/server/Kad search, and clicks an exact allowlisted `.pdf` result smaller than 5 MiB. Trigger mode requires bytes or an actively transferring source and then verifies the stopped flag; `--complete-transfers` additionally verifies delivered size and SHA-256. Search text and candidate identity are redacted from retained evidence.
- `test rust-windows-vpn --workstream <id> --inputs <private-json>` requires an exact registered Windows daemon, Npcap with dumpcap and tshark, a connected full-tunnel hide.me adapter, and inherited `X_LOCAL_IP` on the physical adapter. In a private file outside the workspace, the `rust_windows_vpn` object supplies an operator-owned public IPv4 `address` and four distinct integer ports named `ed2k_port`, `kad_port`, `control_tcp_port`, and `control_udp_port`. Follow the terminal prompts to disconnect and reconnect hide.me. The runner keeps REST on loopback and stores the captures and verdict below the output root.
- `test rust-upload-wait-recovery --workstream <id>` uses the staged daemon with three disposable loopback profiles. The test terminates its own uploader and repeats with a graceful shutdown. It checks that only the verified peer requesting the same file regains saved wait time after a fresh connection. Reports go to `reports/rust-upload-wait-recovery` under the output root.
- `test rust-nat-lease --workstream <id>` uses a registered staged daemon and an isolated loopback NAT-PMP gateway on UDP 5351. It checks translated grants at initial mapping and renewal, withdrawal from REST and the peer HELLO advertisement after expiry, recovery, and targeted cleanup that preserves unrelated grants.
- `test community-core-coverage` runs community-core coverage checks with live REST E2E coverage enabled.
- `build all` runs `build libs`, `build app`, and `build tests`.
- `full` runs `build all`, then `test all`, then prints a workspace summary.
- `package-release` builds the main Release app, language DLLs, release ZIP, and release manifest. Use `--require-signing` for release-candidate or stable assets that must fail unless Authenticode signing is configured.

To diagnose full Rust nightly assembly, use the attempt that assembled the
candidate. The command uses the exact fetched source pins, reuses verified
GitHub artifact ZIPs, and writes a diagnostic report under the inherited output
root. Release files generated during replay are temporary.

```powershell
python -B -m emule_workspace replay-rust-nightly --run-id 45465191861 --attempt 3
```

Pass `--expected-candidate-sha256` with an independently recorded manifest
digest when checking for byte-for-byte assembly parity.
- `vm-lab prepare` creates or refreshes local Hyper-V Windows 10/11 guest images from operator-provided ISO paths and records the clean checkpoint used by `test windows-vm`.

All top-level `emule_workspace` commands are serialized per workspace root.
This single-owner workspace lock is intentional. It prevents overlapping
`env-check`, build, test, and live-diff commands from trampling shared state,
logs, and outputs in the same workspace.

If another command already owns the workspace lock, the next command fails fast
with a clear owner message instead of running concurrently against the same
workspace. When commands are launched back-to-back, the second command may need
to wait briefly for the first command's lock window to close fully before it
can start.

## Cleanup

Use `audit-artifacts` to inspect source hygiene. Cleanup of verified generated
output is authorized across releases. For a registered workstream, clean Python
bytecode separately and verify the result. Omit `--apply` to preview the selection.

```powershell
python -B -m emule_workspace cleanup --profile bytecode --workstream $workstream --apply
python -B -m emule_workspace audit-artifacts --workstream $workstream
```

Pass `-B` to each child interpreter. For routine cleanup, preview the wider
selection and inspect the candidates before adding `--apply`.

```powershell
python -B -m emule_workspace cleanup
```

The default `routine` profile checks generated artifacts, report payloads,
profiling data and build logs under `EMULEBB_WORKSPACE_OUTPUT_ROOT`. It can
also select Python and test caches in source checkouts and old reports in
the Harness checkout. Review ownership and retained evidence first. Preview
build outputs and superseded release state separately with these flags.

```powershell
python -B -m emule_workspace cleanup --include-build-outputs
python -B -m emule_workspace cleanup --include-release-state
```

### Workspace storage

`python -B -m emule_workspace cleanup --profile storage` inventories the
configured output root and previews eligible removals. At a batch checkpoint
and after merge, run it with `--apply` under the workspace lock. It reclaims
stale generated scratch when logical output exceeds 250 GiB or the drive has
less than 150 GiB free.

Rust test scratch is eligible after 72 hours. The storage profile also selects
verified synthetic fixture copies in recognized successful harness reports
older than seven days, preserving the newest two completed runs per suite and
the `latest` snapshot. Put an empty `.retain` file in a generated run tree to
hold it. Profiles, installed tools, signing material, build caches, release
packages, and archives are protected. Results and compressed path inventories
are written under `EMULEBB_WORKSPACE_OUTPUT_ROOT/reports/storage`.

## Build Scope

Dependencies and app builds honor the selected invocation parameters:

- `--config Debug|Release`
- `--platform x64|ARM64`
- `--build-output-mode Full|Warnings|ErrorsOnly`
- `--clean` on build commands that support it
- `Win32` is not part of the active workspace build matrix

Examples:

- `build app --config Debug --platform x64` builds only `Debug|x64`
- `build libs --config Release --platform ARM64` builds only `Release|ARM64`
- `build all` and `full` use the selected target

Build commands default to a quiet filtered console view plus a short step recap.
Use `--build-output-mode Full` for raw MSBuild output when troubleshooting.
Use `--clean` for an explicit rebuild. Normal runs stay incremental.
Build runs write text logs, MSBuild binary logs, and a machine-readable recap under
`EMULEBB_WORKSPACE_OUTPUT_ROOT/logs/builds/<run>`.
Build and test run directories use UTC `YYYYMMDDTHHMMSSZ` prefixes. Build recaps
are named `build-result.json`; certification and release-campaign recaps are
named `certification-result.json` and `release-campaign-run-result.json`.
Test reports use `<suite>\latest` snapshots and suite-scoped leaves such as
`<suite>-result.json`, `<suite>-result.partial.json`, and `<suite>-summary.json`.

## Environment Overrides

The orchestration layer has a small set of supported environment overrides for
nonstandard tool locations and controlled toolchain diagnosis. They are not a
substitute for the pinned workspace topology, and release/CI runs should leave
them unset unless the run evidence explicitly records why an override was
needed.

| Variable | Used by | Default when unset | Intended use |
|---|---|---|---|
| `EMULEBB_MSYS2_ROOT` | `build clients --client amule` | First usable system MSYS2 root, normally a standard MSYS2 install under the system drive | Point the aMule Windows client build at a nonstandard MSYS2 install. |
| `EMULEBB_VS_PLATFORM_TOOLSET` | app, dependency, release MSBuild entrypoints, and Visual Studio CMake dependency builds | `v143` | Temporarily force a Visual Studio toolset such as `v143` or `v145` for compatibility diagnosis. |
| `EMULEBB_CMAKE_GENERATOR` | Visual Studio CMake dependency builds | Active Visual Studio generator | Force a specific CMake generator such as `Visual Studio 18 2026` or `Ninja` for dependency-build toolchain diagnosis. |
| `EMULEBB_CMAKE_PLATFORM` | Visual Studio CMake dependency builds | The requested build platform (`x64` or `ARM64`) | Override the CMake generator platform (`-A`); set empty to omit the platform argument. |

The operator or CI job supplies these settings at launch. Preserve inherited
values and inspect the selected environment before building.

```powershell
python -B -m emule_workspace env-check
```

If a build succeeds only with an override, record the variable and value in the
run notes. Do not commit generated project files or dependency metadata that
bake a local override into the workspace.

Shared test builds support `x64` and `ARM64`. Test execution remains `x64`
only:

- `test all --platform ARM64` fails with a clear unsupported-platform error

ARM64 remains available for dependency and app builds, but x64 is still the
primary stabilized acceptance path for the end-to-end canonical workflow.

Live-diff examples:

- `test live-diff --config Debug --platform x64` uses the configured defaults (`main` vs `community`)
- `test live-diff --test-run-variant main --baseline-variant community` selects both variants explicitly

Live E2E examples:

- `test live-e2e --config Release --platform x64` runs the UI, REST API and live-wire lane
- `python -B -m emule_workspace test live-e2e --profile beta-green --fail-fast` runs the short beta gate: REST contract coverage, REST smoke stress, shared-directories REST, and reduced Prowlarr/eMuleBB search resilience
- `python -B -m emule_workspace test live-e2e --profile controller-surface --fail-fast` runs the focused controller API surface gate: native `/api/v1`, qBittorrent-compatible `/api/v2`, and Torznab/Arr
- `python -B -m emule_workspace test live-e2e --profile beta-release --fail-fast` extends the beta gate with Radarr and Sonarr full acquisition plus cold-start dump stress
- `test live-e2e --rest-download-trigger-count 0` disables the REST live download trigger for diagnosis
- `test live-e2e --suite preference-ui --suite rest-api` runs a focused subset
- `test live-e2e --skip-live-seed-refresh` reuses existing live seed state

For Rust changes to REST, settings, or their CI contract, the push check reads
the outgoing commit and its pinned Harness and OpenAPI from local Git objects.
Reproduce it with `python -B -m emule_workspace check-rust-rest-inputs --rust-sha <full-commit>`
and add `--workstream <id>` for a registered batch. On drift, compare the
router against the intended contract and refresh the provider revisions and
OpenAPI digest together. The check needs no network, runtime or compilation.
Hosted CI still verifies checkout access and actual daemon responses.

To check individual regressions in a completed Rust CI job, select its
`ci-evidence-*` ZIP by ID. Use the workflow head as the source, including
on a PR. The receipt separately identifies the tested merge revision.

```text
python -B -m emule_workspace retain-rust-actions-evidence --workflow ci.yml --run-id <run> --attempt <attempt> --source-sha <head> --artifact-id <archive> --test-job <job> --require-test <function>
```

Repeat `--require-test` with distinct Rust function names without module
prefixes. Select only tests available on that platform. For standalone macOS
jobs use `--workflow optional-platforms.yml`. The reader matches the checkout,
job, attempt and uploaded digest. It checks native job output or the musl
workspace log. Missing, repeated and ignored cases fail the check. A separate
`ok` after an interleaved native diagnostic requires a complete, passing
suite with all names accounted for. The report retains the case verdicts
without copying raw job logs. It grants no publication authority.

Headless Rust client build example:

- `python -B -m emule_workspace build clients --client emulebb-rust --config Release --platform x64` builds `repos\emulebb-rust` through Cargo and stages `emulebb-rust.exe` under `EMULEBB_WORKSPACE_OUTPUT_ROOT\tools\emulebb-rust\bin`.
- `python -B -m emule_workspace fetch-rust-android-tools` verifies pinned Linux Android SDK, NDK, JDK, Gradle and CLI archives. Registered hosts use `EMULEBB_COLD_CACHE_ROOT/android-tool-inputs` and `EMULEBB_COLD_CACHE_ROOT/android-emulator-inputs`. Standalone and unmanaged builds use the selected output's `cache` directory. Each fetch verifies bytes before updating its receipt. Fetching does not install the SDK or accept licenses.
- `python -B -m emule_workspace prepare-rust-android-toolchain` installs those inputs into a disposable Docker image and probes Java, Gradle, Android CLI, ADB and both API-28 NDK compilers offline as the actual non-root Linux/WSL operator. The native CLI uses an immutable version URL and checksum; the SDK's first-use launcher cannot fetch an unreviewed update. Changes to Android toolchain owners or pins require this check before push. Receipts and failure logs remain below the output root; APK compilation and device qualification are separate gates.
- `python -B -m emule_workspace validate-rust-android` runs the toolchain probe, fetches locked Cargo dependencies, then performs canonical Clippy/diagnostics checks, workspace test linking and a release executable link for `arm64-v8a` and `x86_64` with networking disabled. It checks the actual ELF CPU, Bionic loader and 16KB load alignment. Rust implementation and Android toolchain changes require Android qualification before integration. This is compilation evidence; it does not execute Android tests or produce a qualified APK. Clean source identities, failures and logs are retained below `EMULEBB_WORKSPACE_OUTPUT_ROOT/reports/rust-android`.
- `python -B -m emule_workspace validate-rust-android-ci --abi <abi>` runs that same validator and workspace lock on explicit GitHub checkouts without a materialized workspace manifest. It requires inherited workspace/output/Cargo paths and `EMULEBB_RUST_REPO`, `EMULEBB_TOOLING_REPO`, `MINIUPNP_ROOT` and `PCPNATPMP_ROOT`. Local runs use `validate-rust-android`; hosted receipts retain the actual GitHub run identity.
- `python -B -m emule_workspace fetch-rust-android-emulator-tools` verifies the pinned Linux x86_64 emulator archive as data. Add `--image min` for the API-28 AOSP image and `--image current` for the current API-37.2 16KB image. These inputs have a separate manifest/cache so ordinary local compile checks do not download system images. Fetching does not boot a device, accept licenses, or qualify Android/ChromeOS runtime behavior; hardware-accelerated emulator execution belongs on a capable Linux runner.
- `python -B -m emule_workspace prepare-rust-android-emulator` installs the emulator into an isolated Ubuntu 26.04 Docker image and executes its version probe offline as the non-root Linux/WSL user. Optional `--image min`/`--image current` inputs also receive installed API/revision/ABI/page-size-variant checks. The content-addressed image identity, failure logs and receipts remain under `EMULEBB_WORKSPACE_OUTPUT_ROOT/reports/android-emulator`. Emulator-owner changes require the tools-only probe before push; it does not download guest images or claim a guest boot. Runtime qualification requires usable KVM on the selected runner.
- `python -B -m emule_workspace package-emulebb-rust-linux --libc gnu --architecture amd64 --smoke` builds a source-inventoried GNU archive and DEB through Linux/WSL Docker. Repeat with `--architecture arm64` for the cross build; its network lifecycle requires a native ARM64 runner because QEMU user-mode cannot translate `SO_BINDTOIFINDEX`.
- Add `--test-scope full` to compile all workspace test targets. Native CPUs execute the complete workspace suite; cross CPUs execute the portable-library and durability subset, with native network execution still required on GitHub. The artifact manifest records compilation and execution coverage separately.
- `package-emulebb-rust-image-local --release-version <version>` collects both verified local GNU DEBs and exports a local OCI archive. Use `--assets-dir <verified-deb-directory>` for explicit inputs, or `--architecture amd64` / `--architecture arm64` for a focused build. Local and GitHub image builds share the pinned BuildKit worker, source/SBOM verification, retained diagnostics, and reusable layer cache. Builders never publish; GitHub promotion workflows own released images and artifacts.
- `smoke-emulebb-rust-image --archive <oci-archive> --image <built-tag>` loads the verified bytes into Linux/WSL Docker and runs the shared per-platform first-run, authentication, ownership, WebUI, health, and graceful-stop checks. Use the same `--architecture` selection as the build. This command verifies the archive's source and checksum before launching and retains fresh receipts below the output root.
- `validate-emulebb-rust-image --archive <oci-archive> --image <built-tag>` runs that fresh lifecycle proof plus checksum-pinned Trivy 0.75.0, per-platform SPDX inventories, and the fixable HIGH/CRITICAL vulnerability gate. It exports each CPU from the loaded image, verifies the export against the OCI config, and checks the SBOM's package architecture. The scanner receives a read-only single-platform archive without Docker socket access. Every CPU's failure evidence is retained, and any failed gate blocks validation. A prior receipt cannot satisfy this command.

Rust eD2K index-server build example:

- `python -B -m emule_workspace build ed2k-server --config Release --platform x64` builds the Linux-only `repos\ed2k-server` reference through WSL on Windows (or native Cargo on Linux) and stages `ed2k-server` under `EMULEBB_WORKSPACE_OUTPUT_ROOT\tools\ed2k-server\bin`. It does not launch the server or select it for test campaigns.

Full Windows local validation owns one bounded WSL session when the plan
requires Linux or Android checks. It keeps that session through the source-cache
fence, host checks, platform stages and final source verification. The selected
Harness process helper supplies PID-backed launch and caller-owned stdin; its source
revision and material helper hashes are retained with the local-check evidence.
Cached Harness imports are refused rather than silently replaced.
Folder-mounted output paths use the existing owned DrvFS mapping; its alias
remains available until the lifetime process and proxy have stopped.

Full Linux and image plans print and record an explicit
`linux-containers --setup-arm64` preparation stage before the expensive host
gate. That stage registers only the pinned ARM64 emulator and proves real ARM64
execution. Ordinary native-musl and Android-only plans check Docker readiness
without requesting ARM registration. Later platform preflights still run.

The session uses a six-hour `timeout` around a stdin consumer, with a five-second
termination grace. Closing its owned pipe lets that process finish even when
startup is interrupted before PID capture. It verifies boot and owned-process
identity between stages; any signal fallback requires the original kernel and
start-time identity. It stops only its own process and proxy on completion or
interruption and fails if teardown cannot be verified. This requires the selected
Harness launcher's optional `stdin` API; an older helper fails before launch.
Receipts are below
`EMULEBB_WORKSPACE_OUTPUT_ROOT/reports/local-check/<repo>/<run>/wsl-session.json`.
Commit checks, documentation-only pushes and native Linux validation do not
create a WSL session. Inherited environment, Cargo build-job limits, normal
hooks and the required validation matrix remain unchanged. Standalone platform
commands still require the explicit `linux-containers --setup-arm64` operation
when the current local kernel lacks ARM64 execution support.

Python test examples:

- `test python` runs the default fast pytest collection
- `test python --path <harness-test-path> --expression pending --quiet` runs a focused pytest selection

Windows VM package-smoke examples:

- Copy `vm-lab.example.json` to ignored `vm-lab.local.json`, set Windows 10/11 ISO paths, and set `EMULEBB_VM_TEST_PASSWORD` in the shell.
- `python -B -m emule_workspace vm-lab prepare --matrix win10,win11` prepares Hyper-V guests and the `emulebb-clean` checkpoint.
- `python -B -m emule_workspace test windows-vm --matrix win10,win11 --profile package-smoke --release-version 0.7.3-rc.1 --skip-build` restores each guest, copies the release ZIP, runs local package smoke, collects artifacts, and restores the clean checkpoint.
- Host VM orchestration is owned here; guest-side package-smoke harness templates are loaded from `repos\emulebb-build-tests\emule_test_harness`.

## Validation And Test Model

`validate` is intended to catch canonical workspace drift before a longer build:

- missing `repos` or `workspaces` roots
- missing dependency repos
- missing canonical app worktrees
- stale canonical app anchor state in `repos\emulebb`
- app worktrees checked out on the wrong branches
- dependency repos not aligned with their active local `origin/HEAD` pins
- active documentation hardcoding machine-specific absolute paths
- active workflow docs/scripts drifting back to `.sln` / `.slnx` entrypoints
- active warning suppressions drifting beyond the approved narrow third-party exceptions
- modified tracked text files drifting from repo `.editorconfig` / `.gitattributes`
- tracked PowerShell files outside the approved package runtime boundary,
  `repos\emulebb-build\emule_workspace\release_assets\emulebb\scripts\*.ps1`
- missing shared test helper scripts

Tracked-file cleanliness is intentionally a separate explicit audit via
`repos\emulebb-tooling\ci\check-clean-worktree.py`, so in-progress feature work
does not get blocked by routine `validate`.

The setup/build contract is intentionally narrow:

- `emulebb-build` owns workspace topology, managed app worktree creation, and full `sync` reconciliation.
- `emulebb-build` assumes that topology exists and only self-heals the clean setup-owned `repos\emulebb` anchor when validation needs it to match current `origin/main`.

The test flows use the manifest-configured app variants:

- test build target: `community`
- test run target: `main`
- live-diff baseline target: `community`

`build tests` honors the selected `--config` value for both `x64` and `ARM64`.
Native app test execution requires `--platform x64`.

## Implementation Notes

- ARM64 Crypto++ overrides are generated under
  `EMULEBB_WORKSPACE_OUTPUT_ROOT/builds/arm64-overrides`.
- Tool-install fallbacks are allowed where they are genuinely about tool
  discovery, such as standard Perl or Visual Studio install locations.
- Workspace-specific hardcoded local paths are not part of the supported model.
- Legacy pre-canonical branch names are not part of the supported workflow.
