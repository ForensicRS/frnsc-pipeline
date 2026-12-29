# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `windows.ntds` and `windows.update_history`, from frnsc-esedb: Active Directory accounts,
  groups, members and more from `ntds.dit`, and Windows Update's history. **The timeline of a
  domain controller holds secrets:** password hashes as their encrypted bytes and BitLocker
  recovery passwords. Treat the output as the database itself.
- The log history, `summary.json`'s `databases` and `run --recover-deleted` also cover
  Windows Update's database. Not `ntds.dit`: its raw rows carry password hashes.
- `windows.webcache`, `windows.search` and `windows.bits`, from frnsc-esedb: Internet Explorer
  and legacy Edge history, cache and downloads; the Windows Search index; BITS jobs and transfers.
- The log history, `summary.json`'s `databases` and `run --recover-deleted` also cover Windows
  Search and BITS databases. Not WebCache: these hold raw rows, and its rows hold cookie values.

- `run --recover-deleted` also covers SRUM and UAL databases: the rows their pages still hold and
  their tables no longer offer go to `<source>/recovered-records.jsonl`, each labelled
  `flagged_deleted` or `carved`, with how it relates to the current row of its id and the columns
  not read. SRUM records also carry the names the current ID map gives (`current_id_map`).
- SRUM and UAL databases are read through the transaction logs beside them: the timeline is what
  Windows recovery would leave, plus the rows a committed delete removed, and every change the
  logs hold goes to `<source>/log-history.jsonl`. `summary.json` says what the replay gave.
  Changes only recycled log segments still hold are listed there too, marked `carved`.
- `run --replay-budget <MiB>`: how many changed pages replaying a database's logs may hold (256 MiB
  unless said). A replay refused for it says so, and the manifest names a budget that was set.
- `summary.json` lists each SRUM and UAL database (`databases`): tables no parser reads, whether
  it needs its transaction logs, and remnant counts (`null` when not looked for). A database whose remnants could not be searched
  whole is a finding and a loss (`losses.unsearched_databases`).
- `windows.recyclebin`, `windows.powershell.history` and `windows.scheduled_tasks`, from
  frnsc-winfiles. All three can be planned; a locked run reads only the console host's history
  (README, limitations).

### Changed

- Plans, locked runs, approvals, seals and MCP forensic mode are marked experimental and frozen.
  Known limit: a locked run can miss Linux and macOS shell history. Ordinary runs are not
  affected.
- **Breaking:** `manifest_version` is 2. The manifest carries `losses` (and
  `max_registry_keys` when set), so a manifest from an older build never compares equal.
- In a locked run the parsers get an inventory of only what the lock names, so one that finds its
  files there no longer tries, and is refused, every file the plan left out. A `ReadOutsideLock`
  finding and `lock.denied` now mean that a parser reached outside the lock by itself; that is
  still refused and reported. The `inventory.jsonl` written out is still the whole source's.
- **Breaking for library users:** `evidence::registry_from` returns the concrete
  `HiveRegistryReader` (`Option<Arc<HiveRegistryReader>>`), not `Option<Arc<dyn Registry>>`, and
  `EvidenceSource` has a new public field, `hives`, that code building one must set.

### Added

- A locked run says how much of each source its lock left out: `lock.not_offered` in
  `summary.json` (`files`, and `by_format` for those of a recognized format), printed by
  `plan run` and given by the MCP `run_plan` and `run_summary` answers.
- Shortcuts and Jump Lists (the new frnsc-shell crate): `windows.lnk` and `windows.jumplists` are
  in the standard catalog, so `run` and `bench` include them, and the resolver can open one
  `.lnk`, automatic destinations or custom destinations file. Both can be planned (737
  definitions: 87 parser, 2 gap, 648 unmapped), with limits: a locked run reads only the links in
  Recent (Windows and Office) and Startup; links in the Start Menu, on the Desktop or planted
  elsewhere need an ordinary run. On a flat collection a lock names no `.lnk`, and Jump Lists are
  found by file name only when none is at its normal location.
- `run --recover-deleted` carves deleted registry keys and values from every hive into
  `<source>/recovered.jsonl`, one line each with its hive and cell offset. They never enter
  `timeline.jsonl`. The manifest records it (`recover_deleted`), and `summary.json` counts the
  lines per source (`recovered`). A hive that cannot be scanned is a finding and a loss. Locked
  runs do not recover.
- `run --max-registry-keys <N>` sets how many keys of one definition the registry collector takes
  (10,000 by default, unchanged). A definition that is cut says so in the source's errors, and a
  cap other than the default is recorded in the manifest (`max_registry_keys`). Locked runs keep
  the default.
- `losses` in `summary.json` (per source and for the run), in `manifest.json` and in the MCP
  `run_plan` and `run_summary` answers: how much was skipped, lost or left unread. `run` and
  `plan run` print it, and with `--fail-on-loss` exit with status 3 when it is not zero.
  `run_summary` also gives `parsers_failed`. `losses.limits` counts the parser errors that are
  a limit of ours (such as the registry collector's cap) and `losses.damage` everything else.
  `--fail-on-loss` stays strict: it fails on both. In a locked run, a parser error that is only
  the lock refusing a file the plan left out is no loss and is not listed in `errors`, however
  many there are. `lock.denied_total` counts every refusal, and `lock.denied` lists the first 100
  refused paths, in path order. The exception is a refusal that ends a parser (it fails to start,
  or a parser that pushes its records returns it as its result): that one stays in `errors`, as
  the parser may have left locked files unread, and is no loss only while it is among the first
  100 errors of the source.
- A dirty registry hive read without its transaction logs counts as a loss
  (`losses.unreplayed_hives`), as a dirty ESE database or `Amcache.hve` does.
- Registry hives whose cells a parser could not read get a finding in the source's
  `findings.jsonl` (frnsc-hive `read_losses`).

### Fixed

- A locked run reads a file the lock found by its name alone even when a file of another
  definition of the same parser, not in the plan, is at its normal location, as long as the two
  definitions share no file name (the Security and System logs). Before, the parser saw that one,
  did not search by name, and left the locked file unread without a word. Definitions that share a
  name are still affected: see the README's limitations.
- The console line of `run` and `plan run` counts every error, not the first 100 that are kept
  in full.

### Security

- A link's stored target is part of what a lock fixes: the inventory records it (forensic-rs
  `InventoryEntry::link_target`), and a locked run passes `read_link` through as it passes
  metadata. A lock made before for a source holding symlinks must be made again. `linux.units`
  uses it to report masked units.

- A folder source resolves its symlinks as a chroot (forensic-rs `StdVirtualFS::confined_to`): an
  absolute link (`etc/systemd/system/syslog.service -> /usr/lib/systemd/system/rsyslog.service`)
  is the collection's own file, never the examiner's. A relative link climbing out of the folder
  is still refused. On a UAC collection of an Ubuntu host this clears 21 refusals and adds 168
  `linux.units` records.
- The engine identity names its build (compiler, target, profile, opt-level, debug assertions,
  features, the sha256 of `RUSTFLAGS`) and the sha256 of its own executable, and a lock runs only
  on the binary that made it; the refusal says what differs. A patch given with `--config`,
  dependencies resolved without `--locked`, an edited registry source or a gitignored file
  compiled in changed the code without changing the identity (forensic-rs ADR-0006, amended
  2026-12-12). Every earlier lock no longer runs.
- serde_json 1.0.157 in `Cargo.lock` (RUSTSEC-2026-0649, RUSTSEC-2026-0650). This changes the
  engine identity: locks made by an earlier build no longer run, and their seals verify their
  files but not a re-run. curve25519-dalek's RUSTSEC-2026-0620 (AVX-512 backend) does not apply:
  that backend is nightly-only on 4.x and the engine builds on stable.

### Security

- `plan seal` and `plan cosign` require `--evidence` and re-run the lock over it (through the
  same approval gate: `--approval`, `--trust`) before signing; nothing is signed unless the
  re-run gives the run's manifest byte for byte. A seal over outputs the engine did not produce
  used to pass every `plan verify` check (forensic-rs ADR-0007, amended 2026-12-12).
- `plan verify` reports INTEGRITY VERIFIED without `--evidence` (the files are the ones sealed;
  the analysis was not reproduced there) and REPRODUCED with it; it says whether the seal was
  made after a re-run (`seal_version` 2) or not. It used to print VERIFIED for both.
- Folder sources are read through `StdVirtualFS::confined_to`: a symlink that leads out of the
  collection is never opened, so a lock refuses it and a run reports it, instead of hashing and
  parsing a file of the examiner's machine as evidence (ADR-0006, amended 2026-12-12).
- A locked run hashes every input again after it ran; a file that changed while it was read
  fails the run before `manifest.json` is written, so it can't be sealed.
- The MCP `run_plan` tool's seal command includes `--approval`, `--trust` and `--evidence`.

### Fixed

- `plan verify --evidence X --work-dir D` deleted `D` entirely when the re-run finished, the
  evidence and the sealed run with it when they were inside `D`, and deleted an existing
  `D/rerun` first. The re-run now works in a new `D/verify-<pid>` subdirectory, removes only that
  (and `D` when that leaves it empty), and refuses to start if the subdirectory exists.
- Windows: a triage folder or an image's folder was opened through its verbatim path
  (`\\?\D:\...`, what `canonicalize` returns there), which forensic-rs's `FPath` cannot hold, so
  every source walked empty (no inventory, no records). The prefix is now dropped first.

### Added

- Every Windows event log is read (frnsc-winevt): `windows.evtx` declares the catch-all
  `WindowsEventLogs` after its six named definitions, so `run` and `plan init` cover Defender,
  TaskScheduler, the RDP channels, WMI, WinRM, BITS and the rest (737 definitions: 83 parser, 1
  gap, 653 unmapped). On the Unizar PC5 triage: 109 logs with records instead of 8, EVTX
  records 17,083 -> 69,905.
- Linux logs (frnsc-linux): syslog lines with an RFC 3339 timestamp (rsyslog's
  `RSYSLOG_FileFormat`, Ubuntu's default since 23.10) are parsed; every such line used to be an
  error. Gzip-compressed rotations (`auth.log.2.gz`, `dpkg.log.3.gz`) are decompressed, with the
  output capped, instead of parsed as compressed bytes. `Cargo.lock` gains flate2 and
  miniz_oxide, which changes the engine identity. On a UAC triage of an Ubuntu host: syslog
  0 -> 68,280 records, run errors about 15,000 -> 44.
- Per-parser counts: in a serial run each source's `summary.json` entry gives every parser's
  records, findings and errors (`parsers`), the parsers that ran with no record
  (`parsers_empty`) and those that failed to start (`parsers_failed`; they used to be counted as
  skipped, with a declined reason). `run` and `plan run` print both lists, and the MCP run result
  carries them. A parallel run omits `parsers` and `parsers_empty`: it counts by task and runs the
  correlated parsers as one module. Before, only a per-source total was reported, so a parser
  that silently read nothing was invisible.
- ShellBags: frnsc-winreg-activity's `windows.registry.shellbags` is in the standard catalog,
  so `run` and `plan init` include it. It reads both BagMRU roots: NTUSER and the user's
  `UsrClass.dat` (`HKU\<sid>_Classes`), where Windows 7 and later keep most of them. It plans
  through frnsc-artifacts' new local `WindowsShellBags` definition (737 definitions: 82 parser,
  1 gap, 654 unmapped). The parser was built but never registered, so folder access was
  silently missing from every run.

- The engine identity names its local crates: `build.rs` records, for this crate and every
  crate patched to a local checkout, the git commit and whether the checkout was dirty
  (`Engine::sources`, frnsc-plan's type). `Cargo.lock` names those crates only by version, so a
  change to their code used to leave the identity unchanged. Paths come from the
  `.cargo/config.toml` files cargo reads for this package; build locally with
  `scripts/patch-toml.sh > .cargo/config.toml` (in the hub) instead of `--config <file>`, or the
  crates are recorded as `unknown`.
- `plan seal`, `plan cosign` and `plan verify` refuse an engine built from uncommitted or unknown
  sources; `--allow-dirty-engine` accepts it for development (the seal records it as dirty).
  `plan lock`, `plan run` and `mcp` warn when the engine they run cannot be sealed. A refused
  locked run names each local crate whose commit differs from the lock's.

- Plans (forensic-rs ADR-0006). A plan is a JSON file naming parsers, the ForensicArtifacts
  definitions each one reads, and analyzers; it names no path and no evidence.
  - `plan schema` prints its JSON Schema (from `ValueSchema::to_json_schema`), the format an AI
    is given to propose a plan.
  - `plan init` writes every plannable parser with every definition it declares, plus every
    analyzer, to cut down from. A parser is plannable when it declares its definitions
    (`Requirement::Artifact`); 28 of the 33 are.
  - `plan validate` checks a plan against the build: unknown or duplicate parsers, definitions
    the knowledge base lacks or the parser does not declare, unknown analyzers.
- Locks (forensic-rs ADR-0006). `plan lock <plan> --input <evidence> --out <lock> --host <name>`
  resolves a plan against one case: per source, the digest of its inventory (the same listing
  a run writes as `inventory.jsonl`), the hive registry backend with every file it opened, and
  per task every file its selectors located (through the same `locate_artifact_files` the
  parsers use), each with its size and sha256. Also the plan digest, the engine (tool, version,
  the sha256 of its `Cargo.lock`), the knowledge-base commit, the host, the acquisition, and
  every component at its version. Files are hashed once each, streamed, when they become
  inputs. The same plan over the same evidence gives a byte-identical lock wherever the
  evidence sits; a file no task selects changes it only if its path or size does. A selector
  that matches a directory is listed under the task's `directories`, not locked.
- A lock also names each located file's companions: the files the format crates' file-set
  factories (`EseLogSetFactory`, `SqliteWalSetFactory`) group with it by name, such as an ESE
  database's logs and checkpoint or a SQLite database's `-wal`/`-journal`/`-shm`, which the
  parsers replay. They are locked as inputs with `companion_of`, and the two factories are
  locked as components.
- Locked runs (forensic-rs ADR-0006). `plan run <lock> --input <evidence> --out <dir>` refuses,
  before writing anything, when the engine, the knowledge-base commit, a component version,
  the host, the sources, a source's inventory digest, or any input's size or sha256 differs from
  the lock. Then it runs the locked tasks (and the plan's analyzers) serially over a view of each
  source that reads only the locked files: listings and metadata are whole (the verified
  inventory fixes them), but opening an existing file the lock does not name is refused as "not
  found", counted, and reported in `summary.json` (`lock.denied_total`, the first 100 paths)
  and as one `ReadOutsideLock` finding. The hive registry is rebuilt over that view. The
  manifest names the plan digest and the lock's sha256 (`plan`, `lock`); a plain `run`'s
  manifest and summary are unchanged. Over the Unizar W10-PC5 triage, the 28-task plan gives
  byte-identical manifests on two runs, no refused open, and the same record count as a plain
  run for every planned parser.
- A plan's digest is the sha256 of its canonical JSON (frnsc-plan's strict RFC 8785 subset), so
  any program can recompute it from the plan file; it was serde's compact output. `analyzers`
  is now a required plan field (it may be empty), so a plan file and its parsed form always
  have the same digest. Locks made before this change name the old digest and must be made
  again.
- Depends on frnsc-plan (not on crates.io yet; patched to a local checkout or, in CI, to
  GitHub).
- Seals (forensic-rs ADR-0007, through frnsc-plan). `plan keygen --out <stem>` makes an Ed25519
  examiner key. `plan seal --plan --lock --run --key --out` signs a DSSE seal of a locked run
  (the plan, lock and manifest digests, the engine, and the proposer: a person by default, or
  `--ai-model <id> --prompt-file <file>`, of which only the sha256 is sealed; `--after <seal>`
  chains it to an earlier seal). It refuses a run whose outputs or digest chain do not hold
  together. `plan cosign <seal> ... --key` adds a reviewer's signature.
- `plan verify <seal> --plan --lock --run --trust <pub>...` checks a seal with no AI and no
  network, printing each check: envelope, signatures (by trusted keys), digests, chain, outputs.
  With `--evidence <input>` it also re-runs the lock (`plan::execute::rerun_check`, in a work
  directory it removes) and requires the new manifest to equal the sealed one byte for byte,
  which also re-checks the inventory and every input hash. Over the Unizar W10-PC5 triage:
  2.6 s at 7 MB peak for the files, 16.7 s at 25 MB with the re-run; one flipped output byte
  fails only `outputs`.
- Approvals (forensic-rs ADR-0009, through frnsc-plan). `plan approve --plan --lock --key
  [--ai-model --prompt-file] [--after] --out` signs a DSSE approval of a lock before it runs:
  the plan and lock digests, the engine and the proposer. `plan run --approval <file> --trust
  <pub>...` refuses, before reading anything, unless a trusted key approved exactly this lock
  (`plan::execute::check_approval`); the run's manifest then names the approval's sha256 in
  `approval` (absent for ungated runs, which keep their bytes). `plan seal` seals a gated run
  `after` its approval by default and refuses another `--after`. `plan verify --approval
  <file>` adds the `approval` check (and the re-run goes through the same gate); a gated run
  verified without its approval fails that check. Over the Unizar W10-PC5 triage: approving
  takes under 0.01 s; the gated run 16.3 s at 25 MB, its outputs identical to the ungated
  run's and its manifest different only by `approval`.

- MCP forensic mode (forensic-rs ADR-0010): `frnsc-pipeline mcp --evidence --case-dir --host
  --ai-model --trust <approver.pub>...`, a stdio MCP server on frnsc-mcp over one case. Tools:
  `catalog`, `propose_plan` (validate; a valid plan is locked into `proposals/NNN/` with the
  prompt, and the answer carries the examiner's `plan approve` command), `proposal_status`,
  `run_plan` (refuses without a trusted approval of exactly that lock; runs into `runs/NNN/`;
  answers with the `plan seal` and `plan verify` commands), `run_summary`, `findings` and
  `records` (streamed, filtered by artifact, UTC-seconds window and text, paged by cursor,
  capped at 200 items and 256 KiB, long strings cut; evidence-derived text wrapped as
  untrusted; a raw-line prefilter skips parsing lines that cannot match: over Unizar's 450 MB
  timeline a full scan went from 10.3 s to 1.5 s at a flat 12 MB, with the same matches). The server holds no key; every call is audited to `audit.jsonl`. Library:
  `mcp::{server, serve, McpOptions}`.
- Depends on frnsc-mcp (not on crates.io yet; patched like frnsc-plan).

### Changed

- Built on forensic-rs with ADR-0005's amendment: inventories record no directory sizes and
  `core.container_inventory` no longer emits a container's own birth and access times, so the
  same evidence on another host gives the same inventory digest, lock and timeline. Inventory
  digests, and so locks and seals, differ from earlier builds.

- `Cargo.lock` is tracked. The engine identity in every lock and seal is the sha256 of this
  file, so with it untracked a seal made on one machine could not be re-run on another (a
  fresh resolve gives another digest). Build with `--locked` and a patch file listing the same
  sibling crates, so the lock is not rewritten.
- `plan::execute::run_lock` takes `approval: Option<&Approved>`, and `rerun_check` takes the
  approval bytes and the trusted keys. `RunManifest::with_lock` takes the approval digest.
