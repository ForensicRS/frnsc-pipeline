# frnsc-pipeline

A complete forensic pipeline built from every ForensicRS crate, and a benchmark that tells
whether each parser is fit to run inside one.

Part of the [ForensicRS](https://github.com/ForensicRS) ecosystem, built on
[`forensic-rs`](https://github.com/ForensicRS/forensic-rs).

## What it does

```text
input (folder | raw / split-raw image)
  │  evidence.rs: MountResolver + ContainerFs
  │   image ─► split segments ─► partitions (frnsc-vsys) ─► NTFS volumes (frnsc-ntfs)
  ▼
one source per volume: FileSystem + Registry (frnsc-hive, from the hives on that volume)
  │  run.rs: TriagePipeline (or ParallelPipeline) per source
  ▼
parsers (catalog.rs) ─► analyzers (ExecutionCorrelator) ─► sinks
  ▼
<out>/summary.json
<out>/<NN-source>/inventory.jsonl  every entry of the source, once, with its probed format
<out>/<NN-source>/timeline.jsonl   records + provenance id + confidence
<out>/<NN-source>/provenance.json  provenance side table
<out>/<NN-source>/findings.jsonl   analyzer findings, anomaly tallies, parser and hive errors
<out>/manifest.json                every component and version, the KB commit, sha256 of each file above
```

- **Every volume is its own source.** Records of two volumes are never merged.
- **The serial run is deterministic.** The same input produces byte-identical output, and so
  an identical `manifest.json`, wherever the evidence sits on disk: no host path is written.
  Two runs reproduce each other when their manifests are equal. A parallel run's manifest says
  `"reproducible": false`.
- **Memory does not grow with the evidence** (forensic-rs ADR-0008). Provenance is kept in files
  under `--work-dir` (default `<out>/.work`, never inside the evidence, removed after a
  successful run) and read back through a bounded cache; run errors are a bounded sample plus
  counts by kind (`errors_total`, `errors_by_kind` in `summary.json`).
- **A parser that read nothing says so.** In a serial run, `summary.json` gives each parser's
  records, findings and errors (`parsers`), names the parsers that ran with no record
  (`parsers_empty`) and those that failed to start (`parsers_failed`), and `run` prints both
  lists under each source.
- **Loss is countable.** `summary.json` and `manifest.json` carry `losses`: a `total` and what
  it is made of (parser errors, parts of a source that did not open, registry hives with
  unreadable cells, dirty hives read without their logs, inventory errors, parsers without a catalog, parts of the input not mounted).
  `limits` counts what stopped at a cap of ours and `damage` the rest.
  In a locked run, what the plan left out is no loss: it is under `lock` (see [Plans](#plans)).
  It counts signals, not distinct objects. `run` and `plan run` take `--fail-on-loss` to exit
  with status 3 when the total is not zero; the output is written either way. A real triage often
  has losses (a collector cap, a dirty `Amcache.hve`), so read them before treating 3 as a
  broken run. A parser that skips something without reporting it is not counted.
  The registry collector takes at most 10,000 keys of one definition; `run --max-registry-keys`
  raises that, at the cost of memory and output size.
- **Deleted registry entries, when asked.** `run --recover-deleted` carves deleted keys and values
  from every hive into `<source>/recovered.jsonl`, each with its hive and cell offset. They are
  leads, not current state, so they never enter `timeline.jsonl`. A deleted value does not say
  which key it was in.
- **Secrets.** From a domain controller, `timeline.jsonl` holds the password hashes of its
  accounts as their encrypted bytes and BitLocker recovery passwords. With the controller's SYSTEM
  hive the hashes can be decrypted: treat the output as the database itself.
- **ESE transaction logs.** A SRUM, UAL, WebCache, Windows Search, BITS, Active Directory or Windows Update
  database that was not shut down cleanly is read through the logs beside it. The timeline holds what Windows recovery would leave, plus the rows a
  committed delete removed where the logs hold their values (`ese.log.deleted`). Every logged
  change, rolled back and unfinished ones too, is in `<source>/log-history.jsonl`, with or without
  `--recover-deleted`. A database whose logs cannot be replayed is read as the file has it.
  Replaying holds up to 256 MiB of changed pages; `run --replay-budget <MiB>` raises that for a
  database refused for it, and reading the logs for history holds up to about four times as much.
- **ESE remnants, in the same pass.** It also writes `<source>/recovered-records.jsonl`: entries
  flagged deleted and records carved from page free space in every table of the SRUM, UAL,
  Windows Search, BITS and Windows Update databases. The log history covers the same five.
  WebCache and `ntds.dit` are in neither: these files hold raw rows, and theirs hold cookie values
  and password hashes (`esedb` reads them). A remnant is not always a deletion: `relation` says whether a current row has its id
  and differs from it, and a carved record can be a false match. Only pages still part of a table
  are searched. `summary.json` names the tables no parser reads, with or without the flag.
  Every record of a database, current ones too, comes out with frnsc-esedb's `esedb` tool.
- **`ExecutionCorrelator` joins Amcache with `$MFT`.** It reports executables that are
  deleted from, or absent in, the volume, and it follows hard links through `ntfs.paths`.

## Usage

```sh
cargo run --release -p frnsc-pipeline -- catalog
cargo run --release -p frnsc-pipeline -- run --input path/to/C --out out/ --host HOSTNAME
cargo run --release -p frnsc-pipeline -- run --input disk.raw --out out/ --host HOSTNAME --parallel
cargo run --release -p frnsc-pipeline -- bench --out readiness.md --json readiness.json
cargo run --release -p frnsc-pipeline -- bench --evidence path/to/C --evidence vol.ntfs --strict
```

`--host` is required because the host name is analyst input and the tool never guesses it.
`--acquisition` defaults to `image-read` for an image and `remote-collection` for a folder.

## Plans

**Experimental, and frozen.** Plans, locked runs, approvals, seals and MCP forensic mode were an
experiment and are not being developed further. Do not rely on them for casework; see
[Coverage and limitations](#coverage-and-limitations). Ordinary runs are not affected.

A plan names what to run by parser and ForensicArtifacts definition, never by path
(forensic-rs `docs/adr/0006-plan-and-lock.md`):

```json
{ "plan_version": 1,
  "tasks": [ { "parser": "windows.evtx",
               "select": [ { "definition": "WindowsXMLEventLogSecurity" } ] } ],
  "analyzers": [] }
```

```sh
cargo run --release -p frnsc-pipeline -- plan schema              # the JSON Schema of a plan
cargo run --release -p frnsc-pipeline -- plan init --out plan.json
cargo run --release -p frnsc-pipeline -- plan validate plan.json
cargo run --release -p frnsc-pipeline -- plan lock plan.json --input path/to/C --out plan.lock.json --host HOSTNAME
```

The lock is the plan resolved for one case: every file each task will read with its sha256,
the digest of each source's inventory, the hive files the registry backend reads, every
component at its version, the knowledge-base commit and the sha256 of the engine's
`Cargo.lock`. The same plan over the same evidence gives the same lock, byte for byte.

```sh
cargo run --release -p frnsc-pipeline -- plan run plan.lock.json --input path/to/C --out out/
```

`plan run` checks everything the lock names against the evidence and the build and refuses,
writing nothing, on any difference. It then reads only the locked files. The run is serial and
its manifest names the plan and the lock. For each source, `lock` in `summary.json` says what was
outside it:

- **`not_offered`**: the parsers get an inventory of only what the lock names, so one that finds
  its files there (event logs, browser databases, shortcuts, Jump Lists, ...) never tries another.
  `files` counts every file left out and `by_format` those of a recognized format, such as
  `"frnsc-shell-lnk": 150`; `plan run` prints both. To see which they are, take the files of that
  `format` in `inventory.jsonl`, which lists the whole source, that the lock does not name. To
  read them, add their definition to the plan and lock it again.
- **`denied_total`** and **`denied`**: a parser that reaches for another file by itself is refused
  ("not found") and reported, with a `ReadOutsideLock` finding. Every refusal is counted, and the
  first 100 refused paths, in path order, are listed. The Linux and NTFS parsers search the
  filesystem and not the inventory, so a plan that selects only some of their definitions, or a
  source with a file beside `$MFT` that no definition names (`$Boot`), still gives refusals.

## Seals

A seal signs a locked run (forensic-rs `docs/adr/0007-sealing.md`, implemented in frnsc-plan):
a DSSE envelope around the digests of the plan, the lock and the run's manifest, the engine,
and who proposed the plan. `plan seal` and `plan cosign` re-run the lock over the evidence first
and sign only if that gives the run's manifest byte for byte. Verifying needs no AI and no
network:

- without `--evidence`, `plan verify` reports **INTEGRITY VERIFIED**: the files are the ones a
  trusted key sealed (and the sealer re-ran them before signing);
- with `--evidence`, it re-runs the lock itself and reports **REPRODUCED**: the outputs are what
  this engine makes of this evidence.

```sh
cargo run --release -p frnsc-pipeline -- plan keygen --out examiner          # examiner.key (0600), examiner.pub
cargo run --release -p frnsc-pipeline -- plan seal --plan plan.json --lock plan.lock.json --run out/ --key examiner.key --evidence path/to/C --out seal.json
cargo run --release -p frnsc-pipeline -- plan cosign seal.json --plan plan.json --lock plan.lock.json --run out/ --key reviewer.key --evidence path/to/C
cargo run --release -p frnsc-pipeline -- plan verify seal.json --plan plan.json --lock plan.lock.json --run out/ --trust examiner.pub --evidence path/to/C
```

`plan seal` takes `--ai-model <id> --prompt-file <file>` for an AI-proposed plan (only the
prompt's sha256 is sealed) and `--after <seal>` to chain it to an earlier seal.

### Approving a lock before it runs

An approval (forensic-rs `docs/adr/0009-approval.md`) is signed over a plan and its lock before
anything is parsed: the reviewer approves the exact files the run will read, and who proposed
the plan. A gated run refuses to start without it, names it in its manifest, and is sealed after
it.

```sh
cargo run --release -p frnsc-pipeline -- plan approve --plan plan.json --lock plan.lock.json --key approver.key --ai-model <id> --prompt-file prompt.txt --out approval.json
cargo run --release -p frnsc-pipeline -- plan run plan.lock.json --input path/to/C --out out/ --approval approval.json --trust approver.pub
cargo run --release -p frnsc-pipeline -- plan seal --plan plan.json --lock plan.lock.json --run out/ --key examiner.key --ai-model <id> --prompt-file prompt.txt --approval approval.json --trust approver.pub --evidence path/to/C --out seal.json
cargo run --release -p frnsc-pipeline -- plan verify seal.json --plan plan.json --lock plan.lock.json --run out/ --trust examiner.pub --trust approver.pub --approval approval.json
```

## MCP forensic mode

`frnsc-pipeline mcp` is a stdio MCP server (forensic-rs `docs/adr/0010-mcp-forensic-mode.md`,
transport from frnsc-mcp) over one case. An AI proposes plans; the engine validates and locks
them; the examiner approves each lock and seals each run in a terminal, with their own keys. The
server holds no key.

```sh
frnsc-pipeline mcp --evidence path/to/C --case-dir case/ --host W10-PC5 --ai-model <model id> --trust approver.pub
```

| Tool | What |
|---|---|
| `catalog` | Plannable parsers with their ForensicArtifacts definitions; analyzers |
| `propose_plan` | Validates a plan; a valid one is locked into `case/proposals/NNN/`, with the `plan approve` command for the examiner |
| `proposal_status` | Approved (by a `--trust` key, for exactly that lock)? Run? Sealed? |
| `run_plan` | Runs an approved lock into `case/runs/NNN/`; refuses without the approval; returns the `plan seal` command |
| `run_summary`, `findings`, `records` | Read a run back: counts plain, evidence-derived text as `{"untrusted": true, "data": ...}`, paged and bounded (`records` streams the timeline, filtered by artifact, time and text) |

Every tool call and access decision goes to `case/audit.jsonl`. The model never reads the
evidence, only the outputs of approved, reproducible runs. `--ai-model` is declared by the
examiner (MCP's `clientInfo` names the client, not the model); `prompt` is the task text the
model submits with each plan, approved and sealed by its sha256.

## Pipeline-readiness benchmark

`bench` runs every parser of the catalog alone, over these corpora:

- `empty`: no filesystem and no registry.
- Five `garbage-*` corpora (zeros, 0xFF, noise, empty files, real magic followed by noise).
  Each one plants its bytes at every well-known artifact path, under both `C:/…` and `…`.
- Two valid synthetic corpora (`fixtures.rs`):
  - loose NTFS files (`$MFT`, `$J`, `$I30`, `$SDS`) plus a FeatureUsage registry,
  - a GPT disk with an NTFS partition, opened through the same code path as a real image.
- Anything passed with `--evidence`.

| check | passes when |
|---|---|
| `descriptor` | the id is non-empty and unique, a version is set, and artifacts are declared |
| `empty` | with no sources, the parser neither panics nor emits a record |
| `garbage` | hostile bytes never make it panic |
| `coverage` | a valid corpus gives it records (`skip` means untested) |
| `determinism` | two runs give identical records and findings |
| `cancellation` | once the pipeline says stop, it emits nothing more |
| `provenance` | every record's provenance resolves, the host is the run's host, and `@timestamp` is a date |
| `parallel` | the parallel pipeline yields the same records as the serial one |

Crates that parse an artifact but have no `ArtifactParserFactory` are listed as **gaps**.
They are not wrapped here: the factory belongs in the crate itself.

## Adding a crate

1. Add the dependency to `Cargo.toml`.
2. Add a `CatalogEntry` in `src/catalog.rs`: a `Parser`, a `Format`, a `Backend`, or a
   `Gap` until it has a factory.
3. If no existing corpus feeds the parser, add a valid fixture in `src/fixtures.rs`, and plant
   its artifact path in `ARTIFACT_PATHS`.
4. Run `cargo test -p frnsc-pipeline` and `bench`. Once the parser passes, pin it in
   `tests/readiness.rs`.

## Development

```sh
cargo test -p frnsc-pipeline
../forensic-testenv/tools/fetch.py --crate frnsc-pipeline   # real samples for tests/real_samples.rs
```

## Coverage and limitations

- **Images:** raw, split raw (`.001`…), MBR/GPT and NTFS only. E01 and VHD(X) have no format
  factory yet, and neither do filesystems other than NTFS.
- **Folder layout:** folders must be rooted at the system drive (KAPE-style `C/`). The hive
  reader and Amcache look for fixed paths such as `Windows/System32/Config`. On other layouts,
  for example Brimor Labs' flattened `registry/<user>_NTUSER.DAT`, those parsers skip, while
  the NTFS parsers still find their files by name.
- **Symbolic links** inside a collection are not followed by walk-based discovery.
- **Parallel mode:** records are written in completion order, and provenance ids follow that
  order. Record content is the same as in serial mode.
- **Shortcuts and Jump Lists in locked runs:** only the links in Recent (Windows and Office) and
  Startup are read. Links in the Start Menu, on the Desktop or planted elsewhere need an ordinary
  run; `lock.not_offered` counts them. On a flat collection a lock names no `.lnk`, and Jump Lists
  are found by file name only when none is at its normal location.
- **Recycle Bin, PowerShell history and scheduled tasks** (frnsc-winfiles):
  - A locked run reads only the console host's history (`ConsoleHost_history.txt`), the one file
    `WindowsPowerShellHistory` names. Other hosts' histories (VS Code and the like) need an
    ordinary run; a locked run reports them as refused (`ReadOutsideLock`).
  - A locked run of `windows.scheduled_tasks` reads the task files `WindowsScheduledTasks` names,
    down to ten folders, and the registry hives. The definition also names the legacy
    `%SystemRoot%\Tasks` folder: its `.job` files are locked but not read, and each is an error.
  - PowerShell history records have no timestamp; in `timeline.jsonl` they carry only their
    file's modification time (`powershell.file.mtime`) and line number.
- **Locked files left unread in locked runs:** when the plan's definitions have no file at their
  normal locations, the lock takes every file with their names. If one of those is at the normal
  location of another definition of the same parser, the parser finds that one by location, does
  not search by name, and never opens the others, with no error, loss or refusal. For example, a
  `windows.browser_history` plan that selects only the Chromium definition, over `exports/History`
  and a Brave `History` in its place, locks both and reads only Brave's. An ordinary
  run does the same. To notice it, compare the lock's inputs with the sources in
  `provenance.json`.
- **Locked runs can miss Linux and macOS shell history:** a lock may name only one user's
  history file and leave the others out, with no error. An ordinary run reads them all.
- **Gaps:** crates that parse an artifact but have no parser factory yet are listed as gaps in
  `summary.json` for each run (`cargo run -p frnsc-pipeline -- catalog` shows the current list).
  Prefetch, SRUM and event logs are no longer gaps: they run as `windows.prefetch`,
  `windows.srum` and `windows.evtx`.
