# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
