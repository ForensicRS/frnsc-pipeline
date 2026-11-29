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
