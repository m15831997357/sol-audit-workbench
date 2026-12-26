# Architecture

```text
                 ┌────────────┐
  Foundry        │  scanner   │  files, contracts, functions, guards
  project  ─────►│            │  (comments/strings blanked, lines kept)
                 └─────┬──────┘
                       │ SourceFile[]
          ┌────────────┼─────────────┐
          ▼            ▼             ▼
      ┌───────┐   ┌──────────┐  ┌───────────┐
      │ maps  │   │ detectors│  │ checklist │
      └───┬───┘   └────┬─────┘  └─────┬─────┘
          └────────────┼──────────────┘
                       ▼
                 ┌───────────┐
                 │  report   │  Markdown working papers + JSON
                 └───────────┘
```

## Layers

- **`models.py`** — the shared vocabulary: `Finding`, `ContractInfo`,
  `FunctionInfo`, `SourceFile`. `Finding.severity` is `None` by design;
  only a human fills it in.
- **`scanner.py`** — lexical extraction. Blanks comments and strings while
  preserving offsets and line numbers, then extracts contracts, functions,
  visibility, modifiers, and parameters. Skips `lib/`, `out/`, `cache/`,
  and (by default) tests/scripts.
- **`maps.py`** — permission, funds, and external-call maps. The maps are
  the product's core: most serious bugs sit where a permissionless entry
  point moves funds through an external call.
- **`detectors.py`** — eight independent detectors behind one interface:
  `SourceFile -> Iterable[Finding]`.
- **`checklist.py`** — feature detection (proxy, oracle, signatures,
  vault, ...) mapped to auditor questions.
- **`report.py`** — Markdown + JSON writers. Working papers, not verdicts.
- **`cli.py`** — `scan` / `check` / `map`, CI-friendly exit codes.

## Why lexical first, AST later

A solc AST backend is strictly more precise, but it couples the tool to
compiler versions, remappings, and build success — a project that does not
compile still deserves triage. The lexical layer works on any source tree,
including partial or non-compiling code, with zero dependencies.

The seam is deliberate: detectors consume `SourceFile` / `FunctionInfo`,
not raw text positions from a specific parser. An AST backend that produces
the same model can replace `scanner.py` without touching detectors, maps,
or reports. That is roadmap step 1.

## Non-goals

- Replacing Slither / Aderyn. The plan is to *import* their findings into
  the same `Finding` model and de-duplicate, not to out-detect them.
- Automatic severity, automatic "safe" verdicts, or AI-generated findings
  without `file:line` evidence.
- Compiling or executing the target project. PoC scaffolding will generate
  Foundry tests for the auditor to run, not run them itself.
