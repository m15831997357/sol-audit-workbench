# Roadmap

Ordered by value per unit of complexity. Each step must be validated on a
real public codebase, with false-positive counts recorded in this repo,
before the next step starts.

## v0.1 — MVP workbench (done)

- [x] Inventory, three audit maps, feature-driven checklist, report draft
- [x] 8 detectors, each with vulnerable/fixed samples and tests
- [x] Markdown + JSON output, CI exit codes, zero dependencies

## v0.2 — Precision

- [ ] solc AST backend behind the existing detector interface
- [ ] Inherited-guard resolution (modifier defined in a parent contract)
- [ ] Run on 3 public Foundry codebases; publish per-detector
      hit / false-positive counts; demote or delete noisy detectors

## v0.3 — Stand on giants' shoulders

- [ ] Import Slither JSON and Aderyn JSON into the `Finding` model
- [ ] De-duplicate overlapping findings by location + bug class
- [ ] `--only` / `--skip` detector selection and a config file

## v0.4 — From hypothesis to proof

- [ ] Foundry PoC scaffolding for a confirmed finding (deploy, attacker,
      trigger, assertion placeholders)
- [ ] Invariant candidates derived from the funds map
      (e.g. "contract balance >= sum of user deposits")
- [ ] Finding lifecycle: needs-verification -> confirmed / false-positive /
      accepted-risk, persisted across runs

## Later, only if the above earns it

- [ ] AI explanation layer: explain a finding, propose hypotheses from the
      maps, polish confirmed issues into report prose. Every AI statement
      must cite `file:line` evidence or it does not ship.
