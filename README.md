# sol-audit-workbench

An audit **triage workbench** for Foundry projects, written in pure Python
(standard library only — no installation, no dependencies).

Point it at a Solidity codebase and it produces the working papers an
auditor needs in the first hour:

- **Project inventory** — files, contracts, inheritance, entry points
- **Three audit maps** — permissions, funds flow, and external calls,
  each entry pinned to `file:line` evidence
- **Evidence-backed hypotheses** — 8 detectors for textbook bug classes,
  each reporting evidence, a hypothesis, and what a human must still verify
- **Feature-driven checklist** — proxy code gets upgrade checks, signature
  code gets replay checks, vault code gets share-accounting checks
- **Report draft** — a template where only *confirmed* issues belong

## Design principle: the tool never assigns severity

Automated scanners that print "HIGH: ..." train auditors to either panic or
ignore them. This workbench takes the opposite stance:

> A finding is a **hypothesis with evidence**. Severity is assigned by the
> auditor after confirming reachability and impact — ideally with a
> runnable Foundry PoC.

Every finding therefore ships with `severity: null`, a confidence level, and
an explicit `needs_human` verification list. Unconfirmed hypotheses stay in
an appendix; they never leak into the report body.

## Quickstart

Requires Python 3.10+. Nothing to install.

```bash
# Full scan of the bundled demo vault (intentionally flawed)
python3 audit.py scan examples/demo-vault --out audit-output

# Scan your own Foundry project
python3 audit.py scan /path/to/foundry-project --out audit-output

# Detectors only, e.g. in CI
python3 audit.py check src/Vault.sol --fail-on-findings

# Just the three maps
python3 audit.py map /path/to/foundry-project
```

Output (`audit-output/`):

```text
00-inventory.md      what is in scope
01-maps.md           permissions / funds / external calls
02-findings.md       hypotheses awaiting verification
03-checklist.md      feature-driven questions
04-report-draft.md   template for confirmed issues
findings.json        machine-readable findings
summary.json         machine-readable inventory + maps
```

A pre-generated run against the demo vault lives in
[`examples/demo-output/`](examples/demo-output/), so you can see the output
without running anything. It surfaces 10 hypotheses in a 63-line contract —
including `tx.origin` authentication, unchecked ERC20 transfers, an
unguarded initializer, and timestamp-based randomness.

## Detectors

| Detector | Bug class |
| --- | --- |
| `tx-origin-auth` | `tx.origin` used in contract logic (phishing via intermediate contracts) |
| `unchecked-low-level-call` | Ignored `.call()` / `.send()` success flag |
| `unchecked-erc20-transfer` | Ignored ERC20 `transfer` / `transferFrom` boolean |
| `delegatecall` | Foreign code execution, escalated when the target is user-controlled; suppressed for immutable pinned targets |
| `selfdestruct` | Reachable contract destruction |
| `sensitive-function-no-access-control` | `mint` / `withdraw` / `set*` / `upgrade*` etc. with no visible guard |
| `initialize-no-guard` | Re-callable initializer on (proxy) contracts |
| `weak-randomness` | `block.timestamp` / `blockhash` / `prevrandao` in randomness contexts |

Each detector ships with a vulnerable and a fixed sample in
[`samples/`](samples/), and the test suite asserts that the vulnerable
sample triggers it and the fixed sample is completely clean. Detectors run
on comment- and string-blanked code, so commented-out code cannot fire them.
See [`docs/DETECTORS.md`](docs/DETECTORS.md) for rationale, false-positive
modes, and how to add a detector.

## How it works

```text
audit_workbench/
  scanner.py    lexical scan: files, contracts, functions, guards
  maps.py       permission / funds / external-call maps
  detectors.py  8 evidence-backed detectors, one shared Finding model
  checklist.py  feature detection -> audit questions
  report.py     Markdown + JSON working papers
  cli.py        scan / check / map subcommands
samples/        vulnerable + fixed pair per detector
examples/       demo vault + pre-generated output
tests/          unittest suite (standard library only)
```

The scanner is deliberately lexical, not a full Solidity parser. The
detector interface is isolated from the parsing layer so a solc-AST backend
can replace it later without touching detector or report code. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

10 tests cover: every detector firing on its vulnerable sample, every fixed
sample being clean, comments/strings not triggering detectors, map and
checklist generation, and the CLI end to end (including CI exit codes).

## Limitations (stated, not hidden)

- Lexical analysis is a triage heuristic: multi-line expressions, inherited
  guards, and internal-function authorization can cause false positives or
  misses. That is exactly why findings carry a verification list.
- No cross-contract state-machine, economic, or invariant analysis yet.
- Absence of findings is not a guarantee of safety.

## Roadmap

- [ ] solc AST backend behind the existing detector interface
- [ ] Import and de-duplicate Slither / Aderyn findings into the same model
- [ ] Foundry PoC scaffolding for confirmed findings
- [ ] Invariant candidates derived from the funds map
- [ ] False-positive rates measured on public codebases, published in-repo

See [`ROADMAP.md`](ROADMAP.md) for the reasoning behind each step.

## 中文说明

这是一个面向 Foundry 项目的智能合约审计工作台，纯 Python 标准库实现，
无需安装。它的定位不是“自动找漏洞并定级”，而是把审计前一小时的苦活
自动化：项目盘点、权限/资金/外部调用三张地图、带文件行号证据的待验证
假设、按代码特征生成的检查清单、报告草稿。严重程度永远由审计人确认
（最好附 Foundry PoC）后填写。每个检测器都配有易受攻击与已修复样本，
并有自动化测试保证。设计规划见
[`docs/design-notes-zh.md`](docs/design-notes-zh.md)。

## License

MIT — see [`LICENSE`](LICENSE).
