# Detectors

Every detector follows the same contract:

1. Report **evidence** (file, line, source snippet) plus a **hypothesis**.
2. List what a human must still verify (`needs_human`).
3. **Never assign severity.** That requires reachability, asset value, and
   protocol context, which a lexical scanner does not have.
4. Ship with a vulnerable and a fixed sample under `samples/`; the test
   suite asserts the vulnerable sample triggers the detector and the fixed
   sample produces zero findings.

Detectors run on code with comments and string literals blanked out
(newlines preserved), so dead code and string contents cannot trigger them.

## The eight detectors

### tx-origin-auth
Flags any `tx.origin` use. Legitimate uses exist (rare logging), so the
verification list asks whether it gates authorization. Phishing through an
intermediate contract is the classic exploit.

### unchecked-low-level-call
Flags `.call()` / `.send()` whose result is not assigned, returned, or
asserted in the same statement. Low-level calls do not revert on failure;
the dangerous pattern is accounting updated before a silently failing payout.

### unchecked-erc20-transfer
Flags `.transfer()` / `.transferFrom()` on non-`payable` receivers with an
ignored boolean. Some tokens return `false` instead of reverting.
`payable(x).transfer(...)` is ETH and is excluded. Production fix is
SafeERC20, which also handles tokens that return nothing.

### delegatecall
Flags `delegatecall`, escalating confidence when the target comes from a
function parameter. Suppressed when the target is an `immutable` address
pinned at deployment — flagging the accepted pattern would only train
auditors to ignore the tool. Proxy implementations still get flagged for
upgrade-governance review, which is intentional.

### selfdestruct
Flags reachable `selfdestruct` / `suicide`. Post-Cancun semantics changed,
but a force-send / destruction path still breaks dependents' assumptions.

### sensitive-function-no-access-control
Flags external/public state-changing functions whose names imply privilege
(`mint*`, `burn*`, `*withdraw*`, `sweep*`, `set*`, `upgrade*`,
`initialize*`, `grant*`, ...) when neither an access-control modifier nor
an explicit `msg.sender` check is visible. This is the noisiest detector by
design: permissionless-by-design functions (public mints with caps, user
withdrawals of their own funds) are common, and the verification list says
so. Its job is to make sure every privileged-looking entry point was
consciously reviewed, not to declare it broken.

### initialize-no-guard
Flags `initialize*` entry points with no `initializer` modifier and no
one-time flag in the body. Re-callable initializers on proxies are a
recurring critical bug class.

### weak-randomness
Flags `block.hash` / `block.prevrandao` / `block.difficulty` always, and
`block.timestamp` only in a randomness-looking context (`keccak256`, `%`,
`random`, `winner`, ...). A bare timestamp deadline is legitimate and is
not flagged.

## Adding a detector

1. Write the vulnerable and fixed samples first. If you cannot write both,
   you do not understand the bug class well enough to detect it yet.
2. Implement `detect_x(source: SourceFile) -> Iterable[Finding]` in
   `audit_workbench/detectors.py` and register it in `ALL_DETECTORS`.
3. Add the pair to `SAMPLES` in `tests/test_workbench.py`. The suite will
   fail until the vulnerable sample fires and the fixed sample is clean.
4. Document the false-positive modes here, honestly.

A detector without samples does not merge. That rule is the project's main
defense against scope creep and false confidence.
