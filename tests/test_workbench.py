"""Tests: every detector must fire on its vulnerable sample, stay silent
on the fixed sample, and never fire on comments or string literals."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from audit_workbench.checklist import build_checklist
from audit_workbench.detectors import ALL_DETECTORS, run_detectors
from audit_workbench.maps import external_call_map, funds_map, permission_map
from audit_workbench.scanner import scan_file, scan_project

# sample file -> detector that must fire on the vulnerable version
SAMPLES = {
    "TxOriginAuth.sol": "tx-origin-auth",
    "UncheckedCall.sol": "unchecked-low-level-call",
    "UncheckedErc20.sol": "unchecked-erc20-transfer",
    "UserControlledDelegatecall.sol": "delegatecall",
    "Selfdestruct.sol": "selfdestruct",
    "PermissionlessMint.sol": "sensitive-function-no-access-control",
    "UnguardedInitialize.sol": "initialize-no-guard",
    "WeakRandomness.sol": "weak-randomness",
}


def findings_for(path: Path):
    return run_detectors([scan_file(path, path.parent)])


class DetectorSampleTests(unittest.TestCase):
    def test_every_detector_has_a_sample_pair(self):
        self.assertEqual(set(SAMPLES.values()), set(ALL_DETECTORS))

    def test_vulnerable_samples_trigger_their_detector(self):
        for filename, detector in SAMPLES.items():
            with self.subTest(sample=filename):
                findings = findings_for(ROOT / "samples" / "vulnerable" / filename)
                self.assertIn(detector, {f.detector for f in findings})

    def test_fixed_samples_are_clean(self):
        for filename in SAMPLES:
            with self.subTest(sample=filename):
                findings = findings_for(ROOT / "samples" / "fixed" / filename)
                self.assertEqual(
                    findings,
                    [],
                    f"fixed sample {filename} should produce no findings, "
                    f"got {[(f.detector, f.line) for f in findings]}",
                )

    def test_findings_carry_evidence_and_no_severity(self):
        findings = findings_for(ROOT / "samples" / "vulnerable" / "TxOriginAuth.sol")
        self.assertTrue(findings)
        for finding in findings:
            self.assertGreater(finding.line, 0)
            self.assertTrue(finding.evidence)
            self.assertTrue(finding.needs_human)
            self.assertIsNone(finding.severity)

    def test_comments_and_strings_do_not_trigger(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Tricky.sol"
            path.write_text(
                "pragma solidity ^0.8.24;\n"
                "// require(tx.origin == owner);\n"
                "contract Tricky {\n"
                '    string public note = "selfdestruct(payable(msg.sender))";\n'
                "    /* token.transfer(msg.sender, 1); */\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(findings_for(path), [])


class ScannerAndMapTests(unittest.TestCase):
    def setUp(self):
        self.sources = scan_project(ROOT / "examples" / "demo-vault")

    def test_inventory(self):
        self.assertEqual(len(self.sources), 1)
        names = {c.name for s in self.sources for c in s.contracts}
        self.assertIn("DemoVault", names)
        self.assertTrue(all(s.pragma for s in self.sources))

    def test_maps_cover_entry_points_funds_and_calls(self):
        permissions = permission_map(self.sources)
        self.assertTrue(any("emergencyWithdraw" in e.detail for e in permissions))
        self.assertTrue(any("NO MODIFIER" in e.detail for e in permissions))
        self.assertTrue(funds_map(self.sources))
        self.assertTrue(external_call_map(self.sources))

    def test_checklist_is_feature_driven(self):
        areas = {item.area for item in build_checklist(self.sources)}
        self.assertIn("Vault / share accounting", areas)
        self.assertIn("ERC20 handling", areas)
        self.assertNotIn("Bridge / cross-chain", areas)


class CliEndToEndTests(unittest.TestCase):
    def test_scan_writes_working_papers(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "audit-output"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "audit.py"),
                    "scan",
                    str(ROOT / "examples" / "demo-vault"),
                    "--out",
                    str(out),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in [
                "00-inventory.md",
                "01-maps.md",
                "02-findings.md",
                "03-checklist.md",
                "04-report-draft.md",
                "findings.json",
                "summary.json",
            ]:
                self.assertTrue((out / name).is_file(), name)
            findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
            detectors = {f["detector"] for f in findings}
            # The demo vault intentionally contains these textbook issues.
            self.assertTrue(
                {
                    "tx-origin-auth",
                    "unchecked-low-level-call",
                    "unchecked-erc20-transfer",
                    "sensitive-function-no-access-control",
                    "initialize-no-guard",
                    "weak-randomness",
                }.issubset(detectors)
            )
            self.assertTrue(all(f["severity"] is None for f in findings))

    def test_check_fail_on_findings_exit_code(self):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "audit.py"),
                "check",
                str(ROOT / "samples" / "vulnerable" / "TxOriginAuth.sol"),
                "--fail-on-findings",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
