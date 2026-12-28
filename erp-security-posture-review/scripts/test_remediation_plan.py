"""Offline synthetic regression tests for the action list."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("local_remediation", HERE / "remediation_plan.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fixture():
    return json.loads((HERE.parent / "references" / "example-input.json").read_text(encoding="utf-8"))


def change(d, control, status="GAP"):
    state = d["assets"][0]["controls"][control]
    state["status"] = status
    next(e for e in d["evidence"] if e["ref"] == state["ref"])["assertions"][control] = status


class PlanCases(unittest.TestCase):
    def test_all_roles_covered(self):
        self.assertEqual(set(mod.OWNERS), set(mod.assessor.CONTROLS) | {"PATCH_REVIEW"})

    def test_historical_never_authorizes(self):
        p = mod.plan(fixture())
        self.assertEqual(p["overall_gate"], "HISTORICAL_ONLY")
        self.assertTrue(p["historical_only"])
        self.assertFalse(p["production_authorization"])
        self.assertEqual(p["actions"], [])
        self.assertEqual(p["disposition"], "NO_TASKS_IN_THIS_EVIDENCE_SET")

    def test_priority_verified_and_unknown_distinct(self):
        d = fixture()
        change(d, "PAYEE_WHITELIST")
        change(d, "LEAST_PRIVILEGE")
        d["assets"][0]["controls"]["MFA_ADMIN"] = {"status": "UNKNOWN", "ref": None}
        p = mod.plan(d)
        self.assertEqual(p["overall_gate"], "NO-GO")
        self.assertEqual([(i["control"], i["priority"], i["status"])
                          for i in p["actions"]], [
            ("PAYEE_WHITELIST", "P0", "FAIL"),
            ("LEAST_PRIVILEGE", "P1", "FAIL"),
            ("MFA_ADMIN", "P1", "UNKNOWN"),
        ])
        self.assertEqual(p["actions"][-1]["action"], "COLLECT_OR_RECONCILE_EVIDENCE")
        self.assertFalse(p["production_authorization"])

    def test_anomaly_escalation(self):
        d = fixture()
        change(d, "SUSPECTED_ANOMALY")
        a = mod.plan(d)["actions"][0]
        self.assertEqual(a["action"], "ESCALATE_TO_RESPONSE_OWNER")
        self.assertEqual(a["human_boundary"], "PRESERVE_AUTHORIZED_EVIDENCE")
        self.assertIn("VERIFIED_AUDIT_COVERAGE", a["retest_criteria"])

    def test_supply_retest_baseline(self):
        d = fixture()
        d["assets"][0]["controls"]["SUPPLY_CHAIN_BUILD_MATCH"] = {"status": "UNKNOWN", "ref": None}
        a = mod.plan(d)["actions"][0]
        self.assertIn("SAME_VERIFIED_SBOM_BASELINE_AND_PRODUCT_VERSION", a["retest_criteria"])
        kinds = {i["kind"] for i in a["required_evidence"]}
        self.assertEqual(kinds, {"BUILD_ATTESTATION", "DEPENDENCY_INVENTORY"})

    def test_patch_retest_requirements(self):
        d = fixture()
        d["assets"][0]["patch_review"].update(result="AFFECTED", patch_ref=None)
        d["evidence"] = [e for e in d["evidence"] if e["kind"] != "PATCH"]
        a = mod.plan(d)["actions"][0]
        self.assertEqual((a["control"], a["priority"]), ("PATCH_REVIEW", "P0"))
        self.assertEqual({i["kind"] for i in a["required_evidence"]},
                         {"VERSION", "OFFICIAL_ADVISORY", "PATCH"})

    def test_unauthorized_and_report_injection_rejected(self):
        d = fixture()
        d["authorization"]["approved"] = False
        self.assertEqual(mod.plan(d), mod.blocked_plan())
        d = mod.assessor.assess(fixture())
        d["findings"][0]["recommendation"] = "UNTRUSTED-MARKER"
        p = mod.plan(d)
        self.assertEqual(p, mod.blocked_plan())
        self.assertNotIn("UNTRUSTED-MARKER", json.dumps(p))

    def test_deterministic_no_mutation(self):
        d = fixture()
        change(d, "AGENT_APPROVAL")
        before = copy.deepcopy(d)
        self.assertEqual(mod.plan(d), mod.plan(d))
        self.assertEqual(before, d)

    def test_no_remote_or_device_path(self):
        for name in ("https://example.invalid/a.json", "//share/a.json",
                     "NUL.json", "a.txt", "test.json\n"):
            self.assertFalse(mod.valid_filename(name))


if __name__ == "__main__":
    unittest.main()
