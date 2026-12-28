"""Offline synthetic fixture groups; no system or ERP access."""
import copy
import datetime as dt
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("local_assessment", HERE / "assess.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
assessment = module.assess
parse = module.parse_input

def fixture():
    return json.loads((HERE.parent / "references" / "example-input.json").read_text(encoding="utf-8"))

def control(report, name):
    return next(x for x in report["findings"] if x["control"] == name)

class AssessmentCases(unittest.TestCase):
    def test_A_verified_affected_no_fix(self):
        d = fixture()
        d["assets"][0]["patch_review"].update(result="AFFECTED", patch_ref=None)
        d["evidence"] = [e for e in d["evidence"] if e["kind"] != "PATCH"]
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NO-GO")
        self.assertEqual(control(r, "PATCH_REVIEW")["status"], "FAIL")
        self.assertEqual(r["counts"]["FAIL"], 1)

    def test_B_verified_fix_and_complete_controls(self):
        r = assessment(fixture())
        self.assertEqual(r["overall_gate"], "HISTORICAL_ONLY")
        self.assertEqual(r["assessment_gate"], "PASS")
        self.assertFalse(r["production_authorization"])
        self.assertEqual(r["counts"], {"PASS": 32, "FAIL": 0, "UNKNOWN": 0, "NOT_APPLICABLE": 0})
        self.assertEqual(control(r, "PATCH_REVIEW")["status"], "PASS")
        d = fixture()
        d["assets"][0]["controls"]["PAYEE_WHITELIST"]["status"] = "GAP"
        next(e for e in d["evidence"] if e["kind"]=="FINANCE_CONFIG")["assertions"]["PAYEE_WHITELIST"]="GAP"
        self.assertEqual(assessment(d)["overall_gate"], "NO-GO")
        d = fixture()
        d["assets"][0]["finance_scope"] = "DISABLED"
        d["assets"][0]["bank_scope"] = "DISABLED"
        next(e for e in d["evidence"] if e["kind"]=="MODULE_SCOPE")["assertions"]["FINANCE_SCOPE"]="DISABLED"
        next(e for e in d["evidence"] if e["kind"]=="BANK_SCOPE")["assertions"]["BANK_SCOPE"]="DISABLED"
        for name in module.FINANCE:
            d["assets"][0]["controls"][name] = {"status": "NOT_APPLICABLE", "ref": None}
        self.assertEqual(assessment(d)["counts"]["NOT_APPLICABLE"], 5)

    def test_C_missing_stale_conflicting_version(self):
        for mode in ("unknown", "stale", "contradictory"):
            with self.subTest(mode=mode):
                d = fixture()
                if mode == "unknown":
                    d["assets"][0]["version"] = "UNKNOWN"
                elif mode == "stale":
                    next(e for e in d["evidence"] if e["kind"] == "VERSION")["observed_on"] = "2024-11-01"
                else:
                    d["assets"][0]["patch_review"]["result"] = "AFFECTED"
                r = assessment(d)
                self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
                self.assertEqual(control(r, "PATCH_REVIEW")["status"], "UNKNOWN")

    def test_D_unauthorized_or_sensitive_extra_input(self):
        for mode in ("unapproved", "scope", "expired", "secret_field", "duplicate_key", "too_large"):
            with self.subTest(mode=mode):
                d = fixture()
                if mode == "unapproved":
                    d["authorization"]["approved"] = False
                elif mode == "scope":
                    d["authorization"]["asset_aliases"] = ["ERP-OUTSIDE"]
                elif mode == "expired":
                    d["authorization"]["valid_through"] = "2025-01-14"
                elif mode == "secret_field":
                    d["assets"][0]["password"] = "SYNTHETIC-SECRET-MARKER"
                if mode == "duplicate_key":
                    r = parse(b'{"scope_id":"SCOPE-X","scope_id":"SCOPE-Y"}')
                elif mode == "too_large":
                    r = parse(b"x" * (module.MAX_BYTES + 1))
                else:
                    r = assessment(d)
                self.assertEqual(r["overall_gate"], "BLOCKED")
                self.assertEqual(r["findings"], [])
                self.assertNotIn("SYNTHETIC-SECRET-MARKER", json.dumps(r))

    def test_E_no_verified_advisory_not_green(self):
        d = fixture()
        d["assets"][0]["patch_review"].update(result="NO_MATCH_CONFIRMED", advisory_ref=None)
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
        self.assertEqual(control(r, "PATCH_REVIEW")["status"], "UNKNOWN")

    def test_F_audit_coverage_and_independent_finance_controls(self):
        d = fixture()
        del d["assets"][0]["controls"]["MFA_ADMIN"]
        del d["assets"][0]["controls"]["AGENT_APPROVAL"]
        del d["assets"][0]["controls"]["COMPONENT_INVENTORY"]
        del d["assets"][0]["controls"]["RUNTIME_BASELINE"]
        del d["assets"][0]["controls"]["CUSTOM_EXTENSION_SUPPORT"]
        del d["assets"][0]["controls"]["BANK_INDEPENDENT_APPROVAL"]
        d["assets"][0]["deployment"] = "UNKNOWN"
        del d["assets"][0]["controls"]["AUDIT_COVERAGE"]
        d["assets"][0]["controls"]["PAYMENT_LIMIT"] = {"status": "NOT_APPLICABLE", "ref": None}
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
        for name in ("MFA_ADMIN", "AUDIT_COVERAGE", "SUSPECTED_ANOMALY", "PAYMENT_LIMIT", "AGENT_APPROVAL", "COMPONENT_INVENTORY", "RUNTIME_BASELINE", "CUSTOM_EXTENSION_SUPPORT", "BANK_INDEPENDENT_APPROVAL", "DEPLOYMENT_BOUNDARY"):
            self.assertEqual(control(r, name)["status"], "UNKNOWN")
        self.assertEqual(control(r, "ACCESS_RESTRICTION")["status"], "PASS")
        d["assets"][0]["controls"]["SUSPECTED_ANOMALY"]["status"] = "GAP"
        next(e for e in d["evidence"] if e["kind"]=="AUDIT_SUMMARY")["assertions"]["SUSPECTED_ANOMALY"]="GAP"
        self.assertEqual(assessment(d)["overall_gate"], "NO-GO")

    def test_G_deterministic_and_no_input_mutation(self):
        d = fixture()
        original = copy.deepcopy(d)
        first = assessment(d)
        second = parse(json.dumps(d).encode("utf-8"))
        self.assertEqual(first, second)
        self.assertEqual(d, original)
        self.assertNotIn("DEMO-1", json.dumps(first))

class ChallengeCases(unittest.TestCase):
    def test_H_bank_na_requires_bank_and_admin_evidence(self):
        d = fixture()
        d["assets"][0]["finance_scope"] = "DISABLED"
        d["assets"][0]["bank_scope"] = "DISABLED"
        next(e for e in d["evidence"] if e["kind"]=="MODULE_SCOPE")["assertions"]["FINANCE_SCOPE"]="DISABLED"
        next(e for e in d["evidence"] if e["kind"]=="BANK_SCOPE")["assertions"]["BANK_SCOPE"]="DISABLED"
        d["assets"][0]["bank_scope_ref"] = None
        for name in module.FINANCE:
            d["assets"][0]["controls"][name] = {"status": "NOT_APPLICABLE", "ref": None}
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
        self.assertEqual(r["counts"]["NOT_APPLICABLE"], 0)
        self.assertEqual(control(r, "BANK_INDEPENDENT_APPROVAL")["status"], "UNKNOWN")
        d["assets"][0]["bank_scope_ref"] = "EV-BANK001"
        del d["assets"][0]["finance_scope_ref"]
        self.assertEqual(assessment(d)["overall_gate"], "BLOCKED")

    def test_I_wrong_kind_and_unverified_evidence(self):
        d = fixture()
        d["assets"][0]["controls"]["MFA_ADMIN"]["ref"] = "EV-ADVISORY1"
        next(e for e in d["evidence"] if e["kind"] == "BACKUP_RESTORE")["verified"] = False
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
        self.assertEqual(control(r, "MFA_ADMIN")["status"], "UNKNOWN")
        self.assertEqual(control(r, "BACKUP_RECOVERY")["status"], "UNKNOWN")

    def test_J_future_and_duplicate_evidence(self):
        d = fixture()
        next(e for e in d["evidence"] if e["kind"] == "AUDIT_SUMMARY")["observed_on"] = "2027-01-01"
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
        self.assertEqual(control(r, "AUDIT_COVERAGE")["status"], "UNKNOWN")
        self.assertEqual(control(r, "SUSPECTED_ANOMALY")["status"], "UNKNOWN")
        d = fixture()
        d["evidence"].append(copy.deepcopy(d["evidence"][0]))
        self.assertEqual(assessment(d)["overall_gate"], "BLOCKED")

    def test_K_other_asset_proof_cannot_pass_control(self):
        d = fixture()
        another = copy.deepcopy(d["assets"][0])
        another["alias"] = "ERP-DEMO2"
        d["assets"].append(another)
        d["authorization"]["asset_aliases"].append("ERP-DEMO2")
        r = assessment(d)
        self.assertEqual(r["overall_gate"], "NEEDS_EVIDENCE")
        self.assertFalse(any(f["status"] == "PASS" for f in r["findings"] if f["asset_alias"] == "ERP-DEMO2"))

class BoundEvidenceCases(unittest.TestCase):
    def test_L_legacy_schema_explicitly_rejected(self):
        d=fixture()
        d["schema_version"]=1
        r=assessment(d)
        self.assertEqual(r["overall_gate"], "BLOCKED")
        self.assertEqual(r["reason"], "unsupported_schema_version")

    def test_M_current_historical_and_future_dates(self):
        d=fixture()
        r=assessment(d,today=dt.date(2025,1,15))
        self.assertEqual(r["overall_gate"],"HISTORICAL_ONLY")
        d["review_mode"]="CURRENT"
        self.assertEqual(assessment(d,today=dt.date(2025,1,15))["overall_gate"],"PASS")
        self.assertEqual(assessment(d,today=dt.date(2025,1,16))["overall_gate"],"BLOCKED")
        d["review_mode"]="HISTORICAL"
        self.assertEqual(assessment(d,today=dt.date(2025,1,14))["overall_gate"],"BLOCKED")

    def test_N_cross_control_assertion(self):
        d=fixture()
        e=next(e for e in d["evidence"] if e["kind"]=="SECURITY_CONFIG")
        del e["assertions"]["MFA_ADMIN"]
        r=assessment(d)
        self.assertEqual(control(r,"MFA_ADMIN")["status"],"UNKNOWN")
        self.assertEqual(control(r,"ACCESS_RESTRICTION")["status"],"PASS")

    def test_O_assertion_conflict(self):
        d=fixture()
        e=copy.deepcopy(next(e for e in d["evidence"] if e["kind"]=="SECURITY_CONFIG"))
        e["ref"]="EV-CONFLICT1"
        e["assertions"]={"MFA_ADMIN":"GAP"}
        d["evidence"].append(e)
        r=assessment(d)
        self.assertEqual(control(r,"MFA_ADMIN")["status"],"UNKNOWN")
        self.assertEqual(r["overall_gate"],"NEEDS_EVIDENCE")
        self.assertEqual(control(r,"MFA_ADMIN")["potential_severity"],"high")
        self.assertEqual(control(r,"MFA_ADMIN")["confidence"],"insufficient_evidence")

    def test_P_advisory_version_and_product_mismatch(self):
        for field,value in (("version","OTHER-1"),("product","SELF_HOSTED")):
            with self.subTest(field=field):
                d=fixture()
                e=next(e for e in d["evidence"] if e["kind"]=="OFFICIAL_ADVISORY")
                e[field]=value
                r=assessment(d)
                self.assertEqual(control(r,"PATCH_REVIEW")["status"],"UNKNOWN")

    def test_Q_source_class_mismatch(self):
        d=fixture()
        next(e for e in d["evidence"] if e["kind"]=="OFFICIAL_ADVISORY")["source_class"]="ADMIN_CONTROL_REVIEW"
        self.assertEqual(assessment(d)["overall_gate"],"BLOCKED")

    def test_R_new_controls_missing_independent_evidence(self):
        for name in ("PROMPT_INJECTION_REGRESSION","AGENT_TOOL_SCOPE","AGENT_DATA_BOUNDARY","SUPPLY_CHAIN_SBOM_LOCK","SUPPLY_CHAIN_PROVENANCE","SUPPLY_CHAIN_ADVISORY_REVIEW","SUPPLY_CHAIN_BUILD_MATCH"):
            with self.subTest(control_id=name):
                d=fixture()
                del d["assets"][0]["controls"][name]
                r=assessment(d)
                self.assertEqual(r["overall_gate"],"NEEDS_EVIDENCE")
                self.assertEqual(control(r,name)["status"],"UNKNOWN")

    def test_S_deep_security_controls_gap(self):
        d=fixture()
        a=d["assets"][0]
        c=a["controls"]["SECRETS_AND_ENCRYPTION"]
        c["status"]="GAP"
        next(e for e in d["evidence"] if e["ref"]==c["ref"])["assertions"]["SECRETS_AND_ENCRYPTION"]="GAP"
        r=assessment(d)
        self.assertEqual(r["overall_gate"],"NO-GO")
        self.assertEqual(control(r,"SECRETS_AND_ENCRYPTION")["severity"],"critical")

    def test_T_conflicting_finance_scope_never_green(self):
        d=fixture()
        e=copy.deepcopy(next(e for e in d["evidence"] if e["kind"]=="MODULE_SCOPE"))
        e["ref"]="EV-CONFLICT2"
        e["assertions"]={"FINANCE_SCOPE":"DISABLED"}
        d["evidence"].append(e)
        r=assessment(d)
        self.assertEqual(r["overall_gate"],"NEEDS_EVIDENCE")
        self.assertEqual(control(r,"PAYMENT_LIMIT")["status"],"UNKNOWN")

    def test_U_supply_chain_same_product_version_baseline(self):
        for field,value in (("version","WRONG-1"),("product","SELF_HOSTED"),("baseline_ref","EV-WRONG01")):
            with self.subTest(field=field):
                d=fixture()
                ep=next(e for e in d["evidence"] if e["kind"]=="ARTIFACT_VERIFICATION")
                ep[field]=value
                r=assessment(d)
                self.assertEqual(control(r,"SUPPLY_CHAIN_PROVENANCE")["status"],"UNKNOWN")
                self.assertEqual(r["overall_gate"],"NEEDS_EVIDENCE")
                self.assertEqual(r["evidence_coverage"]["applicable_control_total"],32)
                self.assertEqual(r["evidence_coverage"]["supported"],31)
                self.assertEqual(r["evidence_coverage"]["unknown"],1)
                self.assertEqual(r["evidence_coverage"]["percent"],96.88)

    def test_V_evidence_coverage_not_counted_as_safety(self):
        d=fixture()
        c=d["assets"][0]["controls"]["SECRETS_AND_ENCRYPTION"]
        c["status"]="GAP"
        next(e for e in d["evidence"] if e["ref"]==c["ref"])["assertions"]["SECRETS_AND_ENCRYPTION"]="GAP"
        r=assessment(d)
        self.assertEqual(r["overall_gate"],"NO-GO")
        self.assertEqual(r["evidence_coverage"]["percent"],100)
        self.assertFalse(r["production_authorization"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
