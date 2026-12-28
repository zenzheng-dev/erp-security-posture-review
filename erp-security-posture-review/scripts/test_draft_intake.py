"""Synthetic offline draft intake checks."""
import copy
import datetime as dt
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("draft", HERE / "draft_intake.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def sample():
    return {
        "intake_version": 1, "scope_id": "SCOPE-DEMO", "as_of": "2025-01-15",
        "review_mode": "HISTORICAL",
        "assets": [{"alias":"ERP-DEMO","product":"OTHER","deployment":"UNKNOWN","version":"DEMO-1"}],
        "records":[{"ref":"EV-REPORT01","kind":"AUTHORIZED_APP_SECURITY_REVIEW",
                     "asset_alias":"ERP-DEMO","observed_on":"2025-01-14","product":"OTHER",
                     "version":"DEMO-1","baseline_ref":None,
                     "assertions":{"APPLICATION_DATA_HANDLING":"GAP"}}]}
class DraftTests(unittest.TestCase):
    def test_draft_never_authorizes(self):
        d = m.make_draft(sample())
        self.assertFalse(d["authorization"]["approved"])
        self.assertTrue(all(not e["verified"] for e in d["evidence"]))
        self.assertEqual(m.a.assess(d)["overall_gate"], "BLOCKED")
        self.assertEqual(len(d["assets"][0]["controls"]), 31)
        self.assertTrue(all(x == {"status":"UNKNOWN","ref":None} for x in d["assets"][0]["controls"].values()))
        self.assertEqual(d["assets"][0]["patch_review"]["result"], "UNKNOWN")
    def test_blank_template(self):
        d = json.loads((HERE.parent / "references" / "blank-template.json").read_text(encoding="utf-8"))
        self.assertEqual(set(d["assets"][0]["controls"]), set(m.a.CONTROLS))
        self.assertEqual(m.a.assess(d)["overall_gate"], "BLOCKED")
        self.assertEqual(d["evidence"], [])
    def test_unknown_without_records(self):
        d = sample(); d["records"] = []
        self.assertEqual(m.make_draft(d)["evidence"], [])
    def test_forged_verification_fails(self):
        d = sample(); d["records"][0]["verified"] = True
        with self.assertRaises(m.a.InvalidInput): m.make_draft(d)
    def test_duplicate_ref_fails(self):
        d = sample(); d["records"].append(copy.deepcopy(d["records"][0]))
        with self.assertRaises(m.a.InvalidInput): m.make_draft(d)
    def test_wrong_asset_or_version_fails(self):
        for key, value in (("asset_alias","ERP-WRONG"),("version","OTHER")):
            d = sample(); d["records"][0][key] = value
            with self.assertRaises(m.a.InvalidInput): m.make_draft(d)
    def test_unknown_fields_and_wrong_kind_fails(self):
        for key, val in (("extra","arbitrary text"),("kind","AUTHORIZATION"),("assertions",{"MFA_ADMIN":"VERIFIED_OK"})):
            d = sample(); d["records"][0][key] = val
            with self.assertRaises(m.a.InvalidInput): m.make_draft(d)
    def test_future_date_fails(self):
        d = sample(); d["records"][0]["observed_on"] = "2025-01-16"
        with self.assertRaises(m.a.InvalidInput): m.make_draft(d)
    def test_stale_date_not_changed(self):
        d = sample(); d["records"][0]["observed_on"] = "2020-01-01"
        self.assertEqual(m.make_draft(d)["evidence"][0]["observed_on"],"2020-01-01")
    def test_duplicate_json_key_rejected(self):
        raw = json.dumps(sample()).replace('"intake_version": 1', '"intake_version": 1, "intake_version": 1').encode()
        with self.assertRaises(m.a.InvalidInput): m.parse_summary(raw)
    def test_supply_baseline_required(self):
        d = sample(); r = d["records"][0]
        r.update(kind="ARTIFACT_VERIFICATION",baseline_ref="EV-MISSING01",
                 assertions={"SUPPLY_CHAIN_PROVENANCE":"VERIFIED_OK"})
        with self.assertRaises(m.a.InvalidInput): m.make_draft(d)
        base = copy.deepcopy(r); base.update(ref="EV-MISSING01",kind="DEPENDENCY_INVENTORY",
                 assertions={"SUPPLY_CHAIN_SBOM_LOCK":"VERIFIED_OK"})
        d["records"].append(base)
        self.assertEqual(len(m.make_draft(d)["evidence"]), 2)
    def test_current_requires_actual_date(self):
        d=sample(); d["review_mode"]="CURRENT"
        with self.assertRaises(m.a.InvalidInput): m.make_draft(d,today=dt.date(2025,1,16))
    def test_reserved_paths_rejected(self):
        for name in ("https://example.invalid/x.json", "NUL.json", "//share/x.json"):
            with self.assertRaises(m.a.InvalidInput): m.read_summary(name)
if __name__ == "__main__":
    unittest.main()
