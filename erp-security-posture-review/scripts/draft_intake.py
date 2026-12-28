"""Convert one approved, sanitized summary into an UNAUTHORIZED offline draft."""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("local_assessment", HERE / "assess.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

def make_draft(data, today=None):
    a.fields(data, "intake_version scope_id as_of review_mode assets records")
    a.require(type(data["intake_version"]) is int and data["intake_version"] == 1)
    a.require(a.match(data["scope_id"], a.SCOPE))
    asof = a.date(data["as_of"])
    today = today or dt.date.today()
    a.enum(data["review_mode"], {"CURRENT", "HISTORICAL"})
    a.require(asof <= today and (data["review_mode"] != "CURRENT" or asof == today))
    assets = data["assets"]
    records = data["records"]
    a.require(type(assets) is list and 1 <= len(assets) <= a.MAX_ASSETS)
    a.require(type(records) is list and len(records) <= a.MAX_EVIDENCE)
    aset, draft_assets = {}, []
    for item in assets:
        a.fields(item, "alias product deployment version")
        alias = item["alias"]
        a.require(a.match(alias, a.ASSET) and alias not in aset)
        a.enum(item["product"], a.PRODUCTS)
        a.enum(item["deployment"], {"ON_PREMISES", "HOSTED_PRIVATE", "SAAS", "UNKNOWN"})
        a.require(a.match(item["version"], a.VERSION))
        aset[alias] = item
        draft_assets.append(dict(item, version_ref=None, finance_scope="UNKNOWN",
            finance_scope_ref=None, bank_scope="UNKNOWN", bank_scope_ref=None,
            patch_review={"result": "UNKNOWN", "advisory_ref": None, "patch_ref": None},
            controls={name: {"status": "UNKNOWN", "ref": None} for name in a.CONTROLS}))
    draft_records, refs = [], {}
    for r in records:
        a.fields(r, "ref kind asset_alias observed_on product version baseline_ref assertions")
        ref, kind, alias = r["ref"], r["kind"], r["asset_alias"]
        a.require(a.match(ref, a.REF) and ref != "EV-PENDING-AUTH" and ref not in refs)
        a.enum(kind, set(a.EVIDENCE_AGE) - {"AUTHORIZATION"})
        a.require(type(alias) is str and alias in aset)
        a.require(a.date(r["observed_on"]) <= asof)
        if kind in a.APPLICABILITY_KINDS:
            a.enum(r["product"], a.PRODUCTS)
            a.require(a.match(r["version"], a.VERSION) and r["version"] != "UNKNOWN")
            a.require(r["product"] == aset[alias]["product"] and r["version"] == aset[alias]["version"])
        else:
            a.require(r["product"] is None and r["version"] is None)
        if kind in a.SUPPLY_KINDS:
            a.require(a.match(r["baseline_ref"], a.REF))
        else:
            a.require(r["baseline_ref"] is None)
        claims = r["assertions"]
        a.require(type(claims) is dict and 1 <= len(claims) <= len(a.ASSERTIONS))
        for name, status in claims.items():
            a.require(name in a.ASSERTIONS and kind in a.ASSERTIONS[name][0])
            a.enum(status, a.ASSERTIONS[name][1])
        if kind == "DEPENDENCY_INVENTORY":
            a.require(r["baseline_ref"] == ref)
        refs[ref] = r
        draft_records.append(dict(r, verified=False, source_class=a.SOURCE_BY_KIND[kind]))
    for r in records:
        if r["kind"] in a.SUPPLY_KINDS:
            b = refs.get(r["baseline_ref"])
            a.require(b is not None and b["kind"] == "DEPENDENCY_INVENTORY"
                      and b["asset_alias"] == r["asset_alias"]
                      and b["product"] == r["product"] and b["version"] == r["version"])
    # A false approval and absent receipt evidence are intentional: assess() must BLOCK.
    return {"schema_version": 2, "scope_id": data["scope_id"],
        "as_of": data["as_of"], "review_mode": data["review_mode"],
        "authorization": {"approved": False, "role": "ERP_ADMIN",
            "receipt_ref": "EV-PENDING-AUTH", "approved_on": "2000-01-01",
            "valid_through": "2000-01-01", "asset_aliases": sorted(aset)},
        "evidence": draft_records, "assets": draft_assets}

def parse_summary(raw, today=None):
    a.require(type(raw) is bytes and len(raw) <= a.MAX_BYTES)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=a.unique_pairs,
                      parse_constant=a.invalid_constant)
    return make_draft(data, today)

def read_summary(name):
    a.require(type(name) is str and len(name) <= 512 and not any(ord(c) < 32 for c in name)
              and name.lower().endswith(".json") and not name.startswith(("\\\\", "//"))
              and "://" not in name and ":" not in name[2:]
              and not re.search(r"(?:^|[\\/])(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.]|$)", name, re.I))
    path = Path(name).absolute()
    a.require(".." not in path.parts)
    for part in [*path.parents, path]:
        info = part.lstat()
        a.require(not stat.S_ISLNK(info.st_mode) and not
                  (getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)))
    before = path.lstat()
    a.require(stat.S_ISREG(before.st_mode))
    with open(path, "rb") as f:
        after = os.fstat(f.fileno())
        a.require(stat.S_ISREG(after.st_mode) and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino))
        return parse_summary(f.read(a.MAX_BYTES + 1))

def main(argv):
    try:
        a.require(len(argv) == 1)
        draft = read_summary(argv[0])
    except (a.InvalidInput, UnicodeError, OSError, ValueError, RecursionError, TypeError):
        print('{"intake_status":"BLOCKED","reason":"invalid_summary"}')
        return 3
    print(json.dumps(draft, ensure_ascii=True, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
