"""Offline remediation task list from a freshly recomputed evidence assessment."""
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("local_assessment", HERE / "assess.py")
assessor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assessor)

# Roles are suggested responsibilities, not assigned people or authority.
# The action text is a fixed task description, never executed.
GROUPS = (
    ("ERP_ADMIN", ("DEPLOYMENT_BOUNDARY", "RUNTIME_BASELINE", "CUSTOM_EXTENSION_SUPPORT",
                   "COMPONENT_INVENTORY", "PATCH_SUPPORT", "PATCH_REVIEW")),
    ("IDENTITY_SECURITY_OWNER", ("IDENTITY_AND_SCOPE", "ACCESS_RESTRICTION",
                                 "MFA_ADMIN", "LEAST_PRIVILEGE", "API_AUTHORIZATION",
                                 "SECRETS_AND_ENCRYPTION")),
    ("AGENT_SECURITY_OWNER", ("AGENT_TRUST_BOUNDARY", "AGENT_APPROVAL",
                              "PROMPT_INJECTION_REGRESSION", "AGENT_TOOL_SCOPE",
                              "AGENT_DATA_BOUNDARY")),
    ("SUPPLY_CHAIN_OWNER", ("SUPPLY_CHAIN_SBOM_LOCK", "SUPPLY_CHAIN_PROVENANCE",
                           "SUPPLY_CHAIN_ADVISORY_REVIEW", "SUPPLY_CHAIN_BUILD_MATCH")),
    ("SECURITY_RESPONSE_OWNER", ("AUDIT_COVERAGE", "SUSPECTED_ANOMALY",
                                 "MALICIOUS_ACTIVITY_RESPONSE")),
    ("OPERATIONS_OWNER", ("BACKUP_RECOVERY", "CHANGE_INTEGRITY")),
    ("FINANCE_CONTROL_OWNER", ("FINANCE_DUAL_APPROVAL", "PAYEE_WHITELIST",
                               "PAYMENT_LIMIT", "FINANCE_RECONCILIATION")),
    ("BANK_AND_FINANCE_OWNER", ("BANK_INDEPENDENT_APPROVAL",)),
    ("APPLICATION_SECURITY_OWNER", ("APPLICATION_DATA_HANDLING",)),
)
OWNERS = {control: owner for owner, controls in GROUPS for control in controls}
URGENT = {
    "PATCH_REVIEW", "SECRETS_AND_ENCRYPTION", "SUSPECTED_ANOMALY",
    "MALICIOUS_ACTIVITY_RESPONSE", "FINANCE_DUAL_APPROVAL", "PAYEE_WHITELIST",
    "PAYMENT_LIMIT", "BANK_INDEPENDENT_APPROVAL", "FINANCE_RECONCILIATION",
    "AGENT_APPROVAL", "AGENT_DATA_BOUNDARY",
}
SUPPLY = {name for name in OWNERS if name.startswith("SUPPLY_CHAIN_")}


def evidence_requirements(control):
    if control == "PATCH_REVIEW":
        return [dict(kind=kind, source_class=assessor.SOURCE_BY_KIND[kind],
                     maximum_age_days=assessor.EVIDENCE_AGE[kind],
                     required_when=("applicable_fix" if kind == "PATCH" else "always"))
                for kind in ("VERSION", "OFFICIAL_ADVISORY", "PATCH")]
    kind = assessor.CONTROLS[control][0]
    kinds = [kind]
    if control in assessor.FINANCE:
        kinds.append("MODULE_SCOPE")
        if control == "BANK_INDEPENDENT_APPROVAL":
            kinds.append("BANK_SCOPE")
    if control == "SUSPECTED_ANOMALY":
        # A separate verified AUDIT_COVERAGE assertion is also required.
        kinds = ["AUDIT_SUMMARY"]
    if control in SUPPLY and control != "SUPPLY_CHAIN_SBOM_LOCK":
        kinds.append("DEPENDENCY_INVENTORY")
    return [dict(kind=k, source_class=assessor.SOURCE_BY_KIND[k],
                 maximum_age_days=assessor.EVIDENCE_AGE[k],
                 required_when="scope_or_baseline" if k != kind else "always")
            for k in kinds]


def action_for(control, status):
    if status == "UNKNOWN":
        return ("COLLECT_OR_RECONCILE_EVIDENCE", "CHECK_APPROVED_RECORDS_AND_SCOPE",
                "UNKNOWN is not evidence of a gap or of compliance.")
    if control == "SUSPECTED_ANOMALY":
        return ("ESCALATE_TO_RESPONSE_OWNER", "PRESERVE_AUTHORIZED_EVIDENCE",
                "A suspected anomaly warrants authorized human review; do not infer compromise.")
    return ("REVIEW_GAP_WITH_OWNER", "APPROVED_CHANGE_CONTROL_ONLY",
            "A verified attestation gap warrants human-approved remediation.")


def retest_for(control):
    criteria = ["NEW_AUTHORIZED_REVIEW", "CURRENT_CONTROL_SPECIFIC_VERIFIED_EVIDENCE",
                "SAME_ASSET_SCOPE_NO_CONFLICT", "RECOMPUTE_ASSESSMENT"]
    if control == "PATCH_REVIEW":
        criteria.extend(["EXACT_PRODUCT_VERSION_VENDOR_APPLICABILITY", "FIX_EVIDENCE_IF_APPLICABLE"])
    if control in SUPPLY:
        criteria.append("SAME_VERIFIED_SBOM_BASELINE_AND_PRODUCT_VERSION")
    if control in assessor.FINANCE:
        criteria.append("VERIFIED_FINANCE_AND_RELEVANT_BANK_SCOPE")
    if control == "SUSPECTED_ANOMALY":
        criteria.extend(["VERIFIED_AUDIT_COVERAGE", "RESPONSE_OWNER_REVIEWED_SUMMARY"])
    if control in {"PROMPT_INJECTION_REGRESSION", "APPLICATION_DATA_HANDLING"}:
        criteria.append("EXACT_PRODUCT_VERSION_AUTHORIZED_EXISTING_REVIEW")
    return criteria


def blocked_plan():
    return {"plan_version": 1, "overall_gate": "BLOCKED", "production_authorization": False,
            "reason": "assessment_blocked_or_invalid_input", "actions": [],
            "disposition": "STOP_FOR_AUTHORIZED_SANITIZED_INPUT"}


def _plan_from_assessor_result(result):
    # Internal helper: result must come from this process's assessor, not a user report.
    if result["overall_gate"] == "BLOCKED":
        return blocked_plan()
    if set(OWNERS) != set(assessor.CONTROLS) | {"PATCH_REVIEW"}:
        return blocked_plan()
    actions = []
    for finding in result["findings"]:
        status, control = finding["status"], finding["control"]
        if status not in {"FAIL", "UNKNOWN"}:
            continue
        action, boundary, explanation = action_for(control, status)
        priority = "P0" if status == "FAIL" and control in URGENT else "P1"
        # A historical plan is never represented as current evidence or an active incident.
        actions.append({
            "asset_alias": finding["asset_alias"],
            "control": control,
            "status": status,
            "priority": priority,
            "owner_role": OWNERS[control],
            "action": action,
            "human_boundary": boundary,
            "explanation": explanation,
            "existing_evidence_refs": finding["evidence_refs"],
            "required_evidence": evidence_requirements(control),
            "retest_criteria": retest_for(control),
            "closure_condition": "FRESH_ASSESSMENT_WITH_SUPPORTED_PASS_OR_VALID_NOT_APPLICABLE",
        })
    actions.sort(key=lambda action: (action["priority"], action["status"] != "FAIL",
                                     action["asset_alias"], action["control"]))
    return {
        "plan_version": 1,
        "scope_id": result["scope_id"], "as_of": result["as_of"],
        "review_mode": result["review_mode"], "overall_gate": result["overall_gate"],
        "assessment_gate": result["assessment_gate"], "production_authorization": False,
        "historical_only": result["review_mode"] == "HISTORICAL",
        "counts": result["counts"], "evidence_coverage": result["evidence_coverage"],
        "actions": actions,
        "disposition": "HUMAN_REVIEW_REQUIRED" if actions else "NO_TASKS_IN_THIS_EVIDENCE_SET",
        "limitations": [
            "Suggested role and priority only; no people assigned and no actions executed.",
            "P0 = reviewed urgent gap; P1 = other reviewed gap or evidence collection.",
            "Historical findings are not current incident evidence.",
            "No tasks is not a safety guarantee or deployment authorization.",
        ],
    }


def plan(data, today=None):
    return _plan_from_assessor_result(assessor.assess(data, today=today))


def valid_filename(name):
    # Same single-file boundary as the assessor CLI.
    return not (
        len(name) > 512 or any(ord(c) < 32 for c in name)
        or not name.lower().endswith(".json") or name.startswith(("\\\\", "//"))
        or "://" in name or ":" in name[2:]
        or re.search(r"(?:^|[\\/])(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.]|$)", name, re.I)
    )


def main(argv):
    if len(argv) != 1 or not valid_filename(argv[0]):
        result = blocked_plan()
    else:
        try:
            result = _plan_from_assessor_result(assessor.read_approved_json(argv[0]))
        except (assessor.InvalidInput, OSError, ValueError, RecursionError):
            result = blocked_plan()
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2))
    return {"PASS": 0, "HISTORICAL_ONLY": 1, "NEEDS_EVIDENCE": 1, "NO-GO": 2,
            "BLOCKED": 3}[result["overall_gate"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
