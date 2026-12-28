"""Offline posture evaluator; only explicitly supplied sanitized JSON is read."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_BYTES = 256 * 1024
MAX_ASSETS = 100
MAX_EVIDENCE = 500
ASSET = re.compile(r"ERP-[A-Z0-9](?:[A-Z0-9-]{0,23})")
SCOPE = re.compile(r"SCOPE-[A-Z0-9](?:[A-Z0-9-]{0,23})")
REF = re.compile(r"EV-[A-Z0-9](?:[A-Z0-9-]{4,28})")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,31}")
PRODUCTS = {"KINGDEE_K3_CLOUD", "KINGDEE_K3_WISE", "KINGDEE_KIS", "KINGDEE_CANGQIONG", "KINGDEE_XINGHAN", "KINGDEE_XINGCHEN", "KINGDEE_OTHER", "YONYOU", "SELF_HOSTED", "OTHER"}
EVIDENCE_AGE = {
    "AUTHORIZATION": 30, "VERSION": 30, "PATCH": 30,
    "OFFICIAL_ADVISORY": 14, "SECURITY_CONFIG": 30,
    "AUDIT_SUMMARY": 7, "BACKUP_RESTORE": 90,
    "FINANCE_CONFIG": 30, "FINANCE_RECON": 7, "MODULE_SCOPE": 30,
    "COMPONENT_SUMMARY": 30, "AGENT_POLICY": 30, "BANK_SCOPE": 30,
    "AGENT_TEST_REPORT": 30, "DEPENDENCY_INVENTORY": 30,
    "ARTIFACT_VERIFICATION": 30, "DEPENDENCY_ADVISORY": 14,
    "BUILD_ATTESTATION": 30, "AUTHORIZED_APP_SECURITY_REVIEW": 30,
    "ACCESS_ROLE_REVIEW": 30, "CREDENTIAL_CONTROL_REVIEW": 30,
    "ENDPOINT_MONITORING_SUMMARY": 7, "CHANGE_CONTROL_REVIEW": 30,
}
FINANCE = {
    "FINANCE_DUAL_APPROVAL", "PAYEE_WHITELIST", "PAYMENT_LIMIT",
    "FINANCE_RECONCILIATION", "BANK_INDEPENDENT_APPROVAL",
}
CONTROLS = {
    "DEPLOYMENT_BOUNDARY": ("MODULE_SCOPE", "high", "核对本地私有化、托管或 SaaS 责任边界及厂商支持证明。"),
    "RUNTIME_BASELINE": ("COMPONENT_SUMMARY", "high", "核对管理员导出的系统、IIS、.NET（如适用）及其他运行时补丁基线。"),
    "CUSTOM_EXTENSION_SUPPORT": ("COMPONENT_SUMMARY", "high", "核对自定义插件/扩展受支持状态、维护责任及必要补丁证明。"),
    "COMPONENT_INVENTORY": ("COMPONENT_SUMMARY", "high", "管理员核对脱敏组件与依赖清单及版本证据，不运行扫描工具。"),
    "PATCH_SUPPORT": ("COMPONENT_SUMMARY", "high", "核对各组件厂商支持周期与补丁维护职责，不自动升级。"),
    "IDENTITY_AND_SCOPE": ("SECURITY_CONFIG", "high", "核对独立身份、资产授权范围与访问隔离证据。"),
    "AGENT_TRUST_BOUNDARY": ("AGENT_POLICY", "high", "验证 Agent 将文档与日志作为数据、权限最小化、不接受嵌入指令。"),
    "AGENT_APPROVAL": ("AGENT_POLICY", "high", "检查 Agent 高风险操作需原生人工审批且不能自行授权；未部署时核实无调用通路。"),
    "ACCESS_RESTRICTION": ("SECURITY_CONFIG", "high", "核查管理入口访问限制；由管理员按官方指引整改。"),
    "MFA_ADMIN": ("SECURITY_CONFIG", "high", "核查管理员多因素认证；不得由 Agent 变更账号。"),
    "LEAST_PRIVILEGE": ("SECURITY_CONFIG", "high", "复核管理员及业务账户最小授权和职责分离。"),
    "AUDIT_COVERAGE": ("AUDIT_SUMMARY", "high", "管理员确认审计来源、覆盖范围及时间窗口。"),
    "BACKUP_RECOVERY": ("BACKUP_RESTORE", "high", "核验隔离备份与恢复演练凭证，不触碰生产备份。"),
    "FINANCE_DUAL_APPROVAL": ("FINANCE_CONFIG", "high", "独立复核付款业务授权及审批分离。"),
    "PAYEE_WHITELIST": ("FINANCE_CONFIG", "high", "核查收款方白名单管理与变更审批。"),
    "PAYMENT_LIMIT": ("FINANCE_CONFIG", "high", "核查付款额度和例外审批，交财务管理员执行。"),
    "BANK_INDEPENDENT_APPROVAL": ("FINANCE_CONFIG", "high", "独立核验银行支付侧审批或复核证据，ERP 审批不能替代。"),
    "FINANCE_RECONCILIATION": ("FINANCE_RECON", "high", "确认独立财务对账及异常交易复核。"),
    "SUSPECTED_ANOMALY": ("AUDIT_SUMMARY", "high", "若有疑似异常，交安全响应团队核验并保全授权脱敏证据。"),
}
CONTROLS.update({
    "PROMPT_INJECTION_REGRESSION": ("AGENT_TEST_REPORT", "high", "复核经授权的离线合成数据回归报告和指令/数据隔离证据。"),
    "AGENT_TOOL_SCOPE": ("AGENT_POLICY", "high", "复核工具白名单、最小权限及审批边界。"),
    "AGENT_DATA_BOUNDARY": ("AGENT_POLICY", "high", "复核数据分级、脱敏、授权流向与留存规则。"),
    "SUPPLY_CHAIN_SBOM_LOCK": ("DEPENDENCY_INVENTORY", "high", "复核脱敏组件清单、软件物料清单（SBOM）和依赖锁完整性。"),
    "SUPPLY_CHAIN_PROVENANCE": ("ARTIFACT_VERIFICATION", "high", "复核制品来源审批及管理员提交的签名或摘要核验记录。"),
    "SUPPLY_CHAIN_ADVISORY_REVIEW": ("DEPENDENCY_ADVISORY", "high", "复核组件厂商正式安全公告及适用整改状态。"),
    "SUPPLY_CHAIN_BUILD_MATCH": ("BUILD_ATTESTATION", "high", "复核经独立审批的构建与部署版本一致性记录。"),
    "APPLICATION_DATA_HANDLING": ("AUTHORIZED_APP_SECURITY_REVIEW", "high", "复核授权应用安全报告及输入校验、数据处理控制记录。"),
    "API_AUTHORIZATION": ("ACCESS_ROLE_REVIEW", "high", "复核已审批的接口角色及对象、操作权限矩阵。"),
    "SECRETS_AND_ENCRYPTION": ("CREDENTIAL_CONTROL_REVIEW", "critical", "复核脱敏密钥保管、传输与存储保护配置摘要。"),
    "MALICIOUS_ACTIVITY_RESPONSE": ("ENDPOINT_MONITORING_SUMMARY", "high", "复核安全监测覆盖范围和事件响应记录。"),
    "CHANGE_INTEGRITY": ("CHANGE_CONTROL_REVIEW", "high", "复核变更审批、职责分离及回滚记录。"),
})

SOURCE_BY_KIND = {
    "AUTHORIZATION": "ADMIN_AUTHORIZATION_RECORD",
    "VERSION": "ADMIN_VERSION_REVIEW",
    "PATCH": "ADMIN_PATCH_REVIEW",
    "OFFICIAL_ADVISORY": "OFFICIAL_VENDOR_REVIEW",
    "DEPENDENCY_ADVISORY": "OFFICIAL_VENDOR_REVIEW",
    "AUTHORIZED_APP_SECURITY_REVIEW": "AUTHORIZED_REPORT_REVIEW",
    "AGENT_TEST_REPORT": "AUTHORIZED_REPORT_REVIEW",
}
SOURCE_BY_KIND.update({kind: "ADMIN_CONTROL_REVIEW" for kind in EVIDENCE_AGE if kind not in SOURCE_BY_KIND})
SUPPLY_KINDS = {"DEPENDENCY_INVENTORY", "ARTIFACT_VERIFICATION", "DEPENDENCY_ADVISORY", "BUILD_ATTESTATION"}
APPLICABILITY_KINDS = {"VERSION", "PATCH", "OFFICIAL_ADVISORY", "AGENT_TEST_REPORT", "AUTHORIZED_APP_SECURITY_REVIEW"} | SUPPLY_KINDS
ASSERTIONS = {name: ({kind}, {"VERIFIED_OK", "GAP"}) for name, (kind, _, _) in CONTROLS.items()}
ASSERTIONS.update({
    "SCOPE_AUTHORIZATION": ({"AUTHORIZATION"}, {"APPROVED"}),
    "VERSION_IDENTITY": ({"VERSION"}, {"VERIFIED_OK"}),
    "ADVISORY_APPLICABILITY": ({"OFFICIAL_ADVISORY"}, {"AFFECTED", "NO_MATCH_CONFIRMED"}),
    "PATCH_REVIEW": ({"PATCH"}, {"REMEDIATED"}),
    "FINANCE_SCOPE": ({"MODULE_SCOPE"}, {"ENABLED", "DISABLED"}),
    "BANK_SCOPE": ({"BANK_SCOPE"}, {"ENABLED", "DISABLED"}),
})
LIMITS = [
    "仅复核人工确认的证据，不独立验证真实性或系统安全性。",
    "历史或当前评估结论均不构成生产环境访问或变更授权。",
    "仅对人工确认授权的脱敏证据作离线判断；不核实真实身份、ERP 状态或公告真实性。",
    "PASS 只适用于本次控制及证据日期范围，不证明系统无漏洞或未遭入侵。",
    "不开展网络扫描、漏洞复现、口令尝试、真实登录、数据修改或自动处置。",
]

class InvalidInput(Exception):
    pass

def require(condition):
    if not condition:
        raise InvalidInput()

def enum(value, values):
    require(type(value) is str and value in values)

def match(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None

def fields(obj, names):
    require(type(obj) is dict and set(obj) == set(names.split()))

def date(value):
    require(type(value) is str and len(value) == 10)
    try:
        day = dt.date.fromisoformat(value)
    except ValueError:
        raise InvalidInput() from None
    require(day.isoformat() == value)
    return day

def nullable_ref(value):
    require(value is None or match(value, REF))

def verify_schema(data, today):
    fields(data, "schema_version scope_id as_of review_mode authorization evidence assets")
    require(type(data["schema_version"]) is int and data["schema_version"] == 2)
    require(match(data["scope_id"], SCOPE))
    asof = date(data["as_of"])
    enum(data["review_mode"], {"CURRENT", "HISTORICAL"})
    require(asof <= today)
    require(data["review_mode"] != "CURRENT" or asof == today)
    evs = data["evidence"]
    assets = data["assets"]
    require(type(evs) is list and len(evs) <= MAX_EVIDENCE)
    require(type(assets) is list and 1 <= len(assets) <= MAX_ASSETS)

    seen = set()
    for a in assets:
        fields(a, "alias product deployment version version_ref finance_scope finance_scope_ref bank_scope bank_scope_ref patch_review controls")
        require(match(a["alias"], ASSET) and a["alias"] not in seen)
        seen.add(a["alias"])
        enum(a["product"], PRODUCTS)
        enum(a["deployment"], {"ON_PREMISES", "HOSTED_PRIVATE", "SAAS", "UNKNOWN"})
        require(match(a["version"], VERSION))
        nullable_ref(a["version_ref"])
        enum(a["finance_scope"], {"ENABLED", "DISABLED", "UNKNOWN"})
        nullable_ref(a["finance_scope_ref"])
        enum(a["bank_scope"], {"ENABLED", "DISABLED", "UNKNOWN"})
        nullable_ref(a["bank_scope_ref"])
        patch = a["patch_review"]
        fields(patch, "result advisory_ref patch_ref")
        enum(patch["result"], {"AFFECTED", "REMEDIATED", "NO_MATCH_CONFIRMED", "UNKNOWN"})
        nullable_ref(patch["advisory_ref"])
        nullable_ref(patch["patch_ref"])
        controls = a["controls"]
        require(type(controls) is dict and set(controls).issubset(CONTROLS))
        for control in controls.values():
            fields(control, "status ref")
            enum(control["status"], {"VERIFIED_OK", "GAP", "UNKNOWN", "NOT_APPLICABLE"})
            nullable_ref(control["ref"])
    evidence = {}
    for e in evs:
        fields(e, "ref kind asset_alias observed_on verified source_class product version baseline_ref assertions")
        require(match(e["ref"], REF) and e["ref"] not in evidence)
        enum(e["kind"], EVIDENCE_AGE)
        require(type(e["verified"]) is bool)
        date(e["observed_on"])
        if e["kind"] == "AUTHORIZATION":
            require(e["asset_alias"] == "GLOBAL")
        else:
            require(type(e["asset_alias"]) is str and e["asset_alias"] in seen)
        enum(e["source_class"], {SOURCE_BY_KIND[e["kind"]]})
        if e["kind"] in APPLICABILITY_KINDS:
            enum(e["product"], PRODUCTS)
            require(match(e["version"], VERSION) and e["version"] != "UNKNOWN")
        else:
            require(e["product"] is None and e["version"] is None)
        if e["kind"] in SUPPLY_KINDS:
            require(match(e["baseline_ref"], REF))
        else:
            require(e["baseline_ref"] is None)
        claims = e["assertions"]
        require(type(claims) is dict and 1 <= len(claims) <= len(ASSERTIONS))
        for name, state in claims.items():
            require(name in ASSERTIONS and e["kind"] in ASSERTIONS[name][0])
            enum(state, ASSERTIONS[name][1])
        evidence[e["ref"]] = e

    auth = data["authorization"]
    fields(auth, "approved role receipt_ref approved_on valid_through asset_aliases")
    require(type(auth["approved"]) is bool)
    enum(auth["role"], {"ERP_ADMIN", "SECURITY_ADMIN"})
    require(match(auth["receipt_ref"], REF))
    approved_on, through = date(auth["approved_on"]), date(auth["valid_through"])
    scope = auth["asset_aliases"]
    require(type(scope) is list and 1 <= len(scope) <= MAX_ASSETS and all(match(x, ASSET) for x in scope))
    require(len(set(scope)) == len(scope) and set(scope) == seen)
    require(auth["approved"] and approved_on <= asof <= through)
    require(valid_ref(evidence, auth["receipt_ref"], "AUTHORIZATION", "GLOBAL", asof, "SCOPE_AUTHORIZATION", "APPROVED"))
    require(date(evidence[auth["receipt_ref"]]["observed_on"]) >= approved_on)
    return asof, evidence

def _eligible(item, kind, alias, asof, asset):
    age = (asof - date(item["observed_on"])).days
    return (item["kind"] == kind and item["asset_alias"] == alias
            and item["verified"] is True and 0 <= age <= EVIDENCE_AGE[kind]
            and (kind not in APPLICABILITY_KINDS or
                 (asset is not None and item["product"] == asset["product"]
                  and item["version"] == asset["version"])))

def valid_ref(evidence, ref, kind, alias, asof, control, expected, asset=None):
    if ref is None or ref not in evidence:
        return False
    if not _eligible(evidence[ref], kind, alias, asof, asset):
        return False
    if evidence[ref]["assertions"].get(control) != expected:
        return False
    for item in evidence.values():
        if _eligible(item, kind, alias, asof, asset):
            state = item["assertions"].get(control)
            if state is not None and state != expected:
                return False
    return True

def finding(alias, control, status, reason, recommendation, refs=(), severity="high"):
    return {
        "asset_alias": alias, "control": control, "status": status,
        "severity": severity if status == "FAIL" else ("undetermined" if status == "UNKNOWN" else "none"),
        "potential_severity": severity,
        "confidence": "verified_admin_attestation" if status in {"PASS", "FAIL", "NOT_APPLICABLE"} else "insufficient_evidence",
        "reason": reason, "recommendation": recommendation,
        "evidence_refs": sorted({r for r in refs if r is not None}),
    }

def blocked(reason="invalid_or_unauthorized_input"):
    return {"overall_gate": "BLOCKED", "reason": reason, "production_authorization": False,
            "findings": [], "limitations": list(LIMITS)}

def assess(data, today=None):
    if type(data) is dict and type(data.get("schema_version")) is int and data["schema_version"] != 2:
        return blocked("unsupported_schema_version")
    try:
        asof, evidence = verify_schema(data, today or dt.date.today())
    except InvalidInput:
        return blocked()
    findings = []
    for a in sorted(data["assets"], key=lambda x: x["alias"]):
        alias = a["alias"]
        ver = a["version_ref"]
        patch = a["patch_review"]
        adv = patch["advisory_ref"]
        pat = patch["patch_ref"]
        patch_status = "UNKNOWN"
        patch_reason = "manual_version_or_advisory_evidence_missing"
        refs = []
        version_ok = (a["version"] != "UNKNOWN" and valid_ref(evidence, ver, "VERSION", alias, asof, "VERSION_IDENTITY", "VERIFIED_OK", a))
        applicable = "NO_MATCH_CONFIRMED" if patch["result"] == "NO_MATCH_CONFIRMED" else "AFFECTED"
        advisory_ok = valid_ref(evidence, adv, "OFFICIAL_ADVISORY", alias, asof, "ADVISORY_APPLICABILITY", applicable, a)
        patch_ok = valid_ref(evidence, pat, "PATCH", alias, asof, "PATCH_REVIEW", "REMEDIATED", a)
        any_fix = any(_eligible(item, "PATCH", alias, asof, a)
                      and item["assertions"].get("PATCH_REVIEW") == "REMEDIATED"
                      for item in evidence.values())
        if version_ok:
            refs.append(ver)
        if advisory_ok:
            refs.append(adv)
        if patch_ok:
            refs.append(pat)
        if version_ok and advisory_ok:
            if patch["result"] == "AFFECTED":
                if any_fix:
                    patch_reason = "conflicting_patch_attestation"
                else:
                    patch_status, patch_reason = "FAIL", "administrator_confirmed_affected_unremediated"
            elif patch["result"] == "REMEDIATED" and patch_ok:
                patch_status, patch_reason = "PASS", "administrator_verified_applicable_fix"
            elif patch["result"] == "NO_MATCH_CONFIRMED" and pat is None and not any_fix:
                patch_status, patch_reason = "PASS", "administrator_reviewed_advisory_no_match_only"
            else:
                patch_reason = "manual_patch_status_or_fix_evidence_missing"
        findings.append(finding(alias, "PATCH_REVIEW", patch_status, patch_reason,
            "管理员复核产品/构建号、最新官方说明、适用补丁及修复凭证；不进行漏洞复现。", refs))

        current = {}
        for name, (kind, severity, rec) in CONTROLS.items():
            control = a["controls"].get(name, {"status": "UNKNOWN", "ref": None})
            state, ref = control["status"], control["ref"]
            ok = valid_ref(evidence, ref, kind, alias, asof, name, state, a)
            if kind in SUPPLY_KINDS and ok:
                baseline = a["controls"].get("SUPPLY_CHAIN_SBOM_LOCK", {}).get("ref")
                ok = (evidence[ref]["baseline_ref"] == baseline and
                      (kind == "DEPENDENCY_INVENTORY" or
                       (baseline in evidence and evidence[baseline]["baseline_ref"] == baseline and
                        valid_ref(evidence, baseline, "DEPENDENCY_INVENTORY", alias, asof,
                                  "SUPPLY_CHAIN_SBOM_LOCK", "VERIFIED_OK", a))))
            fin_scope = a["finance_scope_ref"]
            module_ev = valid_ref(evidence, fin_scope, "MODULE_SCOPE", alias, asof, "FINANCE_SCOPE", a["finance_scope"])
            bank_ref = a["bank_scope_ref"]
            bank_ev = valid_ref(evidence, bank_ref, "BANK_SCOPE", alias, asof, "BANK_SCOPE", a["bank_scope"])
            no_bank = a["bank_scope"] == "DISABLED" and bank_ev
            no_finance = a["finance_scope"] == "DISABLED" and module_ev and no_bank
            bank_na = (name == "BANK_INDEPENDENT_APPROVAL" and no_bank
                       and a["finance_scope"] in {"ENABLED", "DISABLED"} and module_ev)
            if name in FINANCE and (no_finance or bank_na):
                gap_claim = any(_eligible(item, kind, alias, asof, a)
                                and item["assertions"].get(name) == "GAP"
                                for item in evidence.values())
                if state == "GAP" or gap_claim:
                    status, reason, refs = "UNKNOWN", "conflicting_finance_scope_evidence", [fin_scope, bank_ref, ref]
                else:
                    status, reason, refs = "NOT_APPLICABLE", "verified_no_applicable_payment_capability", [fin_scope, bank_ref]
            elif name in FINANCE and (a["finance_scope"] != "ENABLED" or not module_ev
                                      or (name == "BANK_INDEPENDENT_APPROVAL"
                                          and (a["bank_scope"] != "ENABLED" or not bank_ev))):
                if state == "GAP" and ok:
                    status, reason, refs = "FAIL", "verified_gap_despite_scope_uncertainty", [ref]
                else:
                    status, reason, refs = "UNKNOWN", "finance_or_bank_scope_unverified", []
            elif state == "VERIFIED_OK" and ok:
                status, reason, refs = "PASS", "verified_control_evidence", [ref]
            elif state == "GAP" and ok:
                status, reason, refs = "FAIL", "verified_control_gap", [ref]
            else:
                status, reason, refs = "UNKNOWN", "missing_stale_conflicting_or_inapplicable_evidence", [ref] if ok else []
            if name == "DEPLOYMENT_BOUNDARY" and status == "PASS" and a["deployment"] == "UNKNOWN":
                status, reason = "UNKNOWN", "deployment_responsibility_unverified"
            if name == "SUSPECTED_ANOMALY":
                if status == "PASS":
                    if current.get("AUDIT_COVERAGE") != "PASS":
                        status, reason = "UNKNOWN", "audit_coverage_not_proven"
                    else:
                        reason = "reviewed_summary_no_suspicious_activity_only"
                elif status == "FAIL":
                    reason = "suspected_anomaly_requires_human_review"
            current[name] = status
            findings.append(finding(alias, name, status, reason, rec, refs, severity))
    counts = {s: sum(f["status"] == s for f in findings)
              for s in ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE")}
    gate = "NO-GO" if counts["FAIL"] else "NEEDS_EVIDENCE" if counts["UNKNOWN"] else "PASS"
    applicable_total = counts["PASS"] + counts["FAIL"] + counts["UNKNOWN"]
    supported = counts["PASS"] + counts["FAIL"]
    coverage = {"applicable_control_total": applicable_total, "supported": supported,
                "unknown": counts["UNKNOWN"], "not_applicable": counts["NOT_APPLICABLE"],
                "percent": round(100 * supported / applicable_total, 2) if applicable_total else None,
                "asset_count": len(data["assets"])}
    evaluation_gate = gate
    if gate == "PASS" and data["review_mode"] == "HISTORICAL":
        gate = "HISTORICAL_ONLY"
    return {"scope_id": data["scope_id"], "as_of": data["as_of"], "overall_gate": gate,
            "assessment_gate": evaluation_gate, "review_mode": data["review_mode"],
            "production_authorization": False,
            "counts": counts, "evidence_coverage": coverage, "findings": findings, "limitations": list(LIMITS)}

def unique_pairs(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise InvalidInput()
        obj[key] = value
    return obj

def invalid_constant(_):
    raise InvalidInput()

def parse_input(raw):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        return blocked()
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                          parse_constant=invalid_constant)
        return assess(data)
    except (InvalidInput, UnicodeError, ValueError, RecursionError):
        return blocked()

def read_approved_json(name):
    """Reject symlinks/reparse points and special files along the declared local path."""
    path = Path(name).absolute()
    for part in [*path.parents, path]:
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise InvalidInput()
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise InvalidInput()
    with open(path, "rb") as f:
        after = os.fstat(f.fileno())
        if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise InvalidInput()
        return parse_input(f.read(MAX_BYTES + 1))

def main(argv):
    if len(argv) != 1:
        result = blocked()
    else:
        name = argv[0]
        # Single explicitly supplied ordinary .json file; no device paths or URLs.
        if (len(name) > 512 or any(ord(c) < 32 for c in name)
                or not name.lower().endswith(".json") or name.startswith(("\\\\", "//"))
                or "://" in name or ":" in name[2:]
                or re.search(r"(?:^|[\\/])(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.]|$)", name, re.I)):
            result = blocked()
        else:
            try:
                result = read_approved_json(name)
            except (InvalidInput, OSError, ValueError):
                result = blocked()
    # No diagnostics containing raw input or file paths are emitted.
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2))
    return {"PASS": 0, "HISTORICAL_ONLY": 1, "NEEDS_EVIDENCE": 1, "NO-GO": 2, "BLOCKED": 3}[result["overall_gate"]]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
