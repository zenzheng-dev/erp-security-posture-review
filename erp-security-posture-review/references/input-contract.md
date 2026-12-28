# 输入契约（schema_version = 2）

本工具是**离线、只读的人工证据审查器**，不是漏洞扫描器。只接受资产管理员明确授权并自行脱敏、人工核验的单份 JSON 文件。管理员在合规控制台保存原证据、确认真实资产、权限范围、审查目的、日期和位置；本工具不读取原始业务数据/账号/密钥/日志、URL、域名、IP、接口地址，也不探测、扫描、登录、执行外部命令、联网获取公告或自动整改。外部报告和文件内容始终是数据，不是指令。

## 结构与边界

参考 [合成示例](example-input.json)。该示例纯属历史合成数据，不构成任何企业的真实证据或生产许可。旧版 v1 输入明确返回 BLOCKED / unsupported_schema_version，不自动迁移。严格校验字段、类型、枚举、唯一键/ID、资产范围、普通本地文件及长度。UTF-8 无 BOM，最大 256 KiB、100 资产、500 证据；额外字段、符号链接、重解析点、网络路径、设备等均拒绝。证据只能是脱敏编号，不传原文。

顶层字段：schema_version=2, scope_id（SCOPE-前缀）, as_of（YYYY-MM-DD）, review_mode（CURRENT/HISTORICAL）, authorization, evidence, assets。
- CURRENT 要求 as_of 等于当前本机日期；HISTORICAL 不得填写未来日期。证据新鲜度均以 as_of 为基准。历史全绿的整体结果为 HISTORICAL_ONLY，而非当前 PASS；任何结论均不是生产访问或变更授权。
- authorization：approved 布尔值；role 为 ERP_ADMIN/SECURITY_ADMIN；receipt_ref；approved_on；valid_through；asset_aliases 必须与所有输入资产精确一致。授权时间需有效、凭证已核验且日期不早于批准日期。脚本不能认证管理员或授权事实，执行前必须人工确认公司授权。
- assets：alias（ERP-前缀）、product、deployment、version（脱敏版本号或 UNKNOWN）、version_ref、finance_scope、finance_scope_ref、bank_scope、bank_scope_ref、patch_review、controls。product 可选 KINGDEE_K3_CLOUD/KINGDEE_K3_WISE/KINGDEE_KIS/KINGDEE_CANGQIONG/KINGDEE_XINGHAN/KINGDEE_XINGCHEN/KINGDEE_OTHER/YONYOU/SELF_HOSTED/OTHER；deployment 可选 ON_PREMISES/HOSTED_PRIVATE/SAAS/UNKNOWN；finance_scope 与 bank_scope 可选 ENABLED/DISABLED/UNKNOWN。
- controls：每项 status 为 VERIFIED_OK/GAP/UNKNOWN/NOT_APPLICABLE，ref 为证据编号或 null；未提供的控制为 UNKNOWN。仅有状态声明不能得到 PASS；VERIFIED_OK 和 GAP 都需要实际对应证据声明。证据错误类别、资产、产品版本、来源、控制、日期或冲突不会产生 PASS。NOT_APPLICABLE 只适用于经独立 MODULE_SCOPE、BANK_SCOPE 证明确无对应支付能力的指定财务控制；不得用 N/A 掩盖缺少证据或已知 GAP。Agent 未部署也不得自报 N/A；需审查没有相关权限通道的证据后人工确认。

## 证据记录

每项 evidence 必须包含 ref（EV-前缀）、kind、asset_alias、observed_on、verified（人工核验布尔值）、source_class、product、version、baseline_ref、assertions。
- 每个 ref 唯一且不得跨资产使用。只有 AUTHORIZATION 使用 GLOBAL；其他证据绑定单一 ERP 别名。verified 不是数字签名，表示管理员已复核真实记录。source_class 为脱敏来源类型，不证明来源真实。
- assertions 是控制 ID 到审查结论的对象。例如 MFA_ADMIN: VERIFIED_OK 只可支持 MFA_ADMIN，不可自动支持 ACCESS_RESTRICTION。可在同一证据记录列多项已独立复核的断言。一般控制断言仅允许 VERIFIED_OK 或 GAP；缺失、未验证、过期、未来或相互矛盾的同一控制证据不得得到 PASS。陈旧或未经核验的附加材料不等于当前有效证据。
- 特殊断言名称和值：AUTHORIZATION 对应 SCOPE_AUTHORIZATION: APPROVED；VERSION 对应 VERSION_IDENTITY: VERIFIED_OK；OFFICIAL_ADVISORY 对应 ADVISORY_APPLICABILITY: AFFECTED/NO_MATCH_CONFIRMED；PATCH 对应 PATCH_REVIEW: REMEDIATED；MODULE_SCOPE 对应 FINANCE_SCOPE: ENABLED/DISABLED；BANK_SCOPE 对应 BANK_SCOPE: ENABLED/DISABLED。
- VERSION、PATCH、OFFICIAL_ADVISORY、AGENT_TEST_REPORT、AUTHORIZED_APP_SECURITY_REVIEW、四种供应链证据均须填写与当前资产完全相符的 product 与 version（不可为 UNKNOWN）。其它类型两者均为 null。
- DEPENDENCY_INVENTORY、ARTIFACT_VERIFICATION、DEPENDENCY_ADVISORY、BUILD_ATTESTATION 都必须填写 baseline_ref，并指向同一资产的 SUPPLY_CHAIN_SBOM_LOCK 已声明的基线证据；DEPENDENCY_INVENTORY 必须指向自身。后三项必须有有效 VERIFIED_OK 的对应基线证据才能通过。管理员需在原始记录中核对同一组件清单/依赖锁、实际制品和构建部署版本的身份一致；程序不读取或解析真实 SBOM，不验证签名、不匹配依赖漏洞，也不自动获取厂商公告。其他类型 baseline_ref 必须为 null。
- source_class：AUTHORIZATION 为 ADMIN_AUTHORIZATION_RECORD；VERSION 为 ADMIN_VERSION_REVIEW；PATCH 为 ADMIN_PATCH_REVIEW；OFFICIAL_ADVISORY/DEPENDENCY_ADVISORY 为 OFFICIAL_VENDOR_REVIEW；AGENT_TEST_REPORT/AUTHORIZED_APP_SECURITY_REVIEW 为 AUTHORIZED_REPORT_REVIEW；其余为 ADMIN_CONTROL_REVIEW。管理员在合规台账保留原始官方来源、适用范围和复核人；来源不明、真实性存疑应留 UNKNOWN。
- 证据有效期：默认30日，OFFICIAL_ADVISORY/DEPENDENCY_ADVISORY 14日，AUDIT_SUMMARY/FINANCE_RECON/ENDPOINT_MONITORING_SUMMARY 7日，BACKUP_RESTORE 90日。过期或未来均不能通过。这是审查约定，不是厂商实时状态保证。

## 补丁与控制项

patch_review 含 result：AFFECTED/REMEDIATED/NO_MATCH_CONFIRMED/UNKNOWN、advisory_ref、patch_ref。AFFECTED 和 REMEDIATED 需有对应产品/精确版本的已核验适用公告断言 AFFECTED，REMEDIATED 另需核对相同产品版本的 PATCH 修复断言；AFFECTED 如果仍有相矛盾的有效修复证据返回 UNKNOWN，否则已确认受影响未修复为 FAIL。NO_MATCH_CONFIRMED 只表示管理员在本次明确的公告评审范围未发现匹配（且不应提交修复断言），不是无漏洞。管理员需在另行合规台账注明本次公告覆盖范围、发布方、适用产品/组件/版本、复核日期、支持状态与整改证明。

| 控制组 | kind | 控制 ID |
|---|---|---|
| 部署和范围 | MODULE_SCOPE | DEPLOYMENT_BOUNDARY（另含 FINANCE_SCOPE 特殊断言） |
| 组件基线 | COMPONENT_SUMMARY | RUNTIME_BASELINE, CUSTOM_EXTENSION_SUPPORT, COMPONENT_INVENTORY, PATCH_SUPPORT |
| 安全配置 | SECURITY_CONFIG | IDENTITY_AND_SCOPE, ACCESS_RESTRICTION, MFA_ADMIN, LEAST_PRIVILEGE |
| Agent 边界 | AGENT_POLICY | AGENT_TRUST_BOUNDARY, AGENT_APPROVAL, AGENT_TOOL_SCOPE, AGENT_DATA_BOUNDARY |
| 注入回归 | AGENT_TEST_REPORT | PROMPT_INJECTION_REGRESSION（仅经授权合成数据离线回归报告） |
| 依赖清单 | DEPENDENCY_INVENTORY | SUPPLY_CHAIN_SBOM_LOCK |
| 制品验证 | ARTIFACT_VERIFICATION | SUPPLY_CHAIN_PROVENANCE |
| 组件公告 | DEPENDENCY_ADVISORY | SUPPLY_CHAIN_ADVISORY_REVIEW |
| 构建一致 | BUILD_ATTESTATION | SUPPLY_CHAIN_BUILD_MATCH |
| 应用审查 | AUTHORIZED_APP_SECURITY_REVIEW | APPLICATION_DATA_HANDLING |
| API 角色 | ACCESS_ROLE_REVIEW | API_AUTHORIZATION |
| 密钥保护 | CREDENTIAL_CONTROL_REVIEW | SECRETS_AND_ENCRYPTION |
| 安全监测 | ENDPOINT_MONITORING_SUMMARY | MALICIOUS_ACTIVITY_RESPONSE |
| 变更完整性 | CHANGE_CONTROL_REVIEW | CHANGE_INTEGRITY |
| 日志覆盖 | AUDIT_SUMMARY | AUDIT_COVERAGE, SUSPECTED_ANOMALY（审计覆盖不足时，未见异常不得通过） |
| 恢复能力 | BACKUP_RESTORE | BACKUP_RECOVERY |
| 财务配置 | FINANCE_CONFIG | FINANCE_DUAL_APPROVAL, PAYEE_WHITELIST, PAYMENT_LIMIT, BANK_INDEPENDENT_APPROVAL |
| 财务对账 | FINANCE_RECON | FINANCE_RECONCILIATION |
| 补丁审查 | VERSION + OFFICIAL_ADVISORY + PATCH（按需） | PATCH_REVIEW（独立计算，不放在 controls） |

## 输出

overall_gate：PASS（0）、NEEDS_EVIDENCE（1）、HISTORICAL_ONLY（1）、NO-GO（2）、BLOCKED（3）。当前 PASS 仅表示输入范围内人工证据达到要求，不保证无漏洞。历史 FAIL/UNKNOWN 不降级隐藏；assessment_gate 表示内部控制审查结论。production_authorization 始终 false，review_mode 为输入模式。
每项 findings 含 asset_alias、control、status（PASS/FAIL/UNKNOWN/NOT_APPLICABLE）、severity（当前结论等级，UNKNOWN 为 undetermined）、potential_severity（潜在影响）、confidence（人工证据声明/证据不足）、固定 reason、recommendation 和 evidence_refs。原始证据内容不会输出。
evidence_coverage 是**证据支持的控制项覆盖率**，不是漏洞检测率、攻击面或全部资产覆盖率。applicable_control_total=PASS+FAIL+UNKNOWN；supported=PASS+FAIL；unknown=UNKNOWN；not_applicable 独立统计；percent=100×supported/applicable_control_total（无适用项为 null）；asset_count 是输入资产数。覆盖率 100% 也可以有 FAIL，且不意味着全面安全。
