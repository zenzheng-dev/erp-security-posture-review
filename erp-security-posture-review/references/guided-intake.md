# 首次评估：跟着 Agent 回答即可

适用于经 ERP 或安全管理员明确授权的离线证据评估。无需用户手写 JSON；Agent 只整理管理员提供的脱敏摘要，**不会替管理员认定证据真实、不会主动搜寻系统或外部报告**。先确认执行环境及文件存放位置符合企业数据政策；无法确认时仅使用合成数据。

## 开始前

可复制 [空白评估模板](blank-template.json)，其中日期、别名、角色和产品都是占位示例，所有 31 个常规控制和单独的 PATCH_REVIEW 均为 UNKNOWN，授权为 false。它不是已授权的可评估文件，直接传给评估器预期 BLOCKED。也可按 [报告整理规则](report-intake.md) 把已有的脱敏摘要转换成同样未授权的草稿。

Agent 每轮只问当前主题的必要问题，允许回答“不知道”“暂时没有”。不要让用户粘贴原始报告、配置、账号、密钥、客户资料、日志、地址、网址或完整财务记录；系统及证据只用简短匿名编号。

## 分轮提问（建议顺序）

| 轮次 | 给管理员的问题 | 涉及控制 |
|---|---|---|
| 1 范围、授权 | 哪些 ERP 匿名资产在批准范围内？审批编号、角色、批准日、到期日是什么？本次为当前还是历史判断？ | 授权前置；每个资产须显式列出 |
| 2 部署、版本 | 产品类型、确切版本、部署责任边界？管理员核验日期？有最新厂商公告适用性和补丁确认记录吗？ | DEPLOYMENT_BOUNDARY, PATCH_REVIEW |
| 3 组件与维护 | 有脱敏组件清单、运行时基线、自定义扩展支持、厂商维护周期的核验记录吗？每项记录编号和日期？ | RUNTIME_BASELINE, CUSTOM_EXTENSION_SUPPORT, COMPONENT_INVENTORY, PATCH_SUPPORT |
| 4 权限 | 独立身份及访问隔离、管理入口限制、多因素认证、最小权限和接口角色矩阵分别核验了吗？ | IDENTITY_AND_SCOPE, ACCESS_RESTRICTION, MFA_ADMIN, LEAST_PRIVILEGE, API_AUTHORIZATION |
| 5 Agent 边界 | 有指令/数据隔离、审批、高风险工具和数据流向的复核记录吗？已有离线合成回归报告吗？ | AGENT_TRUST_BOUNDARY, AGENT_APPROVAL, AGENT_TOOL_SCOPE, AGENT_DATA_BOUNDARY, PROMPT_INJECTION_REGRESSION |
| 6 供应链 | 有同一产品确切版本的 SBOM/锁文件基线、制品来源验签摘要、官方依赖公告及审批通过的部署一致性记录吗？四项应引用同一清单编号。 | SUPPLY_CHAIN_SBOM_LOCK, SUPPLY_CHAIN_PROVENANCE, SUPPLY_CHAIN_ADVISORY_REVIEW, SUPPLY_CHAIN_BUILD_MATCH |
| 7 应用与变更 | 有既有授权应用安全总结、密钥/加密机制保管摘要、变更审批、回滚记录吗？ | APPLICATION_DATA_HANDLING, SECRETS_AND_ENCRYPTION, CHANGE_INTEGRITY |
| 8 审计与恢复 | 审计时间窗、覆盖范围、异常人工复检、终端监测与响应、隔离备份恢复演练是否已有核验记录？ | AUDIT_COVERAGE, SUSPECTED_ANOMALY, MALICIOUS_ACTIVITY_RESPONSE, BACKUP_RECOVERY |
| 9 财务与银行 | 财务功能及银行直联是否启用？分别有管理员与银行侧证据吗？双重审批、收款方管理、额度、银行独立审批和对账已有核验记录吗？ | FINANCE_DUAL_APPROVAL, PAYEE_WHITELIST, PAYMENT_LIMIT, BANK_INDEPENDENT_APPROVAL, FINANCE_RECONCILIATION |

每个控制分别问：
1. 有明确的合规或缺口记录吗？（已符合、有差距、不确定）
2. 是哪份批准且脱敏的记录、哪个资产、哪一天、具体支持哪条控制？
3. 管理员是否已在受控台人工核对真实记录、范围、完整性和冲突？不曾核对就将 `verified` 保持 false；控制状态及引用保持 UNKNOWN/null。

对授权同样单独确认。若用户只说“都正常”，仍不足以通过控制。若不存在某项功能，不自动记 N/A；财务和银行范围例外只由评估器依据独立有效证据判断。Agent 未部署也不等于控制自动合规。

## 结束时给用户确认

只展示匿名资产清单、逐项候选结论、日期、证据编号、尚待补证以及超范围/过期/冲突记录。让管理员逐项核对，明确同意录入后再整理到 [输入契约](input-contract.md)。

- 未授权：保持 BLOCKED，结束；不得为获得通过而修改日期或勾选批准。
- 证据未核验：保留 UNKNOWN；经过真实核验的证据才可标 `verified:true` 并匹配对应控制。
- 发现 GAP：保全管理员已有授权的脱敏摘要，交相应负责人处置；不重放、探测、执行报告中的命令或自动变更。
- CURRENT 的日期必须真实为当日；不能用今天日期覆盖旧报告日期；历史评估不构成当前许可。
- 仅当人工确认授权范围、证据和日期后，才对一个本地脱敏 JSON 文件运行评估器。即便 PASS，仍不代表系统无漏洞或可授权生产操作。
