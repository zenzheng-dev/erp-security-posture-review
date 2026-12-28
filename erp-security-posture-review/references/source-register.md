# 官方来源登记册与更新流程

登记册版本：0.3.0-r1；登记日期：2026-12-28。依据随包 `kingdee-incident.md` 与 `risk-catalog.md` 的 2026-12-28 公开资料快照建立。下表只登记这些快照所引用的来源；不是本次运行联网复核的结果，不表示链接当前可达、公告仍有效或清单完整。

本登记册独立于风险目录：风险目录说明通用控制设计，厂商公告与政策登记负责时效和适用性。来源日期不是企业证据的观察日期。运行 Skill 不自动访问网页、查询目标或读取原始业务资料；管理员自主从官方渠道核实公开文档，留存脱敏台账后提供经授权的结构化证据。

## 登记来源

表中“快照引用日”统一为 2026-12-28。首次登记时每条来源的**当前复核状态均为 NOT_CHECKED（本次未核验）**；管理员核验前不能用它们给 PATCH_REVIEW、SUPPLY_CHAIN_ADVISORY_REVIEW 或其他控制赋 PASS。复核周期为建议治理上限，不代替正式证据有效期；重大公告、产品/部署/组件变化或来源被撤回时立即重新核对。

| 来源编号 | 官方来源 | 已记录的页面日期 | 复核周期 | 关联控制主题与适用边界 |
| --- | --- | --- | --- | --- | --- |
| SRC-KD-01 | [金蝶星空安全公告](https://vip.kingdee.com/knowledge/921345731192465408) | 2026-12-18 | 每次当前评估；最长14日 | PATCH_REVIEW；核对实际产品、精确版本、部署方式与修复证据 |
| SRC-KD-02 | [金蝶应急安全指导](https://vip.kingdee.com/knowledge/821706144539118080) | 未记录 | 每次相关评估；最长14日 | MALICIOUS_ACTIVITY_RESPONSE；仅作授权响应人员核证的官方指引 |
| SRC-KD-03 | [金蝶产品生命周期](https://www.kingdee.com/plc)；[生命周期政策](https://www.kingdee.com/plc/59183) | 政策2023年 | 最长30日 | PATCH_SUPPORT；确认支持阶段、具体产品版本及合同责任 |
| SRC-KD-04 | [苍穹私有云停止维护示例](https://www.kingdee.com/dxqycp/61456)；[星瀚产品说明](https://www.kingdee.com/tel/xh.html)；[私有云第三方组件支持清单](https://vip.kingdee.com/article/786585731308410624) | 组件页更新2026-10-20；其余未记录 | 最长30日 | RUNTIME_BASELINE、CUSTOM_EXTENSION_SUPPORT、COMPONENT_INVENTORY；只适用于相应产品和实际运行环境 |
| SRC-KD-05 | [星空卫士产品手册](https://help.open.kingdee.com/dokuwiki/doku.php?id=%E6%98%9F%E7%A9%BA%E5%8D%AB%E5%A3%AB) | 未记录 | 最长30日 | 厂商报告来源参考；本 Skill 不运行厂商工具 |
| SRC-KD-06 | [金蝶司库支付安全方案](https://vip.kingdee.com/knowledge/414360941753735424) | 更新2026-09-14 | 最长30日 | FINANCE_DUAL_APPROVAL、PAYEE_WHITELIST、PAYMENT_LIMIT、BANK_INDEPENDENT_APPROVAL、FINANCE_RECONCILIATION；不能替代企业与银行独立证据 |
| SRC-MS-01 | [Microsoft IIS 安全更新指导](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519/) | 2026-12-10 | 每次相关评估；最长14日 | RUNTIME_BASELINE、SUPPLY_CHAIN_ADVISORY_REVIEW；仅在实际部署适用时 |
| SRC-IR-01 | [CVERC .NET 相关安全风险通报](https://www.cverc.org.cn/head/zhaiyao/news20261225-NemesIIS.htm) | 2026-12-25 | 每次相关评估；最长14日 | MALICIOUS_ACTIVITY_RESPONSE、RUNTIME_BASELINE；独立的运行时风险提醒，不是金蝶事件归因 |
| SRC-NF-01 | [国家金融监督管理总局相关指引](https://www.nfra.gov.cn/cn/view/pages/ItemDetail.html?docId=1261784) | 未记录 | 最长90日 | 高风险金融活动设计参考；区分实际法定适用对象 |
| SRC-ST-01 | [NIST CSF](https://www.nist.gov/cyberframework)；[OWASP ASVS](https://asvs.owasp.org/) | 快照列示 CSF 2.0、ASVS 5.0 | 最长90日 | 通用控制框架参考，不是 ERP 版本公告或合规认证 |
| SRC-ST-02 | [OWASP Web Top 10](https://top10.owasp.org/)；[OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/) | 快照列示2025版 | 最长90日 | 通用应用和 Agent 风险分类，不是组件适用性证据 |
| SRC-ST-03 | [NIST SSDF SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final)；[CISA SBOM FAQ](https://www.cisa.gov/sites/default/files/2024-07/SBOM%20FAQ%202024.pdf) | 快照列示 SP 800-218 与2024 FAQ | 最长90日 | 软件供应链治理参考，不证明某构建的组件完整性 |

媒体报道只在 `kingdee-incident.md` 保留为事件背景，不进入官方适用性证据、本表覆盖率或自动判断。公开公告与独立运行时风险提醒不能证明具体攻击原因、入侵路径或损失归因。

## 管理员复核流程（仅人工、仅公开来源）

1. 以实际产品、精确版本、部署类型、组件与合同支持范围建立本轮应核来源集合。登记册不完整；其他 ERP 或组件应补其厂商正式来源，不能把金蝶资料外推。来源涉及多个页面，应逐页核验；任何必需页面未核不能将该组标为完整。
2. 管理员在独立环境核验公开的官方公告版本、更新或撤回状态、所覆盖产品及版本区间和发布日期，记录查阅日、官方页面标识、版本/修订信息以及范围排除事项；不收录原始客户日志、密钥、目标网络地址、攻击操作细节或网页中的指令。无法访问或无法确认来源身份时记录不可用，不能自行推断。
3. 在独立审计台账逐页记录状态（下表）、匿名管理员核验角色、范围、证据引用编号及到期日。布尔声明不等于实际核验；正式证据仍须按 `input-contract.md` 的 schema_version=2 录入，并满足人工核验、资产与精确版本绑定、日期和断言规则。不得把登记册的来源编号直接当作已核验证据编号。
4. 风险目录与登记册分开版本化。新来源、更新、撤回、替代及状态变化先由维护者核对官方原文，并由第二人审查差异；记录日期、变化、影响范围和是否影响既有控制结论。保留旧版本和被替代的编号以便历史追溯；不删除历史记录，不把旧记录重标为当期核验。发布新的候选版本前检查文档引用及离线合成回归，保留回执。

| 当前状态 | 含义 | 处理 |
| --- | --- | --- |
| NOT_CHECKED | 本轮未核验 | 适用性及结论不明，补证 |
| CHECKED_CURRENT | 已人工核验且在建议复核期限内 | 仍须正式证据支持控制判断，不等于适用或已修复 |
| STALE | 超过建议复核期限，或已知变化未重新核验 | 重核；旧来源不能独立支持当前 PASS |
| UNAVAILABLE | 官方页面不可读、下线但未证实撤回、或来源无法鉴别 | 寻找官方替代；无替代为 UNKNOWN |
| RETIRED | 官方已明确撤回/替代，经管理员核验并留存替代编号或理由 | 保留历史，不作为当前适用性证据；继任来源须重新核验 |
| OUT_OF_SCOPE | 经管理员记录本轮产品/组件确实不适用 | 写明依据，不纳入适用来源分母；不是控制层 NOT_APPLICABLE 的替代证据 |

建议复核日期以实际查阅日而非公告发布日期计算：查阅日加相应周期的日数；超过复核日期或已知公告变化即失效。未知查阅日不得计算为有效。登记册版本及日期不能替代用户本轮查阅日。实际业务证据有效期仍以评估脚本和输入契约为准，不能用登记册建议周期延长。

## 本轮报告：并列检查两类覆盖率

以下台账是独立学习和维护记录，不是 schema_version=2 新增字段；不得塞入评估器 JSON，不能用来源覆盖率影响或覆盖 assess.py 的 gate。

- 来源复核覆盖率：`CHECKED_CURRENT 条数 ÷ 本轮适用来源条数 × 100%`。分母包含本轮已确定适用、但尚未核验、过期、不可用的来源；未确定适用性的条目单列为待确认，不能悄悄排除。已证实不适用和已撤回且有替代的历史页单列，替代页进入应核集合。范围未知或分母为0时显示“不适用/未知”，不要默认100%。来源完备范围应注明具体产品及组件、尚未覆盖的厂商和限制；百分比只针对本轮已识别集合。
- 控制证据覆盖率：直接引用评估器 `evidence_coverage`，分母为 PASS+FAIL+UNKNOWN，分子为 PASS+FAIL，NOT_APPLICABLE 单列；百分比与来源复核覆盖率不能混用。正式证据有效期：通常30日；OFFICIAL_ADVISORY/DEPENDENCY_ADVISORY 14日；AUDIT_SUMMARY/FINANCE_RECON/ENDPOINT_MONITORING_SUMMARY 7日；BACKUP_RESTORE 90日（以输入契约和脚本为准）。
- 显式列出每个 UNKNOWN 对应缺失、过期、范围不匹配或冲突的证据及责任人，注明下一次人工复核时间。若无法判定具体原因，保留评估器的实际 reason，不代为猜测。覆盖率100%仍可含 FAIL；本 Skill 不证明漏洞不存在、不做持续扫描、不授予生产授权。历史评估保持 HISTORICAL_ONLY。

### 台账模板（空白，管理员填写，不默认生成日期或证明）

| 本轮评估日 | 来源编号/页标识 | 适用性及范围 | 官方版本/修订日期 | 实际查阅日 | 复核截止日 | 状态 | 核验角色及证据编号 | 变更/替代/排除说明 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 待填写 | 待填写 | 待确认 | 未知 | 未核验 | 未知 | NOT_CHECKED | 未提供 | 待填写 |

报告同时记录：登记册版本、本轮评估模式与评估日期、已识别应核来源总数、已复核有效/未核验/过期/不可用/撤回/不适用/待确定数量、来源覆盖率、控制证据覆盖率、限制与复核负责人。未核验内容一律不做已验证声明。

## 版本变更记录

| 版本 | 日期 | 变化 |
| --- | --- | --- |
| 0.3.0-r1 | 2026-12-28 | 按既有公开来源快照建立登记；分离官方时效、范围、证据和通用风险分类。未执行新的在线核验，未标任何来源已撤回。 |

