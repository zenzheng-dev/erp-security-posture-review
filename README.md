# ERP 安全态势体检（v0.3.0）

面向具有明确管理员授权的自有 ERP，基于经过人工核验的脱敏证据，离线审查安全控制的落实情况。v0.2 将原 20 项控制扩展至 32 项，覆盖系统与组件生命周期、访问控制、Agent 信任边界、提示词注入防护、软件供应链、审计和备份，以及独立财务与银行侧控制。

这是一项**安全态势审查与整改辅助工具**，不是漏洞扫描器或入侵检测系统。工具不主动访问或探测任何目标，也不会自动发现或确认真实漏洞。

## v0.3 的四项优化

- [引导式录入](erp-security-posture-review/references/guided-intake.md)：分组提问，减少手写 JSON，未确认内容留为未知。
- [已有报告导入](erp-security-posture-review/references/report-intake.md)：只处理管理员明确授权、脱敏并人工核验的摘要。
- [整改工作流](erp-security-posture-review/references/remediation-workflow.md)：区分发现与缺证，列责任、整改证明和复验条件。
- [官方来源登记](erp-security-posture-review/references/source-register.md)：记录来源、适用范围、核验时效及维护边界。

v0.3 不增加主动扫描能力，保留 schema v2 与 32 项证据判断规则。

## 三条证据路径

1. **管理员授权的本地清单和证据**：整理脱敏资产别名、产品版本、补丁、组件、配置及相关控制核查结果。
2. **已有的官方或经授权安全报告**：由管理员审阅已有漏洞扫描、软件成分分析（SCA）及软件物料清单（SBOM），将核验后的范围、时间、发现和控制证据整理为输入契约要求的结构。不得自动运行扫描、取回报告或连接 ERP。
3. **缺失证据的人工补充**：根据报告中的未知项，请责任人按授权补充官方公告、配置核验、历史整改记录或当前验证证明；历史证据不能替代当前验证。

三条路径可以组合使用。旧版 schema v1 不兼容，必须按新版输入契约重新整理并核验。证据覆盖率衡量支持的控制项比例，不代表漏洞扫描覆盖率，也不代表没有风险。未覆盖、过期、来源不明或未经人工核实的内容不能判定为安全。风险分类和检查建议见 [风险目录](erp-security-posture-review/references/risk-catalog.md)，字段要求见 [输入契约](erp-security-posture-review/references/input-contract.md)。

## 快速试用

Python 3.11+，仅标准库。从仓库根目录进入技能目录：

```sh
cd erp-security-posture-review
python -I -B scripts/test_assess.py
python -I -B scripts/test_draft_intake.py
python -I -B scripts/test_remediation_plan.py
python -I -B scripts/assess.py references/example-input.json
```

Linux/macOS 可用 `python3` 替代 `python`。合成示例仅演示 schema v2 历史输入格式，预期返回 HISTORICAL_ONLY（退出码 1），不代表任何真实企业。先按照输入契约准备一个经过管理员批准、脱敏且人工核验的 JSON 文件，再执行：

```sh
python -I -B scripts/assess.py path/to/approved-sanitized.json
```

[金蝶事件与官方来源参考](erp-security-posture-review/references/kingdee-incident.md) 是研究资料快照，不是实时漏洞库。使用当前厂商公告并记录证据日期和适用范围；工具不联网更新、拉取或自动匹配漏洞。证据时效规则见输入契约。不要提交真实资产地址、账户凭据、原始日志、客户资料、交易明细或攻击样本。先确认实际运行环境、数据驻留位置与授权一致；若不能确认，仅使用合成数据。

首次录入时使用 `references/blank-template.json` 和引导式访谈。对明确授权读取、已经脱敏且符合报告摘要格式的文件，可以生成未授权的待审核草稿（仍需管理员人工核实和确认）：

```sh
python -I -B scripts/draft_intake.py path/to/approved-summary.json
```

在评估许可和证据均经人工核对后，用同一输入生成整改行动清单：

```sh
python -I -B scripts/remediation_plan.py path/to/approved-sanitized.json
```

技能入口：[SKILL.md](erp-security-posture-review/SKILL.md)。

## 如何理解结果

- **PASS（退出码 0）**：本次审查中符合要求的控制证据经人工核验；不证明 ERP 整体安全、没有遗漏漏洞或从未遭到入侵。
- **HISTORICAL_ONLY（1）**：历史证据在历史日期的范围内已满足规则，绝不能作为当前安全或上线许可。
- **NEEDS_EVIDENCE（1）**：存在缺失、过期、范围不符、冲突或未经核验的证据；不得作为绿灯。
- **NO-GO（2）**：证据显示控制不符合；由管理员或安全团队评估整改，工具不自动处置。
- **BLOCKED（3）**：授权或输入结构不满足要求，停止评估，不回显敏感原文。

来源真实性、版本及补丁适用性、报告覆盖范围均需由管理员独立核实；证据必须绑定具体控制、来源与授权范围。缺失报告不能代替已验证控制，历史整改也不能代替当前核验。本工具不执行主动漏洞扫描，不判断真实漏洞是否存在，不代替厂商安全服务、事件响应或第三方合规审计。

本项目采用 [MIT 许可证](LICENSE)。

作者：[zenzheng-dev](https://github.com/zenzheng-dev)。
