---
name: contractshield-alipay-skillpay
description: 契卫 AI（ContractShield SkillPay）— 基于支付宝 AI 付（Skill Pay / Vibe Pay / Machine Pay HTTP 402）的智能合同合规精审、法条对冲改写与 Word 红线修订收银台技能。当用户或智能体需要审查劳动合同、房屋租赁合同、AI/软件外包合同、直播 MCN 经纪合同、小微企业采购合同或民间借贷合同，并完成支付宝扫码/网页/HTTP 402 自动付款解锁、导出 GB/T 修订版 .docx 或触发 SLA 自动退款时使用。
metadata:
  version: "1.0.0"
  event: "Alipay AI Pay PAYATHON 2026"
  tracks: ["Skill Pay", "Vibe Pay", "Machine Pay (HTTP 402)", "Agent Pay"]
  mcp_server: "mcp_server.py"
  alipay_mcp_companion: "@alipay/mcp-server-alipay@2.0.0"
  alipay_payment_skills_companion: "alipay/payment-skills (alipay-bot HTTP 402)"
  personal_developer_default_tool: "create-alipay-payment-agent"
  license: "MIT"
---

# 契卫 AI · 支付宝 SkillPay 智能合同精审与红线批注技能

## 1. 商业闭环定位

本技能实现「**免费钩子初筛 → 支付宝三档计费下单 → RSA2 验签/主动查单秒级解锁 → 异常自动原路退款（SLA）**」全链路商业闭环，个人开发者无需企业营业执照即可通过个人实名支付宝直接收款变现：

1. **免费引流层（Free Hook）**：自动执行 PII 隐私脱敏（掩码身份证号、手机号、银行卡号、邮箱），基于《中华人民共和国民法典》《中华人民共和国劳动合同法》《保障中小企业款项支付条例》（2025修订）等真实有效法条完成全量初筛，**免费展示综合风险分与第 1 条最高危条款完整法条剖析**，锁定剩余 `N` 条核心修改红线与 `.docx` 合同下载权限。
2. **三大支付宝原生变现模式**：
   - **`skill_pay`（Skill Pay 技能单次付费）**：`¥9.90` 解锁单份合同全量法条精审 + 可签约风险对冲改写条款 + GB/T `.docx` 红线修订稿导出；
   - **`token_pay`（Machine Pay / Token Pay 按量微支付）**：按合同字数（`¥0.02 / 千字`）+ 法条推理词元（`¥0.35 / 千 Tokens`）精准阶梯核算，最低 `¥0.99`，原生兼容 **HTTP 402 (`amtPaymentLink` / `Payment-Needed`)** 智能体自动买单协议；
   - **`vibe_pass`（Vibe Pay 专业通行证）**：`¥29.90` 开通 30 天 / 10 次全量精审与 `.docx` 导出权益卡，支持跨会话秒级核销（全额退款时自动级联吊销该卡核销过的所有合同）。
3. **个人开发者免营业执照收款优先**：
   - 默认优先生成支付宝官方 `@alipay/mcp-server-alipay@2.0.0` 中的个人准入工具 **`create-alipay-payment-agent`**（严格遵循官方 Zod Schema：`outTradeNo` 字符串、`totalAmount` JSON 数值型浮点数、`agentName` 智能体名称），配合 `query-alipay-payment`、`refund-alipay-payment`、`query-alipay-refund` 让个人开发者零营业执照实时收款进个人支付宝；
   - 同时完整内置企业级开放平台 OpenAPI 2.0 `RSA2`（`SHA256WithRSA`）网关（`alipay.trade.precreate` / `alipay.trade.page.pay` / `alipay.trade.wap.pay` / `alipay.trade.query` / `alipay.trade.refund`，含同步响应 JSON 节点签名校验）与**零密钥确定性本地 RSA2 沙箱**（`AP_CURRENT_ENV=prod` 时严格 Fail-Closed 拒绝空密钥启动并禁用沙箱免付端点）。

## 2. 标准 Agent 执行工作流

智能体在 Claude Code、Cursor、Cline、Qoder 或 OpenClaw 中调用本技能时，严格遵循以下 5 步状态机：

| 步骤 | 调用工具 (`contractshield-skillpay`) | 协同支付宝官方组件 | 关键输出与门禁 |
|---|---|---|---|
| **Step 1：免费风险预检** | `preview_contract_risks` | — | 返回 `audit_id`、风险分、第1条免费高危条款、锁定条款数 `counts.locked` 及三档精确人民币报价；自动附带合规免责声明。 |
| **Step 2：创建支付宝订单** | `create_alipay_payment` | `@alipay/mcp-server-alipay` → `create-alipay-payment-agent` | 返回唯一 `out_trade_no`、收款二维码与支付链接 `pay_url`。严禁未确认档位擅自扣款。 |
| **Step 3：HTTP 402 自动买单（可选）** | 请求 `/api/audits/{audit_id}/full` 或 `/export.docx` | `alipay-payment-skill` → `alipay-bot 402-buyer-pay` | 未付费请求自动返回标准 `HTTP 402 Payment Required`（含响应头 `amtPaymentLink`、`Payment-Needed` 与 JSON 挑战载荷）。 |
| **Step 4：验签解锁与导出交付** | `verify_payment_and_unlock` | `query-alipay-payment` / `notify_url` RSA2 验签 | 仅当 `TRADE_SUCCESS` 且实付金额分毫不差时下发 `unlock_token`，解锁全部 `all_findings` 并生成非空 `.docx` 修订稿。 |
| **Step 5：SLA 异常自动原路退款** | `request_sla_refund` | `refund-alipay-payment` / `alipay.trade.refund` | 若文档生成异常超时或买方凭 `unlock_token` 主张 SLA 退费，原路全额退回支付宝，级联吊销解锁令牌与通行证下所有核销合同，并写入 SHA-256 哈希链账本。 |

## 3. 安全与合规红线

- **严禁编造法条**：所有风险引用均限定于《民法典》《劳动合同法》《社会保险法》《著作权法》《个人信息保护法》《保障中小企业款项支付条例》（2025修订）及最高法司法解释真实条文号。
- **严禁越权放行**：公共查询端点绝不暴露 `unlock_token`、`all_findings` 或明文 `VPASS` 码；未持有效 `unlock_token` 访问他人已解锁合同强制返回 `403 Forbidden`，未付费访问返回 `402 Payment Required`。
- **幂等防重放**：同一 `out_trade_no` 并发或重复回调只记账一次、只发一次通行证额度。
- **显著免责提示**：所有输出均须保留声明：「AI 合规辅助建议，仅供参考，不构成正式法律意见书」。
