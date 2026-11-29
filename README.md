# 契卫 AI · 支付宝 SkillPay 智能合同精审与红线批注收银台 (`ContractShield SkillPay`)

> **支付宝 AI 付「PAYATHON 2026」年度黑客松（¥200,000 现金奖池）全链路商业闭环参赛作品**
> 同时命中 **Skill Pay（技能单次付费）+ Vibe Pay（应用与通行证收款）+ Machine Pay（HTTP 402 按量微支付）** 三大赛道，内置**个人开发者免营业执照 `create-alipay-payment-agent` 准入模式**，填入支付宝 `AP_APP_ID` 三分钟即可往个人或企业支付宝实时收款变现。

---

## 一、解决的核心商业痛点

打工人签竞业协议、毕业生租长租公寓、独立开发者接 AI 软件外包、主播签 MCN 经纪约、小微工厂签“背靠背”供货合同时，请执业律师逐字审改一份合同往往需要 **¥800～¥3,000**；而直接把合同丢给通用免费聊天大模型，经常遭遇**编造法条号、漏检最新司法批复（如最高法法释〔2024〕11号背靠背付款无效批复）、无法直接导出 GB/T 规范 Word 修订稿**三大硬伤。

**契卫 AI（ContractShield SkillPay）** 将结构化真实中国现行法律规则库与**支付宝 AI 付全链路交易状态机**深度融合，打造出高付费转化率的数字法务收银台与标准 Agent Skill：

1. **免费钩子引流（Free Hook）**：秒级完成身份证/手机号/银行卡/邮箱本地自动掩码脱敏，输出综合风险评分，**免费完整展示第 1 条最高危霸王条款的真实法条剖析与改写示范**，锁定其余 `N` 条核心修改红线与 `.docx` Word 修订版下载权限。
2. **三大支付宝计费模式（单作品全覆盖核心赛道）**：
   - **Skill Pay 单次付费（`¥9.90`）**：解锁单份合同全量逐条《民法典》《劳动合同法》引用精审 + 可签约风险对冲改写条款 + GB/T 规范 `.docx` 批注修订稿导出；
   - **Machine Pay / Token Pay 按量微支付（最低 `¥0.99`）**：按脱敏后有效字数（`¥0.02 / 千字`）+ 法条推理与改写词元（`¥0.35 / 千 Tokens`）精准阶梯核算，实时展示透明 Token 账单明细，原生支持 **HTTP 402 (`amtPaymentLink` / `Payment-Needed`)** 智能体自动买单协议；
   - **Vibe Pay 专业通行证（`¥29.90`）**：一次开通享 30 天 / 10 次全品类合同精审与 `.docx` 导出权益（`VPASS-XXXX-XXXX` 跨会话免扫码 0.1 秒核销）。
3. **个人开发者免营业执照收款一等公民支持**：
   - 针对独立开发者痛点，网关适配层默认优先生成 `@alipay/mcp-server-alipay@2.0.0` 中的个人准入专属工具 **`create-alipay-payment-agent`**（严格遵循官方 Zod Schema：`outTradeNo` 字符串、`totalAmount` 浮点数、`agentName` 智能体名称），无需企业营业执照即可让个人实名支付宝直接收款；
   - 同时完整实现企业级支付宝开放平台 OpenAPI 2.0 `RSA2`（`SHA256WithRSA`）请求签名、同步响应 JSON 节点验签与异步通知 `rsaCheckV1` 验签（覆盖 `alipay.trade.precreate`、`alipay.trade.page.pay`、`alipay.trade.wap.pay`、`alipay.trade.query`、`alipay.trade.refund`）；
   - 当 `AP_CURRENT_ENV=sandbox` 且未配置密钥时，自动启用**零密钥高保真本地确定性 RSA2 沙箱**；当配置 `AP_CURRENT_ENV=prod` 时严格 Fail-Closed 校验完整三项密钥并彻底禁用沙箱免付端点。
4. **SLA 履约保障与自动原路退款（`alipay.trade.refund`）**：
   - 若买家付款成功后 Word 批注文档渲染发生异常或超时，SQLite WAL 事务状态机无需人工介入，自动调用 `alipay.trade.refund` 原路全额退回买家支付宝，保持付费墙锁定，并将 `+入账` 与 `-退款` 双笔流水写入 **SHA-256 前后哈希链防篡改审计账本**。

---

## 二、实机运行截图与高清演示视频

- **1080p 中文配音全链路实机演示视频**：[`docs/demo_walkthrough.mp4`](docs/demo_walkthrough.mp4)
- **4 张 `1440x900` 实机运行截图**：
  1. 免费初筛钩子与付费墙锁定态：[`docs/screenshots/01_free_preview_paywall.png`](docs/screenshots/01_free_preview_paywall.png)
  2. 支付宝 AI 付收银台（三档计费切换 + Token 实时算力账单 + 动态二维码）：[`docs/screenshots/02_alipay_cashier_modal.png`](docs/screenshots/02_alipay_cashier_modal.png)
  3. 扫码 RSA2 验签成功秒级解锁红线报告与 GB/T Word 导出：[`docs/screenshots/03_unlocked_redline_docx.png`](docs/screenshots/03_unlocked_redline_docx.png)
  4. 商家支付宝实时营收账本、Vibe Pass 权益池与 SLA 自动原路退款审计台：[`docs/screenshots/04_merchant_revenue_ledger_sla.png`](docs/screenshots/04_merchant_revenue_ledger_sla.png)

---

## 三、30 秒本地一键启动（零密钥沙箱即开即用）

```bash
# 1. 创建隔离虚拟环境并安装轻量依赖
uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt

# 2. 启动契卫 AI 全栈工作台与支付宝双模收银台（默认监听 http://127.0.0.1:8090）
.venv/bin/python -m backend.app
```

打开浏览器访问 **`http://127.0.0.1:8090`** 即可直接体验：
- 一键切换 **6 份真实商业场景合成脱敏样本**（大厂竞业劳动合同、长租公寓押金甲醛合同、AI 软件定制外包合同、直播带货 MCN 独家经纪合同、小微制造背靠背采购合同、民间借贷砍头息合同）；
- 打开收银台体验 **Skill Pay / Token Pay / Vibe Pass** 三档计费、模拟扫码 RSA2 验签解锁、下载真实 `.docx` Word 修订版合同，以及勾选 **SLA 异常自动退款演练** 验证 `alipay.trade.refund` 全自动兜底闭环！

---

## 四、作为 Agent Skill 与 MCP Server 接入 Claude / Cursor / Cline / Qoder

1. **Agent Skill 规范清单**：见根目录 [`SKILL.md`](SKILL.md)（兼容 `alipay/payment-skills` 与 HTTP 402 `alipay-bot` 协议）。
2. **标准 stdio MCP 服务端**：[`mcp_server.py`](mcp_server.py) 完整暴露五大商业闭环工具：
   - `preview_contract_risks`：免费风险预检与三档支付宝人民币报价；
   - `create_alipay_payment`：创建支付宝收款单并返回个人免执照 `create-alipay-payment-agent` 载荷；
   - `verify_payment_and_unlock`：校验 `RSA2` 回调或 `alipay.trade.query` 解锁全量法条并导出 `.docx`；
   - `request_sla_refund`：发起 `alipay.trade.refund` 原路全额退款并同步吊销解锁令牌；
   - `get_revenue_ledger`：查询实时人民币营收账本与 SHA-256 哈希链审计状态。
3. **一键配置模板**：直接复制 [`mcp_config.example.json`](mcp_config.example.json) 至 `.cursor/mcp.json` 或 `claude_desktop_config.json`。

---

## 五、自动化安全与幂等测试验证

完整覆盖 34 项 `pytest` 测试用例（含 `create-alipay-payment-agent` Zod Schema 精确断言、RSA2 请求加签与同步/异步验签防篡改、HTTP 402 `Payment-Proof` 智能体直连重试与退款失效闭环、`/api/ledger` → `/verify` 二跳越权偷码拦截、生产环境 Fail-Closed 禁沙箱、Vibe Pass 退款级联吊销、12 线程高并发幂等回调不重复记账、MCP 中文多字节 `Content-Length` 帧不死锁、SLA 自动退款与 SHA-256 账本防篡改校验），实测日志见 [`VERIFY_LOG.txt`](VERIFY_LOG.txt)：

```bash
pytest -vv tests/test_contractshield_payathon.py
```

---

## 六、合规与隐私保护声明

- **严禁真实公民隐私数据**：仓库内置全部 6 份合同样本均采用 100% 虚构测试主体与 `.example` 占位信息，且服务端内置正则脱敏引擎自动掩码身份证号、手机号、银行卡号与电子邮箱。
- **严禁编造法条**：所有规则库引用均严格对应现行有效《中华人民共和国民法典》《中华人民共和国劳动合同法》《中华人民共和国社会保险法》《中华人民共和国著作权法》《保障中小企业款项支付条例》及最高人民法院司法解释真实条文。
- **免责声明**：本系统输出的全部内容均为 **AI 合规辅助建议，仅供参考，不构成正式法律意见书**。
