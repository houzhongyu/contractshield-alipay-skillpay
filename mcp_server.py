#!/usr/bin/env python3
"""
ContractShield SkillPay — Standard Model Context Protocol (MCP) Server (stdio JSON-RPC 2.0).

Exposes 5 commercial closed-loop Agent tools for Alipay PAYATHON 2026:
1. `preview_contract_risks`    — Free-hook PII-desensitized statutory risk scan + 3-track Alipay quotes
2. `create_alipay_payment`     — Create Alipay order (Skill Pay / Token Pay / Vibe Pass) + `create-alipay-payment-agent` spec
3. `verify_payment_and_unlock` — Verify RSA2/query payment status, unlock full redlines & export GB/T .docx
4. `request_sla_refund`        — Trigger `alipay.trade.refund` SLA full refund & cascade-revoke entitlements
5. `get_revenue_ledger`        — Query real-time CNY settlement ledger & SHA-256 hash-chain audit status
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any, BinaryIO

ROOT_DIR = pathlib.Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.alipay_gateway import AlipayGateway
from backend.ledger_db import ContractShieldService
from backend.samples import get_sample_by_id

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "preview_contract_risks",
        "description": (
            "对劳动、租房、AI软件外包、直播MCN、小微采购或民间借贷合同执行免费初筛（自动PII隐私脱敏 + "
            "真实《民法典》《劳动合同法》法条扫描），免费展示综合风险分与第1条最高危条款详情，"
            "并返回其余锁定红线数量及支付宝 Skill Pay / Token Pay / Vibe Pass 三档报价。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract_text": {
                    "type": "string",
                    "description": "待审查合同全文文本（若传入 sample_id 则可省略）",
                },
                "title": {
                    "type": "string",
                    "description": "合同标题",
                    "default": "Agent送审商事合同",
                },
                "sample_id": {
                    "type": "string",
                    "description": "可选内置合成样本ID：tech_labor_noncompete | housing_lease_deposit | ai_outsourcing_dev | mcn_livestream_agency | sme_procurement_supply | private_loan_agreement",
                },
                "category_hint": {
                    "type": "string",
                    "description": "可选合同类别提示：labor | lease | outsourcing | mcn | procurement | loan",
                },
            },
        },
    },
    {
        "name": "create_alipay_payment",
        "description": (
            "针对已预检的 audit_id 创建支付宝收款订单，支持单次付费 skill_pay (¥9.90)、按量微支付 token_pay (最低¥0.99) "
            "与专业10次通行证 vibe_pass (¥29.90)。同时返回个人开发者免营业执照专属 MCP 调用载荷 (`create-alipay-payment-agent`) 与 HTTP 402 挑战参数。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "audit_id": {"type": "string", "description": "预检返回的审查单号，如 AUD-20261125-XXXX"},
                "plan_code": {
                    "type": "string",
                    "enum": ["skill_pay", "token_pay", "vibe_pass"],
                    "default": "skill_pay",
                    "description": "计费档位：skill_pay (¥9.90) | token_pay (按Token阶梯最低¥0.99) | vibe_pass (¥29.90/10次)",
                },
                "simulate_sla_fault": {
                    "type": "boolean",
                    "default": False,
                    "description": "演示选项：设为 true 时模拟支付后 Word 渲染超时，验证状态机自动触发 alipay.trade.refund 原路退款",
                },
            },
            "required": ["audit_id"],
        },
    },
    {
        "name": "verify_payment_and_unlock",
        "description": (
            "轮询或主动调用 alipay.trade.query 校验订单支付状态；支付验签通过后自动解锁全部锁定法条精审红线、"
            "对冲改写条款，并将 GB/T 修订版 Word (.docx) 导出落盘。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_trade_no": {"type": "string", "description": "商户订单号，如 CS20261125..."},
                "sandbox_simulate_scan": {
                    "type": "boolean",
                    "default": False,
                    "description": "仅在未配置真实密钥的本地零密钥评审沙箱下可用：设为 true 可一键模拟买家扫码并完成真实 RSA2 异步回调验签",
                },
                "export_docx_dir": {
                    "type": "string",
                    "description": "可选导出目录，解锁成功后自动保存 .docx 修订版合同并返回本地路径",
                },
            },
            "required": ["out_trade_no"],
        },
    },
    {
        "name": "request_sla_refund",
        "description": (
            "对已支付订单发起 SLA 履约保障退款（底层调用 alipay.trade.refund），原路退回买家支付宝，"
            "同步级联吊销对应解锁凭证与通行证下所有核销合同，并写入 SHA-256 哈希链审计账本。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_trade_no": {"type": "string", "description": "已支付商户订单号"},
                "reason": {
                    "type": "string",
                    "default": "Agent 发起 SLA 履约保障原路全额退款",
                    "description": "退款原因说明",
                },
            },
            "required": ["out_trade_no"],
        },
    },
    {
        "name": "get_revenue_ledger",
        "description": "查询商家实时支付宝人民币收款流水、各赛道净营收（Skill Pay / Token Pay / Vibe Pass）、脱敏通行证池、退款统计及 SHA-256 防篡改账本校验状态。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 100},
            },
        },
    },
]


class ContractShieldMCPServer:
    """Transport-agnostic MCP dispatcher usable both over binary stdio JSON-RPC and direct Python tests."""

    def __init__(self, service: ContractShieldService | None = None) -> None:
        self.service = service or ContractShieldService()

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}

        if name == "preview_contract_risks":
            sample_id = args.get("sample_id")
            text = args.get("contract_text", "")
            title = args.get("title") or "Agent送审商事合同"
            category_hint = args.get("category_hint")
            if sample_id and not text:
                sample = get_sample_by_id(sample_id)
                if not sample:
                    raise ValueError(f"Unknown sample_id: {sample_id}")
                text = sample["content"]
                title = sample["title"]
                category_hint = sample["category"]
            return self.service.create_audit_preview(
                text=text, title=title, category_hint=category_hint
            )

        if name == "create_alipay_payment":
            order = self.service.create_payment_order(
                audit_id=str(args["audit_id"]),
                plan_code=str(args.get("plan_code", "skill_pay")),
                simulate_sla_fault=bool(args.get("simulate_sla_fault", False)),
            )
            compact = {k: v for k, v in order.items() if k != "qr_image_data_uri"}
            compact["qr_image_generated"] = bool(order.get("qr_image_data_uri"))
            compact["mcp_personal_agent_call"] = AlipayGateway.build_mcp_agent_tool_call(
                out_trade_no=order["out_trade_no"],
                total_amount=order["amount"],
                order_title=order["subject"],
                enterprise=False,
            )
            return compact

        if name == "verify_payment_and_unlock":
            out_trade_no = str(args["out_trade_no"])
            if args.get("sandbox_simulate_scan"):
                self.service.simulate_sandbox_scan_and_callback(out_trade_no, internal_mcp=True)
            res = self.service.verify_payment_and_unlock(out_trade_no, internal_mcp=True)
            if res["unlocked"]:
                import tempfile

                default_exports = (ROOT_DIR / "data" / "exports").resolve()
                temp_root = pathlib.Path(tempfile.gettempdir()).resolve()
                raw_export = args.get("export_docx_dir")
                export_dir = (pathlib.Path(raw_export).expanduser().resolve() if raw_export else default_exports)
                allowed = False
                for root in (default_exports, temp_root):
                    try:
                        rel = export_dir.relative_to(root)
                        if not any(part.startswith(".") for part in rel.parts):
                            allowed = True
                            break
                    except ValueError:
                        continue
                if not allowed:
                    raise PermissionError(
                        "SANDBOX_EXPORT_DIR_FORBIDDEN: export_docx_dir 必须位于项目 data/exports/ 或系统临时目录内，禁止向任意外部路径写文件。"
                    )
                export_dir.mkdir(parents=True, exist_ok=True)
                fname, docx_bytes = self.service.export_unlocked_docx(
                    audit_id=res["audit"]["audit_id"],
                    unlock_token=res["audit"].get("unlock_token"),
                )
                out_path = export_dir / fname
                out_path.write_bytes(docx_bytes)
                res["exported_docx_path"] = str(out_path)
                res["exported_docx_size_bytes"] = len(docx_bytes)
            return res

        if name == "request_sla_refund":
            return self.service.request_sla_refund(
                out_trade_no=str(args["out_trade_no"]),
                reason=str(args.get("reason", "Agent 发起 SLA 履约保障原路全额退款")),
                internal_mcp=True,
            )

        if name == "get_revenue_ledger":
            return self.service.get_revenue_ledger(limit=int(args.get("limit", 20)))

        raise KeyError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = str(msg.get("method") or "")
        # JSON-RPC 2.0 Notification Rule: Any message without `"id"` or any `notifications/*` method MUST NOT receive a response!
        if "id" not in msg or msg.get("id") is None or method.startswith("notifications/"):
            return None

        req_id = msg["id"]

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "contractshield-alipay-skillpay",
                        "version": "1.0.0",
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_DEFINITIONS},
            }

        if method == "tools/call":
            params = msg.get("params") or {}
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                payload = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {"error": type(exc).__name__, "detail": str(exc)},
                                    ensure_ascii=False,
                                ),
                            }
                        ],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def process_stdio_stream(in_buf: BinaryIO, out_buf: BinaryIO, server: ContractShieldMCPServer) -> None:
    """
    Process MCP JSON-RPC 2.0 over binary streams supporting BOTH:
    1. HTTP/LSP-framed `Content-Length: <utf8_byte_len>\\r\\n...\\r\\n<utf8_payload>` (byte-exact for CJK characters!)
    2. Newline-delimited UTF-8 JSON-RPC lines (MCP 2024-11-05 / 2025-03-26 stdio transport)
    """
    while True:
        raw_line = in_buf.readline()
        if not raw_line:
            break
        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                err_bytes = json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid Content-Length"}},
                    ensure_ascii=False,
                ).encode("utf-8")
                out_buf.write(f"Content-Length: {len(err_bytes)}\r\n\r\n".encode("ascii") + err_bytes)
                out_buf.flush()
                continue

            # Consume all remaining HTTP/LSP headers (e.g. Content-Type) until blank separator line
            while True:
                hdr_line = in_buf.readline()
                if hdr_line in (b"\r\n", b"\n", b""):
                    break

            body_bytes = in_buf.read(length)
            try:
                msg = json.loads(body_bytes.decode("utf-8"))
                resp = server.handle_jsonrpc(msg)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }

            if resp is not None:
                encoded = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                out_buf.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii"))
                out_buf.write(encoded)
                out_buf.flush()
            continue

        # Newline-delimited JSON-RPC
        try:
            msg = json.loads(stripped.decode("utf-8"))
            resp = server.handle_jsonrpc(msg)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        if resp is not None:
            out_buf.write(json.dumps(resp, ensure_ascii=False).encode("utf-8") + b"\n")
            out_buf.flush()


def run_stdio_loop() -> None:
    server = ContractShieldMCPServer()
    process_stdio_stream(sys.stdin.buffer, sys.stdout.buffer, server)


if __name__ == "__main__":
    run_stdio_loop()
