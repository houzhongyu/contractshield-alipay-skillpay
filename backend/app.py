"""
ContractShield SkillPay — FastAPI Cashier, Statutory Review Workbench & HTTP 402 Gateway.
"""

from __future__ import annotations

import base64
import html as html_lib
import io
import json
import os
import pathlib
import urllib.parse
from typing import Any

from docx import Document
from fastapi import Body, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.alipay_gateway import AlipayGateway, load_local_dotenv
from backend.ledger_db import ContractShieldService
from backend.rules_kb import MANDATORY_COMPLIANCE_DISCLAIMER
from backend.samples import get_sample_by_id, list_sample_summaries

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
load_local_dotenv(ROOT_DIR / ".env")


class PreviewRequest(BaseModel):
    title: str = Field(default="待审查商事合同", max_length=200)
    text: str = Field(..., min_length=10, max_length=200_000)
    category_hint: str | None = Field(default=None)


class CreateOrderRequest(BaseModel):
    audit_id: str
    plan_code: str = Field(default="skill_pay", pattern="^(skill_pay|token_pay|vibe_pass)$")
    channel: str = Field(default="qr_precreate")
    simulate_sla_fault: bool = Field(default=False)


class SandboxPayRequest(BaseModel):
    poll_token: str | None = Field(default=None)


class RedeemPassRequest(BaseModel):
    audit_id: str
    pass_code: str = Field(..., min_length=4, max_length=64)


class RefundRequest(BaseModel):
    reason: str = Field(default="SLA超时或交付异议申请原路全额退款", max_length=256)
    unlock_token: str | None = Field(default=None)
    admin_token: str | None = Field(default=None)


def _extract_unlock_or_proof(
    query_unlock: str | None,
    query_poll: str | None,
    x_unlock_token: str | None,
    x_poll_token: str | None,
    payment_proof: str | None,
) -> str | None:
    for candidate in (query_unlock, payment_proof, x_unlock_token, query_poll, x_poll_token):
        if candidate and candidate.strip():
            return candidate.strip()
    return None


def _assert_sandbox_allowed(svc: ContractShieldService) -> None:
    if (
        svc.gateway.mode != "local_sandbox"
        or svc.gateway.current_env == "prod"
        or os.getenv("AP_CURRENT_ENV", "sandbox").strip().lower() == "prod"
    ):
        raise HTTPException(
            status_code=403,
            detail="SANDBOX_DISABLED_IN_PROD: 生产环境严格禁用沙箱模拟支付收银台与回调快捷通道。",
        )


def _build_402_challenge_response(
    service: ContractShieldService,
    *,
    audit_id: str,
    resource_url: str,
    preferred_plan: str = "token_pay",
) -> JSONResponse:
    """
    Construct an isolated buyer-session HTTP 402 Payment Required challenge compatible with
    `alipay/payment-skills` (`@alipay/agent-payment` / `alipay-bot 402-buyer-pay`)
    and `@alipay/mcp-server-alipay@2.0.0` (`create-alipay-payment-agent`).
    Always mints an independent order + `poll_token` per 402 caller so sessions never leak tokens!
    """
    order = service.create_payment_order(
        audit_id=audit_id,
        plan_code=preferred_plan if preferred_plan in ("skill_pay", "token_pay", "vibe_pass") else "token_pay",
    )
    poll_tok = order["poll_token"]
    verify_url = f"/api/orders/{order['out_trade_no']}/verify?poll_token={urllib.parse.quote(poll_tok)}"

    mcp_call = AlipayGateway.build_mcp_agent_tool_call(
        out_trade_no=order["out_trade_no"],
        total_amount=order["amount"],
        order_title=order["subject"],
        enterprise=False,
    )
    challenge_payload = {
        "error": "PAYMENT_REQUIRED",
        "status_code": 402,
        "protocol": "Alipay-HTTP-402",
        "message": "该合同完整法条精审报告与 Word 红线修订稿受付费墙保护，请先通过支付宝完成结算（付款后携带 Payment-Proof 重试原 URL 或轮询 verifyPollEndpoint）。",
        "auditId": audit_id,
        "planCode": order["plan_code"],
        "outTradeNo": order["out_trade_no"],
        "pollToken": poll_tok,
        "totalAmount": order["amount"],
        "currency": "CNY",
        "orderTitle": order["subject"],
        "payUrl": order["wap_pay_url"],
        "pagePayUrl": order["page_pay_url"],
        "qrCode": order["qr_code_url"],
        "qrImageDataUri": order["qr_image_data_uri"],
        "verifyPollEndpoint": verify_url,
        "fulfillmentAckEndpoint": f"/api/orders/{order['out_trade_no']}/fulfillment-ack",
        "mcpPersonalAgentToolCall": mcp_call,
        "alipayBotCliHint": (
            f"alipay-bot 402-buyer-pay --session-id '<sessionId>' "
            f"--amt-payment-link '{order['wap_pay_url']}' "
            f"--resource-url '{resource_url}' "
            f"--intent-summary '原始请求：解锁契卫AI合同红线精审报告与Word修订稿'"
        ),
        "disclaimer": MANDATORY_COMPLIANCE_DISCLAIMER,
    }
    needed_header_b64 = base64.b64encode(
        json.dumps(
            {
                "outTradeNo": order["out_trade_no"],
                "pollToken": poll_tok,
                "totalAmount": order["amount"],
                "currency": "CNY",
                "orderTitle": order["subject"],
                "payUrl": order["wap_pay_url"],
                "qrCode": order["qr_code_url"],
                "verifyPollEndpoint": verify_url,
            },
            ensure_ascii=False,
        ).encode("utf-8")
    ).decode("ascii")

    return JSONResponse(
        status_code=402,
        content=challenge_payload,
        headers={
            "amtPaymentLink": order["wap_pay_url"],
            "Payment-Needed": needed_header_b64,
            "WWW-Authenticate": 'Alipay402 realm="ContractShield-SkillPay", charset="UTF-8"',
            "Cache-Control": "no-store",
        },
    )


def create_app(service: ContractShieldService | None = None) -> FastAPI:
    svc = service if service is not None else None

    def get_svc() -> ContractShieldService:
        nonlocal svc
        if svc is None:
            svc = ContractShieldService()
        return svc

    app = FastAPI(
        title="契卫 AI · 支付宝 SkillPay 智能合同精审与红线批注收银台",
        version="1.0.0",
        description="Alipay PAYATHON 2026 Flagship Entry — Skill Pay + Vibe Pay + Machine Pay (HTTP 402)",
    )
    if svc is not None:
        app.state.service = svc

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["amtPaymentLink", "Payment-Needed", "WWW-Authenticate"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        s = get_svc()
        return {
            "status": "ok",
            "product": "契卫 AI (ContractShield SkillPay)",
            "event": "支付宝 AI 付 PAYATHON 2026",
            "gateway": s.gateway.runtime_metadata(),
            "disclaimer": MANDATORY_COMPLIANCE_DISCLAIMER,
        }

    @app.get("/api/samples")
    def get_samples() -> dict[str, Any]:
        return {"samples": list_sample_summaries()}

    @app.get("/api/samples/{sample_id}")
    def get_sample(sample_id: str) -> dict[str, Any]:
        item = get_sample_by_id(sample_id)
        if not item:
            raise HTTPException(status_code=404, detail=f"Sample not found: {sample_id}")
        return item

    @app.post("/api/audits/preview")
    def preview_audit(req: PreviewRequest) -> dict[str, Any]:
        try:
            return get_svc().create_audit_preview(
                text=req.text, title=req.title, category_hint=req.category_hint
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/audits/upload")
    async def upload_contract(
        file: UploadFile = File(...),
        category_hint: str | None = Form(default=None),
    ) -> dict[str, Any]:
        raw = await file.read()
        if len(raw) > 5 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="上传文件大小不能超过 5MB。")
        fname = file.filename or "上传合同"
        lower = fname.lower()
        if lower.endswith(".docx"):
            try:
                doc = Document(io.BytesIO(raw))
                extracted = "\n".join(p.text for p in doc.paragraphs if p.text.strip())
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Word 文档解析失败：{exc}") from exc
        else:
            extracted = raw.decode("utf-8", errors="replace")

        try:
            return get_svc().create_audit_preview(
                text=extracted,
                title=pathlib.Path(fname).stem or "上传待审合同",
                category_hint=category_hint,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/audits/{audit_id}")
    def get_audit(audit_id: str) -> dict[str, Any]:
        try:
            return get_svc().get_audit_public_state(audit_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/audits/{audit_id}/full", response_model=None)
    def get_full_unlocked_audit(
        audit_id: str,
        request: Request,
        unlock_token: str | None = Query(default=None),
        poll_token: str | None = Query(default=None),
        plan_code: str = Query(default="token_pay"),
        x_unlock_token: str | None = Header(default=None, alias="X-Unlock-Token"),
        x_poll_token: str | None = Header(default=None, alias="X-Poll-Token"),
        payment_proof: str | None = Header(default=None, alias="Payment-Proof"),
    ) -> Response:
        s = get_svc()
        resolved_cred = _extract_unlock_or_proof(
            unlock_token, poll_token, x_unlock_token, x_poll_token, payment_proof
        )
        try:
            authorized_state = s.get_audit_authorized_state(
                audit_id, unlock_token=resolved_cred, trusted_internal=False
            )
            return JSONResponse(content=authorized_state)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("PAYMENT_REQUIRED_402"):
                return _build_402_challenge_response(
                    s,
                    audit_id=audit_id,
                    resource_url=str(request.url),
                    preferred_plan=plan_code,
                )
            raise HTTPException(status_code=403, detail=msg) from exc

    @app.get("/api/audits/{audit_id}/export.docx", response_model=None)
    def download_redline_docx(
        audit_id: str,
        request: Request,
        unlock_token: str | None = Query(default=None),
        poll_token: str | None = Query(default=None),
        plan_code: str = Query(default="skill_pay"),
        x_unlock_token: str | None = Header(default=None, alias="X-Unlock-Token"),
        x_poll_token: str | None = Header(default=None, alias="X-Poll-Token"),
        payment_proof: str | None = Header(default=None, alias="Payment-Proof"),
    ) -> Response:
        s = get_svc()
        resolved_cred = _extract_unlock_or_proof(
            unlock_token, poll_token, x_unlock_token, x_poll_token, payment_proof
        )
        try:
            filename, docx_bytes = s.export_unlocked_docx(
                audit_id=audit_id, unlock_token=resolved_cred
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            msg = str(exc)
            if msg.startswith("PAYMENT_REQUIRED_402"):
                return _build_402_challenge_response(
                    s,
                    audit_id=audit_id,
                    resource_url=str(request.url),
                    preferred_plan=plan_code,
                )
            raise HTTPException(status_code=403, detail=msg) from exc

        encoded_name = urllib.parse.quote(filename)
        return Response(
            content=docx_bytes,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={
                "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
                "Cache-Control": "no-store",
            },
        )

    @app.post("/api/orders/create")
    def create_order(req: CreateOrderRequest) -> dict[str, Any]:
        try:
            order = get_svc().create_payment_order(
                audit_id=req.audit_id,
                plan_code=req.plan_code,
                channel=req.channel,
                simulate_sla_fault=req.simulate_sla_fault,
            )
            order["mcp_personal_agent_call"] = AlipayGateway.build_mcp_agent_tool_call(
                out_trade_no=order["out_trade_no"],
                total_amount=order["amount"],
                order_title=order["subject"],
                enterprise=False,
            )
            return order
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/orders/{out_trade_no}/verify")
    def verify_order(
        out_trade_no: str,
        poll_token: str | None = Query(default=None),
        x_poll_token: str | None = Header(default=None, alias="X-Poll-Token"),
    ) -> dict[str, Any]:
        resolved_pt = poll_token or x_poll_token
        try:
            return get_svc().verify_payment_and_unlock(
                out_trade_no, poll_token=resolved_pt, internal_mcp=False
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/api/orders/{out_trade_no}/sandbox-pay")
    def sandbox_pay(
        out_trade_no: str,
        poll_token: str | None = Query(default=None),
        x_poll_token: str | None = Header(default=None, alias="X-Poll-Token"),
        body: SandboxPayRequest | None = Body(default=None),
    ) -> dict[str, Any]:
        s = get_svc()
        _assert_sandbox_allowed(s)
        resolved_pt = poll_token or x_poll_token or (body.poll_token if body else None)
        try:
            return s.simulate_sandbox_scan_and_callback(
                out_trade_no, poll_token=resolved_pt, internal_mcp=False
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/api/orders/{out_trade_no}/refund")
    def refund_order(
        out_trade_no: str,
        req: RefundRequest,
        x_unlock_token: str | None = Header(default=None, alias="X-Unlock-Token"),
        x_poll_token: str | None = Header(default=None, alias="X-Poll-Token"),
        x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
    ) -> dict[str, Any]:
        resolved_unlock = req.unlock_token or x_unlock_token or x_poll_token
        resolved_admin = req.admin_token or x_admin_token
        try:
            return get_svc().request_sla_refund(
                out_trade_no=out_trade_no,
                reason=req.reason,
                unlock_token=resolved_unlock,
                admin_token=resolved_admin,
                internal_mcp=False,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            msg = str(exc)
            code = 403 if "403" in msg else 409
            raise HTTPException(status_code=code, detail=msg) from exc

    @app.post("/api/orders/{out_trade_no}/fulfillment-ack")
    def fulfillment_ack(out_trade_no: str) -> dict[str, Any]:
        try:
            order = get_svc().get_order_detail(out_trade_no)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            "acknowledged": order["status"] == "TRADE_SUCCESS",
            "outTradeNo": out_trade_no[:8] + "****" + out_trade_no[-4:],
            "status": order["status"],
        }

    @app.post("/api/passes/redeem")
    def redeem_pass(req: RedeemPassRequest) -> dict[str, Any]:
        try:
            return get_svc().redeem_vibe_pass(audit_id=req.audit_id, pass_code=req.pass_code)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/api/alipay/notify", response_class=PlainTextResponse)
    async def alipay_async_notify(request: Request) -> PlainTextResponse:
        form_data = await request.form()
        raw_params = {k: str(v) for k, v in form_data.items()}
        try:
            get_svc().process_alipay_notify(raw_params)
            return PlainTextResponse("success", status_code=200)
        except (PermissionError, ValueError, KeyError) as exc:
            return PlainTextResponse(f"failure: {exc}", status_code=400)

    @app.get("/api/alipay/return")
    def alipay_sync_return(request: Request) -> RedirectResponse:
        s = get_svc()
        params = dict(request.query_params)
        if not params or not s.gateway.verify_notify_payload(params):
            raise HTTPException(
                status_code=403,
                detail="INVALID_ALIPAY_RETURN_SIGNATURE_403: 同步跳转参数 RSA2 验签失败，拒绝放行。",
            )
        out_trade_no = params.get("out_trade_no", "").strip()
        if out_trade_no:
            try:
                res = s.verify_payment_and_unlock(out_trade_no, internal_mcp=True)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=f"ORDER_NOT_FOUND: {exc}") from exc
            audit_id = res["order"]["audit_id"]
            pt = urllib.parse.quote(str(res["order"].get("poll_token", "")))
            return RedirectResponse(url=f"/?audit_id={urllib.parse.quote(str(audit_id))}&order={urllib.parse.quote(out_trade_no)}&pt={pt}")
        return RedirectResponse(url="/")

    @app.get("/api/ledger")
    def get_ledger(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
        return get_svc().get_revenue_ledger(limit=limit)

    @app.get("/sandbox/pay/{out_trade_no}", response_class=HTMLResponse)
    def sandbox_mobile_cashier(
        out_trade_no: str,
        pt: str | None = Query(default=None),
        poll_token: str | None = Query(default=None),
        x_poll_token: str | None = Header(default=None, alias="X-Poll-Token"),
    ) -> HTMLResponse:
        s = get_svc()
        _assert_sandbox_allowed(s)
        resolved_pt = pt or poll_token or x_poll_token
        try:
            order = s.verify_sandbox_page_access(out_trade_no, poll_token=resolved_pt)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        pt_encoded = urllib.parse.quote(str(order["poll_token"]))
        order_no_encoded = urllib.parse.quote(str(order["out_trade_no"]))
        safe_amt = html_lib.escape(str(order["amount"]))
        safe_subj = html_lib.escape(str(order["subject"]))
        safe_no = html_lib.escape(str(order["out_trade_no"]))
        safe_plan = html_lib.escape(str(order["plan_code"]))
        safe_status = html_lib.escape(str(order["status"]))
        js_pay_url = json.dumps(f"/api/orders/{order_no_encoded}/sandbox-pay?poll_token={pt_encoded}")
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>支付宝 AI 付 · 沙箱扫码收银确认台</title>
<style>
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif; background:#0b1528; color:#f8fafc; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:20px; }}
  .card {{ width:100%; max-width:400px; background:#ffffff; color:#0f172a; border-radius:20px; padding:28px 24px; box-shadow:0 24px 60px rgba(0,0,0,.45); }}
  .brand {{ display:flex; align-items:center; gap:10px; font-weight:700; color:#1677ff; font-size:16px; margin-bottom:16px; }}
  .amt {{ font-size:40px; font-weight:800; text-align:center; margin:12px 0 6px; color:#0f172a; }}
  .subj {{ text-align:center; font-size:13px; color:#64748b; margin-bottom:20px; }}
  .meta {{ background:#f8fafc; border-radius:12px; padding:12px 14px; font-size:12px; color:#475569; line-height:1.8; margin-bottom:20px; }}
  button {{ width:100%; border:none; background:#1677ff; color:#fff; font-size:16px; font-weight:700; padding:14px; border-radius:12px; cursor:pointer; }}
  button:disabled {{ opacity:0.6; cursor:default; }}
  .msg {{ margin-top:14px; font-size:13px; text-align:center; color:#059669; font-weight:600; }}
</style>
</head>
<body>
  <div class="card">
    <div class="brand">支 支付宝 AI 付 · 零密钥 RSA2 评审沙箱</div>
    <div class="amt">¥{safe_amt}</div>
    <div class="subj">{safe_subj}</div>
    <div class="meta">
      <div>商户单号：{safe_no}</div>
      <div>计费模式：{safe_plan}</div>
      <div>签名算法：RSA2 (SHA256WithRSA 真实公私钥验签)</div>
      <div>当前状态：<strong id="st">{safe_status}</strong></div>
    </div>
    <button id="payBtn" onclick="confirmPay()">确认模拟支付宝付款 ¥{safe_amt}</button>
    <div class="msg" id="msg"></div>
  </div>
  <script>
    async function confirmPay() {{
      const btn = document.getElementById('payBtn');
      btn.disabled = true;
      btn.textContent = '正在生成 RSA2 签名并回调商户 notify_url...';
      const r = await fetch({js_pay_url}, {{ method: 'POST' }});
      const data = await r.json();
      if (r.ok) {{
        document.getElementById('st').textContent = data.settlement.order_status;
        document.getElementById('msg').textContent = data.settlement.sla_auto_refund_triggered
          ? '已触发 SLA 履约故障保护：支付宝已自动原路全额退款！'
          : 'RSA2 验签成功！电脑端工作台已自动解锁红线报告与 Word 下载。';
        btn.textContent = '已完成沙箱回调';
      }} else {{
        document.getElementById('msg').textContent = data.detail || '支付失败';
      }}
    }}
  </script>
</body>
</html>"""
        return HTMLResponse(html)

    if FRONTEND_DIR.exists():
        app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR)), name="assets")

        @app.get("/", response_class=HTMLResponse)
        def index_page() -> HTMLResponse:
            index_file = FRONTEND_DIR / "index.html"
            return HTMLResponse(index_file.read_text(encoding="utf-8"))

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "8090"))
    uvicorn.run("backend.app:app", host="127.0.0.1", port=port, reload=False)
