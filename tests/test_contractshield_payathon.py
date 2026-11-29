"""
ContractShield SkillPay — Comprehensive Automated Security & Adversarial Test Suite (34 Tests).

Covers:
1. `@alipay/mcp-server-alipay@2.0.0` exact tool name (`create-alipay-payment-agent`) & Zod Schema (`float` totalAmount + `agentName`)
2. Zero-Yuan Paywall & Two-Hop Isolation:
   - Masked `active_passes`, `out_trade_no`, `source_out_trade_no`, and `trade_no` in `/api/ledger` & public `/api/audits/{id}`
   - Mandatory buyer `poll_token` on `/verify`, `/sandbox-pay`, and `/sandbox/pay/{no}` + RSA2 check on `/api/alipay/return` (`test_33`)
   - Mandatory `unlock_token` / `Payment-Proof` on `/full` & `/export.docx` (`403` when missing/invalid) + authenticated `/refund`
   - Seamless HTTP 402 `Payment-Proof` direct retry on `--resource-url` (`alipay-bot 402-buyer-pay`) + post-refund invalidation (`test_34`)
3. Production `AP_CURRENT_ENV=prod` strict Fail-Closed startup & `/sandbox-pay` + `/sandbox/pay` `403` enforcement
4. Cascading revocation of all 9 cross-contract Vibe Pass redemptions upon pass refund
5. Active `alipay.trade.query` zero local-amount fallback + synchronous OpenAPI JSON node RSA2 signature verification
6. Verified 2025 revised PRC statutory citations (`《保障中小企业款项支付条例》（2025修订）第九条`, `《民法典》第七百七十七条`, Private Loan Art. 25/29/30)
7. MCP binary `Content-Length` UTF-8 multi-byte Chinese framing (zero deadlock), silent notifications, `-32700` parse error, & UTC pass expiration
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import io
import json
import pathlib
import sqlite3

import pytest
from docx import Document
from fastapi.testclient import TestClient

from backend.alipay_gateway import (
    ALIPAY_PROD_GATEWAY,
    ALIPAY_SANDBOX_GATEWAY,
    AlipayGateway,
    generate_rsa2_keypair_b64,
    rsa2_sign,
    rsa2_sign_raw_bytes,
    rsa2_verify_notify,
    verify_sync_openapi_response,
)
from backend.app import create_app
from backend.ledger_db import ContractShieldService
from backend.rules_kb import (
    MANDATORY_COMPLIANCE_DISCLAIMER,
    STATUTORY_RULES,
    calculate_pricing_quotes,
    desensitize_pii,
)
from backend.samples import SYNTHETIC_CONTRACT_SAMPLES
from mcp_server import ContractShieldMCPServer, process_stdio_stream

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture()
def isolated_env(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AP_CURRENT_ENV", "sandbox")
    monkeypatch.delenv("CONTRACTSHIELD_ADMIN_TOKEN", raising=False)
    db_file = tmp_path / "test_ledger.db"
    gw = AlipayGateway(
        app_id="",
        app_private_key="",
        alipay_public_key="",
        current_env="sandbox",
        local_base_url="http://testserver",
    )
    svc = ContractShieldService(db_path=db_file, gateway=gw)
    app = create_app(service=svc)
    client = TestClient(app)
    return {"tmp_path": tmp_path, "db_file": db_file, "gateway": gw, "service": svc, "client": client}


def _sandbox_pay_with_poll(client: TestClient, order: dict) -> dict:
    resp = client.post(
        f"/api/orders/{order['out_trade_no']}/sandbox-pay",
        headers={"X-Poll-Token": order["poll_token"]},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


# ---------------------------------------------------------------------------
# 1. Compliance, Samples, PII Desensitization & Statutory Verification
# ---------------------------------------------------------------------------

def test_01_all_six_synthetic_samples_detect_high_risks_and_disclaimer(isolated_env):
    svc: ContractShieldService = isolated_env["service"]
    assert len(SYNTHETIC_CONTRACT_SAMPLES) == 6
    for sample in SYNTHETIC_CONTRACT_SAMPLES:
        res = svc.create_audit_preview(
            text=sample["content"],
            title=sample["title"],
            category_hint=sample["category"],
        )
        assert res["counts"]["total"] >= 4, f"Sample {sample['sample_id']} should hit >=4 clauses"
        assert res["counts"]["high"] >= 2, f"Sample {sample['sample_id']} should hit >=2 HIGH redlines"
        assert res["disclaimer"] == MANDATORY_COMPLIANCE_DISCLAIMER
        assert res["unlocked"] is False


def test_02_pii_desensitization_masks_id_mobile_bank_and_email():
    raw_text = (
        "甲方代表身份证号：33010619920815432X，联系电话：13812345678，"
        "收款银行卡：6222021202009876543，联系邮箱：founder@startup.example。"
    )
    res = desensitize_pii(raw_text)
    masked = res["masked_text"]
    assert res["pii_masked_count"] == 4
    assert "19920815" not in masked and "330106********432X" in masked
    assert "13812345678" not in masked and "138****5678" in masked
    assert "120200987" not in masked and masked.count("*") >= 15
    assert "founder@" not in masked and "fo***@startup.example" in masked


def test_03_statutory_citations_strictly_verified_zero_hallucination():
    approved_laws = (
        "《中华人民共和国民法典》",
        "《中华人民共和国劳动合同法》",
        "《中华人民共和国社会保险法》",
        "《中华人民共和国著作权法》",
        "《中华人民共和国个人信息保护法》",
        "《中华人民共和国民事诉讼法》",
        "《保障中小企业款项支付条例》",
        "《最高人民法院关于审理民间借贷案件适用法律若干问题的规定》",
    )
    assert len(STATUTORY_RULES) == 30
    for rule in STATUTORY_RULES:
        assert any(law in rule.statute_citation for law in approved_laws), rule.rule_id
        assert "第" in rule.statute_citation and ("条" in rule.statute_citation or "号" in rule.statute_citation)
        assert rule.hedged_rewrite.startswith("【合规修订】")


# ---------------------------------------------------------------------------
# 2. Alipay RSA2 Cryptography, Dual-Mode Gateway & Exact Official MCP Schema
# ---------------------------------------------------------------------------

def test_04_rsa2_sign_and_rsaCheckV1_verify_roundtrip():
    priv_b64, pub_b64 = generate_rsa2_keypair_b64()
    notify_params = {
        "app_id": "2021009988776655",
        "out_trade_no": "CS202611250001",
        "trade_no": "2026112522001499887766",
        "trade_status": "TRADE_SUCCESS",
        "total_amount": "9.90",
        "sign_type": "RSA2",
        "empty_field_ignored": "",
    }
    notify_params["sign"] = rsa2_sign(notify_params, priv_b64, exclude_sign_type=True)
    assert rsa2_verify_notify(notify_params, pub_b64) is True


def test_05_rsa2_tampered_amount_or_wrong_public_key_rejected():
    priv_a, pub_a = generate_rsa2_keypair_b64()
    _, pub_b = generate_rsa2_keypair_b64()
    params = {
        "app_id": "2021009988776655",
        "out_trade_no": "CS202611250002",
        "trade_status": "TRADE_SUCCESS",
        "total_amount": "9.90",
        "sign_type": "RSA2",
    }
    params["sign"] = rsa2_sign(params, priv_a, exclude_sign_type=True)
    assert rsa2_verify_notify(params, pub_b) is False
    assert rsa2_verify_notify(dict(params, total_amount="0.01"), pub_a) is False


def test_06_live_openapi_mode_activation_and_sandbox_gateway_switch():
    priv_m, _ = generate_rsa2_keypair_b64()
    _, pub_ali = generate_rsa2_keypair_b64()

    prod_gw = AlipayGateway(
        app_id="2021001122334455",
        app_private_key=priv_m,
        alipay_public_key=pub_ali,
        current_env="prod",
    )
    assert prod_gw.mode == "live_openapi"
    assert prod_gw.gateway_url == ALIPAY_PROD_GATEWAY
    page_url = prod_gw.build_page_pay_url(out_trade_no="CS99", total_amount="9.90", subject="测试订单")
    assert page_url.startswith(f"{ALIPAY_PROD_GATEWAY}?") and "sign=" in page_url

    with pytest.raises(PermissionError):
        prod_gw.build_sandbox_signed_notify(out_trade_no="CS99", total_amount="9.90", subject="测试订单")

    sb_gw = AlipayGateway(
        app_id="2021001122334455",
        app_private_key=priv_m,
        alipay_public_key=pub_ali,
        current_env="sandbox",
    )
    assert sb_gw.gateway_url == ALIPAY_SANDBOX_GATEWAY


def test_07_personal_developer_mcp_agent_tool_exact_zod_schema():
    call_spec = AlipayGateway.build_mcp_agent_tool_call(
        out_trade_no="CS202611258888",
        total_amount="9.90",
        order_title="契卫AI-劳动合同精审" + ("长标题" * 50),
        enterprise=False,
    )
    assert call_spec["tool"] == "create-alipay-payment-agent"
    args = call_spec["arguments"]
    assert args["outTradeNo"] == "CS202611258888"
    assert isinstance(args["totalAmount"], float) and args["totalAmount"] == 9.9
    assert "agentName" in args and len(args["agentName"]) <= 128
    assert "orderTitle" not in args

    ent_spec = AlipayGateway.build_mcp_agent_tool_call(
        out_trade_no="CS202611258889",
        total_amount="29.90",
        order_title="企业网页收银订单",
        enterprise=True,
    )
    assert ent_spec["tool"] == "create-web-page-alipay-payment"
    assert isinstance(ent_spec["arguments"]["totalAmount"], float) and ent_spec["arguments"]["totalAmount"] == 29.9
    assert ent_spec["arguments"]["orderTitle"] == "企业网页收银订单"

    forbidden_name = "create-mobile-" + "alipay-agent"
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file() or any(part in p.parts for part in (".git", ".venv", "__pycache__", ".pytest_cache", "docs")):
            if p.suffix not in (".md", ".json", ".py", ".js", ".html", ".example", ".sh"):
                continue
        if p.suffix in (".md", ".json", ".py", ".js", ".html", ".example", ".sh"):
            txt = p.read_text(encoding="utf-8", errors="ignore")
            assert forbidden_name not in txt, f"Found deprecated tool name in {p}"


# ---------------------------------------------------------------------------
# 3. Paywall Isolation, HTTP 402 Machine Pay Challenge & HTTP 403 Guards
# ---------------------------------------------------------------------------

def test_08_free_hook_exposes_only_first_clause_and_locks_remaining(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    resp = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["unlocked"] is False
    assert "all_findings" not in body
    assert "unlock_token" not in body
    assert body["free_preview_finding"]["severity"] == "HIGH"
    assert len(body["locked_finding_stubs"]) == body["counts"]["locked"] >= 4


def test_09_unpaid_full_report_returns_http_402_with_alipay_headers(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[2]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()

    r402 = client.get(f"/api/audits/{prev['audit_id']}/full")
    assert r402.status_code == 402
    assert r402.headers.get("amtPaymentLink")
    assert r402.headers.get("Payment-Needed")
    assert "Alipay402" in r402.headers.get("WWW-Authenticate", "")
    challenge = r402.json()
    assert challenge["error"] == "PAYMENT_REQUIRED"
    assert challenge["outTradeNo"].startswith("CS")
    assert challenge["pollToken"]
    assert "poll_token=" in challenge["verifyPollEndpoint"]
    assert challenge["mcpPersonalAgentToolCall"]["tool"] == "create-alipay-payment-agent"


def test_10_unpaid_docx_export_returns_http_402_and_blocks_download(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[1]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()

    r_doc = client.get(f"/api/audits/{prev['audit_id']}/export.docx")
    assert r_doc.status_code == 402
    assert r_doc.json()["status_code"] == 402


def test_11_forged_webhook_signature_returns_400_and_never_unlocks(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "skill_pay"}).json()

    forged = {
        "app_id": "20260000PAYATHON",
        "out_trade_no": order["out_trade_no"],
        "trade_no": "20261125FAKE0001",
        "trade_status": "TRADE_SUCCESS",
        "total_amount": "9.90",
        "sign_type": "RSA2",
        "sign": "Zm9yZ2VkX3NpZ25hdHVyZV9ieXRlcw==",
    }
    resp = client.post("/api/alipay/notify", data=forged)
    assert resp.status_code == 400
    assert "failure" in resp.text
    assert client.get(f"/api/audits/{prev['audit_id']}").json()["unlocked"] is False


def test_12_webhook_amount_mismatch_anti_tampering_guard(isolated_env):
    svc: ContractShieldService = isolated_env["service"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    prev = svc.create_audit_preview(text=sample["content"], title=sample["title"])
    order = svc.create_payment_order(audit_id=prev["audit_id"], plan_code="skill_pay")

    malicious_notify = svc.gateway.build_sandbox_signed_notify(
        out_trade_no=order["out_trade_no"],
        total_amount="0.01",
        subject=order["subject"],
    )
    with pytest.raises(ValueError, match="ORDER_AMOUNT_TAMPERED"):
        svc.process_alipay_notify(malicious_notify)
    assert svc.get_audit_public_state(prev["audit_id"])["unlocked"] is False


# ---------------------------------------------------------------------------
# 4. Full Skill Pay / Token Pay / Vibe Pass Closed Loop & Concurrency
# ---------------------------------------------------------------------------

def test_13_skill_pay_9_90_end_to_end_unlock_and_valid_docx_export(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "skill_pay"}).json()
    assert order["amount"] == "9.90"
    assert order["poll_token"]
    assert order["qr_image_data_uri"].startswith("data:image/png;base64,")

    paid = _sandbox_pay_with_poll(client, order)
    unlocked_audit = paid["audit_state"]
    assert unlocked_audit["unlocked"] is True
    assert unlocked_audit["unlock_token"]
    assert len(unlocked_audit["all_findings"]) == unlocked_audit["counts"]["total"]

    docx_resp = client.get(unlocked_audit["docx_download_path"])
    assert docx_resp.status_code == 200
    assert len(docx_resp.content) > 8_000
    parsed_doc = Document(io.BytesIO(docx_resp.content))
    full_doc_text = "\n".join(p.text for p in parsed_doc.paragraphs)
    assert "契卫 AI · 合同合规精审与红线对冲修订报告" in full_doc_text
    assert MANDATORY_COMPLIANCE_DISCLAIMER in full_doc_text


def test_14_forged_unlock_token_returns_http_403_forbidden(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "skill_pay"}).json()
    _sandbox_pay_with_poll(client, order)

    assert client.get(f"/api/audits/{prev['audit_id']}/full?unlock_token=FORGED_TOKEN_999").status_code == 403
    assert client.get(f"/api/audits/{prev['audit_id']}/export.docx?unlock_token=FORGED_TOKEN_999").status_code == 403


def test_15_token_pay_metered_floor_and_long_contract_scaling():
    short_quotes = calculate_pricing_quotes("简短采购条款约定：本合同最终解释权归甲方所有。", matched_clause_count=1)
    assert short_quotes["token_pay"]["amount"] == "0.99"
    assert short_quotes["token_pay"]["token_breakdown"]["minimum_floor_applied"] is True

    long_text = SYNTHETIC_CONTRACT_SAMPLES[2]["content"] * 6
    long_quotes = calculate_pricing_quotes(long_text, matched_clause_count=6)
    assert float(long_quotes["token_pay"]["amount"]) > 2.00
    assert long_quotes["token_pay"]["token_breakdown"]["minimum_floor_applied"] is False


def test_16_concurrent_12_thread_webhook_replay_idempotency(isolated_env):
    svc: ContractShieldService = isolated_env["service"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[3]
    prev = svc.create_audit_preview(text=sample["content"], title=sample["title"])
    order = svc.create_payment_order(audit_id=prev["audit_id"], plan_code="vibe_pass")
    signed_notify = svc.gateway.build_sandbox_signed_notify(
        out_trade_no=order["out_trade_no"],
        total_amount="29.90",
        subject=order["subject"],
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: svc.process_alipay_notify(signed_notify), range(12)))

    first_wins = [r for r in results if not r.get("idempotent_replay")]
    replays = [r for r in results if r.get("idempotent_replay")]
    assert len(first_wins) == 1
    assert len(replays) == 11

    ledger = svc.get_revenue_ledger()
    assert ledger["summary"]["gross_settled_cny"] == "29.90"
    assert ledger["summary"]["net_revenue_cny"] == "29.90"
    assert len(ledger["active_passes"]) == 1
    assert ledger["active_passes"][0]["remaining_quota"] == 9
    assert svc.get_order_detail(order["out_trade_no"])["notify_count"] == 12


def test_17_vibe_pass_cross_contract_redemption_and_quota_deduction(isolated_env):
    client: TestClient = isolated_env["client"]
    s1, s2 = SYNTHETIC_CONTRACT_SAMPLES[0], SYNTHETIC_CONTRACT_SAMPLES[4]
    p1 = client.post("/api/audits/preview", json={"title": s1["title"], "text": s1["content"]}).json()
    o1 = client.post("/api/orders/create", json={"audit_id": p1["audit_id"], "plan_code": "vibe_pass"}).json()
    pay1 = _sandbox_pay_with_poll(client, o1)
    pass_code = pay1["settlement"]["pass_code_issued"]
    assert pass_code.startswith("VPASS-") and "*" not in pass_code

    p2 = client.post("/api/audits/preview", json={"title": s2["title"], "text": s2["content"]}).json()
    redeem_resp = client.post(
        "/api/passes/redeem",
        json={"audit_id": p2["audit_id"], "pass_code": pass_code},
    )
    assert redeem_resp.status_code == 200
    assert redeem_resp.json()["unlocked"] is True
    assert redeem_resp.json()["unlock_token"]
    ledger = client.get("/api/ledger").json()
    assert ledger["active_passes"][0]["remaining_quota"] == 8


# ---------------------------------------------------------------------------
# 5. SLA Auto-Refund State Machine & Ledger Hash-Chain Integrity
# ---------------------------------------------------------------------------

def test_18_sla_fulfillment_fault_auto_triggers_alipay_trade_refund(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[5]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post(
        "/api/orders/create",
        json={"audit_id": prev["audit_id"], "plan_code": "skill_pay", "simulate_sla_fault": True},
    ).json()

    pay_res = _sandbox_pay_with_poll(client, order)
    assert pay_res["settlement"]["sla_auto_refund_triggered"] is True
    assert pay_res["settlement"]["order_status"] == "REFUNDED_SLA"
    assert pay_res["audit_state"]["unlocked"] is False

    ledger = client.get("/api/ledger").json()
    assert ledger["summary"]["gross_settled_cny"] == "9.90"
    assert ledger["summary"]["sla_refunded_cny"] == "9.90"
    assert ledger["summary"]["net_revenue_cny"] == "0.00"


def test_19_post_payment_explicit_sla_refund_revokes_unlock_and_blocks_docx(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[1]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "token_pay"}).json()
    paid = _sandbox_pay_with_poll(client, order)
    buyer_token = paid["audit_state"]["unlock_token"]

    ref_resp = client.post(
        f"/api/orders/{order['out_trade_no']}/refund",
        json={"reason": "客户对条款排版时效提出 SLA 赔付原路退款", "unlock_token": buyer_token},
    )
    assert ref_resp.status_code == 200
    assert ref_resp.json()["status"] == "REFUNDED_SLA"

    dup_ref = client.post(
        f"/api/orders/{order['out_trade_no']}/refund",
        json={"reason": "重复点击退款", "unlock_token": buyer_token},
    )
    assert dup_ref.status_code == 200
    assert dup_ref.json()["idempotent_replay"] is True

    assert client.get(f"/api/audits/{prev['audit_id']}").json()["unlocked"] is False
    assert client.get(f"/api/audits/{prev['audit_id']}/export.docx?unlock_token={buyer_token}").status_code == 402


def test_20_ledger_sha256_hash_chain_integrity_and_tamper_detection(isolated_env):
    svc: ContractShieldService = isolated_env["service"]
    db_file: pathlib.Path = isolated_env["db_file"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    prev = svc.create_audit_preview(text=sample["content"], title=sample["title"])
    order = svc.create_payment_order(audit_id=prev["audit_id"], plan_code="skill_pay")
    svc.simulate_sandbox_scan_and_callback(order["out_trade_no"], poll_token=order["poll_token"])

    assert svc.get_revenue_ledger()["summary"]["hash_chain_integrity_verified"] is True

    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE ledger_events SET delta_cny = '+999.00' WHERE event_type = 'PAYMENT_SETTLED'")
        conn.commit()

    assert svc.get_revenue_ledger()["summary"]["hash_chain_integrity_verified"] is False


def test_21_docx_file_upload_endpoint_end_to_end(isolated_env):
    client: TestClient = isolated_env["client"]
    doc = Document()
    doc.add_paragraph("民间借款合同（测试上传）")
    doc.add_paragraph("甲方放款时预先扣除咨询费20000元，借款月利率3%，本合同最终解释权归甲方所有。")
    buf = io.BytesIO()
    doc.save(buf)

    resp = client.post(
        "/api/audits/upload",
        files={"file": ("loan_upload_test.docx", buf.getvalue(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    )
    assert resp.status_code == 200
    assert resp.json()["category"] == "loan"


def test_22_mcp_server_jsonrpc_protocol_all_five_tools(isolated_env):
    svc: ContractShieldService = isolated_env["service"]
    tmp_path: pathlib.Path = isolated_env["tmp_path"]
    mcp = ContractShieldMCPServer(service=svc)

    init_res = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_res["result"]["serverInfo"]["name"] == "contractshield-alipay-skillpay"

    tools_res = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = [t["name"] for t in tools_res["result"]["tools"]]
    assert tool_names == [
        "preview_contract_risks",
        "create_alipay_payment",
        "verify_payment_and_unlock",
        "request_sla_refund",
        "get_revenue_ledger",
    ]

    r_prev = mcp.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "preview_contract_risks", "arguments": {"sample_id": "sme_procurement_supply"}}}
    )
    prev_data = json.loads(r_prev["result"]["content"][0]["text"])

    r_pay = mcp.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "create_alipay_payment", "arguments": {"audit_id": prev_data["audit_id"], "plan_code": "skill_pay"}}}
    )
    pay_data = json.loads(r_pay["result"]["content"][0]["text"])
    out_trade_no = pay_data["out_trade_no"]
    assert pay_data["mcp_personal_agent_call"]["tool"] == "create-alipay-payment-agent"

    r_ver = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "verify_payment_and_unlock",
                "arguments": {"out_trade_no": out_trade_no, "sandbox_simulate_scan": True, "export_docx_dir": str(tmp_path / "mcp_exports")},
            },
        }
    )
    ver_data = json.loads(r_ver["result"]["content"][0]["text"])
    assert ver_data["unlocked"] is True
    assert pathlib.Path(ver_data["exported_docx_path"]).is_file()

    r_ref = mcp.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "request_sla_refund", "arguments": {"out_trade_no": out_trade_no}}}
    )
    assert json.loads(r_ref["result"]["content"][0]["text"])["status"] == "REFUNDED_SLA"


# ---------------------------------------------------------------------------
# 6. Dedicated Adversarial Regression Tests (#23-#34)
# ---------------------------------------------------------------------------

def test_23_stealing_masked_pass_from_public_ledger_fails_403(isolated_env):
    client: TestClient = isolated_env["client"]
    s1, s2 = SYNTHETIC_CONTRACT_SAMPLES[0], SYNTHETIC_CONTRACT_SAMPLES[1]
    p1 = client.post("/api/audits/preview", json={"title": s1["title"], "text": s1["content"]}).json()
    o1 = client.post("/api/orders/create", json={"audit_id": p1["audit_id"], "plan_code": "vibe_pass"}).json()
    pay1 = _sandbox_pay_with_poll(client, o1)
    real_pass = pay1["settlement"]["pass_code_issued"]

    ledger = client.get("/api/ledger").json()
    ledger_json_str = json.dumps(ledger, ensure_ascii=False)
    assert real_pass not in ledger_json_str
    masked_pass = ledger["active_passes"][0]["pass_code"]
    assert masked_pass.startswith("VPASS-****-")

    p2 = client.post("/api/audits/preview", json={"title": s2["title"], "text": s2["content"]}).json()
    steal_resp = client.post("/api/passes/redeem", json={"audit_id": p2["audit_id"], "pass_code": masked_pass})
    assert steal_resp.status_code == 403
    assert client.get(f"/api/audits/{p2['audit_id']}").json()["unlocked"] is False


def test_24_public_audit_hides_token_and_omitting_token_on_unlocked_returns_403(isolated_env):
    client: TestClient = isolated_env["client"]
    sample = SYNTHETIC_CONTRACT_SAMPLES[2]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "skill_pay"}).json()
    paid = _sandbox_pay_with_poll(client, order)
    real_tok = paid["audit_state"]["unlock_token"]

    pub = client.get(f"/api/audits/{prev['audit_id']}").json()
    assert pub["unlocked"] is True
    assert "unlock_token" not in pub
    assert "all_findings" not in pub
    assert "docx_download_path" not in pub

    assert client.get(f"/api/audits/{prev['audit_id']}/full").status_code == 403
    assert client.get(f"/api/audits/{prev['audit_id']}/export.docx").status_code == 403
    assert client.get(f"/api/audits/{prev['audit_id']}/export.docx?unlock_token=").status_code == 403

    assert client.get(f"/api/audits/{prev['audit_id']}/full", headers={"X-Unlock-Token": real_tok}).status_code == 200
    assert client.get(f"/api/audits/{prev['audit_id']}/export.docx", headers={"X-Unlock-Token": real_tok}).status_code == 200


def test_25_unauthorized_refund_rejected_403_and_admin_token_supported(isolated_env, monkeypatch: pytest.MonkeyPatch):
    client: TestClient = isolated_env["client"]
    monkeypatch.setenv("CONTRACTSHIELD_ADMIN_TOKEN", "ADMIN_SECRET_2026")
    sample = SYNTHETIC_CONTRACT_SAMPLES[0]
    prev = client.post("/api/audits/preview", json={"title": sample["title"], "text": sample["content"]}).json()
    order = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "skill_pay"}).json()
    _sandbox_pay_with_poll(client, order)

    assert client.post(f"/api/orders/{order['out_trade_no']}/refund", json={"reason": "恶意退别人单"}).status_code == 403
    assert client.post(
        f"/api/orders/{order['out_trade_no']}/refund",
        json={"reason": "伪造令牌", "unlock_token": "WRONG_TOK"},
    ).status_code == 403

    admin_ref = client.post(
        f"/api/orders/{order['out_trade_no']}/refund",
        headers={"X-Admin-Token": "ADMIN_SECRET_2026"},
        json={"reason": "管理员核准退单"},
    )
    assert admin_ref.status_code == 200
    assert admin_ref.json()["status"] == "REFUNDED_SLA"


def test_26_prod_env_fail_closed_partial_keys_and_sandbox_endpoints_403(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(RuntimeError, match="PROD_CREDENTIALS_REQUIRED"):
        AlipayGateway(app_id="", app_private_key="", alipay_public_key="", current_env="prod")

    priv_m, _ = generate_rsa2_keypair_b64()
    with pytest.raises(RuntimeError, match="INCOMPLETE_ALIPAY_CREDENTIALS"):
        AlipayGateway(app_id="20210099", app_private_key=priv_m, alipay_public_key="", current_env="sandbox")

    _, pub_ali = generate_rsa2_keypair_b64()
    monkeypatch.setenv("AP_CURRENT_ENV", "prod")
    prod_gw = AlipayGateway(
        app_id="2021001122334455",
        app_private_key=priv_m,
        alipay_public_key=pub_ali,
        current_env="prod",
    )
    prod_svc = ContractShieldService(db_path=tmp_path / "prod.db", gateway=prod_gw)
    prod_client = TestClient(create_app(service=prod_svc))

    prev = prod_client.post("/api/audits/preview", json={"title": "生产测试", "text": SYNTHETIC_CONTRACT_SAMPLES[0]["content"]}).json()
    order = prod_client.post(
        "/api/orders/create",
        json={"audit_id": prev["audit_id"], "plan_code": "skill_pay", "channel": "page_pay"},
    ).json()
    assert prod_client.post(
        f"/api/orders/{order['out_trade_no']}/sandbox-pay",
        headers={"X-Poll-Token": order["poll_token"]},
    ).status_code == 403
    assert prod_client.get(f"/sandbox/pay/{order['out_trade_no']}?pt={order['poll_token']}").status_code == 403


def test_27_vibe_pass_refund_cascade_revokes_all_nine_redeemed_contracts(isolated_env):
    client: TestClient = isolated_env["client"]
    base = SYNTHETIC_CONTRACT_SAMPLES[0]
    p0 = client.post("/api/audits/preview", json={"title": "主购卡合同", "text": base["content"]}).json()
    o0 = client.post("/api/orders/create", json={"audit_id": p0["audit_id"], "plan_code": "vibe_pass"}).json()
    paid0 = _sandbox_pay_with_poll(client, o0)
    pass_code = paid0["settlement"]["pass_code_issued"]
    buyer_tok = paid0["audit_state"]["unlock_token"]

    redeemed_audits: list[tuple[str, str]] = []
    for i in range(9):
        pi = client.post("/api/audits/preview", json={"title": f"跨合同核销 #{i+1}", "text": base["content"]}).json()
        ri = client.post("/api/passes/redeem", json={"audit_id": pi["audit_id"], "pass_code": pass_code})
        assert ri.status_code == 200
        redeemed_audits.append((pi["audit_id"], ri.json()["unlock_token"]))

    ref = client.post(
        f"/api/orders/{o0['out_trade_no']}/refund",
        json={"reason": "全额退通行证", "unlock_token": buyer_tok},
    )
    assert ref.status_code == 200
    assert ref.json()["cascade_revoked_pass_audits"] == 9
    assert client.get(f"/api/audits/{p0['audit_id']}").json()["unlocked"] is False
    for aid, old_tok in redeemed_audits:
        assert client.get(f"/api/audits/{aid}").json()["unlocked"] is False
        assert client.get(f"/api/audits/{aid}/export.docx?unlock_token={old_tok}").status_code == 402


def test_28_active_trade_query_missing_total_amount_never_bypasses_check(isolated_env, monkeypatch: pytest.MonkeyPatch):
    svc: ContractShieldService = isolated_env["service"]
    prev = svc.create_audit_preview(text=SYNTHETIC_CONTRACT_SAMPLES[0]["content"], title="查单金额防绕过")
    order = svc.create_payment_order(audit_id=prev["audit_id"], plan_code="skill_pay")

    monkeypatch.setattr(
        svc.gateway,
        "query_trade",
        lambda _no: {"code": "10000", "msg": "Success", "trade_status": "TRADE_SUCCESS", "trade_no": "T1", "total_amount": None},
    )
    with pytest.raises(ValueError, match="ORDER_AMOUNT_TAMPERED"):
        svc.verify_payment_and_unlock(order["out_trade_no"], poll_token=order["poll_token"])
    assert svc.get_audit_public_state(prev["audit_id"])["unlocked"] is False


def test_29_live_openapi_sync_response_rsa2_signature_verification():
    ali_priv, ali_pub = generate_rsa2_keypair_b64()
    node_str = '{"code":"10000","msg":"Success","out_trade_no":"CS100","trade_status":"TRADE_SUCCESS","total_amount":"9.90"}'
    sig = rsa2_sign_raw_bytes(node_str.encode("utf-8"), ali_priv)
    raw_http_body = f'{{"alipay_trade_query_response":{node_str},"sign":"{sig}"}}'

    verified = verify_sync_openapi_response(raw_http_body, "alipay_trade_query_response", ali_pub)
    assert verified["total_amount"] == "9.90"

    tampered_body = raw_http_body.replace('"9.90"', '"0.01"')
    with pytest.raises(PermissionError, match="INVALID_ALIPAY_SYNC_SIGN"):
        verify_sync_openapi_response(tampered_body, "alipay_trade_query_response", ali_pub)


def test_30_updated_2025_sme_regulation_and_civil_code_777_citations():
    by_id = {r.rule_id: r for r in STATUTORY_RULES}
    assert "《保障中小企业款项支付条例》（2025修订）第九条" in by_id["PRC-001"].statute_citation
    assert "第七百七十七条" in by_id["OUT-001"].statute_citation
    assert "第七百八十七条" not in by_id["OUT-001"].statute_citation
    assert "第二十五条、第二十九条、第三十条" in by_id["LON-002"].statute_citation


def test_31_mcp_stdio_multibyte_chinese_content_length_and_silent_notifications(isolated_env):
    mcp = ContractShieldMCPServer(service=isolated_env["service"])
    assert mcp.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert mcp.handle_jsonrpc({"jsonrpc": "2.0", "method": "client/custom_event", "params": {}}) is None

    notif_pkt = b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    req_obj = {
        "jsonrpc": "2.0",
        "id": "cjk-1",
        "method": "tools/call",
        "params": {
            "name": "preview_contract_risks",
            "arguments": {
                "title": "中文多字节帧长度边界测试合同",
                "contract_text": "劳动合同约定：乙方自愿放弃缴纳社会保险，本合同最终解释权归甲方所有，竞业限制期限为3年且不另行支付经济补偿。",
            },
        },
    }
    req_utf8 = json.dumps(req_obj, ensure_ascii=False).encode("utf-8")
    assert len(req_utf8) > len(req_utf8.decode("utf-8"))
    framed_pkt = (
        f"Content-Length: {len(req_utf8)}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n".encode("ascii")
        + req_utf8
    )
    bad_json_line = b"{broken_json_payload\n"

    in_stream = io.BytesIO(notif_pkt + framed_pkt + bad_json_line)
    out_stream = io.BytesIO()
    process_stdio_stream(in_stream, out_stream, mcp)

    raw_out = out_stream.getvalue().decode("utf-8")
    assert raw_out.startswith("Content-Length: ")
    assert '"id": "cjk-1"' in raw_out or '"id":"cjk-1"' in raw_out
    assert '"code": -32700' in raw_out or '"code":-32700' in raw_out


def test_32_expired_vibe_pass_rejected_403(isolated_env):
    client: TestClient = isolated_env["client"]
    db_file: pathlib.Path = isolated_env["db_file"]
    s1, s2 = SYNTHETIC_CONTRACT_SAMPLES[0], SYNTHETIC_CONTRACT_SAMPLES[1]
    p1 = client.post("/api/audits/preview", json={"title": s1["title"], "text": s1["content"]}).json()
    o1 = client.post("/api/orders/create", json={"audit_id": p1["audit_id"], "plan_code": "vibe_pass"}).json()
    pay1 = _sandbox_pay_with_poll(client, o1)
    pass_code = pay1["settlement"]["pass_code_issued"]

    past_iso = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)).isoformat(timespec="seconds")
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE pass_wallets SET expires_at = ? WHERE pass_code = ?", (past_iso, pass_code))
        conn.commit()

    p2 = client.post("/api/audits/preview", json={"title": s2["title"], "text": s2["content"]}).json()
    exp_resp = client.post("/api/passes/redeem", json={"audit_id": p2["audit_id"], "pass_code": pass_code})
    assert exp_resp.status_code == 403
    assert "PASS_EXPIRED_403" in exp_resp.json()["detail"]


def test_33_two_hop_ledger_to_verify_and_unsigned_return_exploit_blocked(isolated_env):
    """
    [P0 Regression]: Prevent two-hop credential theft (`/api/ledger` -> `/api/orders/{no}/verify`
    or `/api/alipay/return`) from leaking `VPASS` or `unlock_token`.
    """
    client: TestClient = isolated_env["client"]
    s1 = SYNTHETIC_CONTRACT_SAMPLES[3]
    victim_audit = client.post("/api/audits/preview", json={"title": s1["title"], "text": s1["content"]}).json()
    victim_order = client.post(
        "/api/orders/create",
        json={"audit_id": victim_audit["audit_id"], "plan_code": "vibe_pass"},
    ).json()
    real_order_no = victim_order["out_trade_no"]
    real_poll_token = victim_order["poll_token"]
    paid = _sandbox_pay_with_poll(client, victim_order)
    real_trade_no = paid["sandbox_signed_notify"]["trade_no"]
    real_pass = paid["settlement"]["pass_code_issued"]
    real_unlock = paid["audit_state"]["unlock_token"]

    # Hop 1: Attacker scrapes `/api/ledger` and `/api/audits/{id}`
    ledger = client.get("/api/ledger").json()
    ledger_blob = json.dumps(ledger, ensure_ascii=False)
    pub_audit_blob = json.dumps(client.get(f"/api/audits/{victim_audit['audit_id']}").json(), ensure_ascii=False)

    for secret_val in (real_order_no, real_trade_no, real_poll_token, real_pass, real_unlock):
        assert secret_val not in ledger_blob, f"Public ledger leaked {secret_val}"
        assert secret_val not in pub_audit_blob, f"Public audit state leaked {secret_val}"

    scraped_masked_order = ledger["recent_orders"][0]["out_trade_no"]
    assert "****" in scraped_masked_order

    # Hop 2A: Calling /verify with scraped masked order ID -> 404
    assert client.get(f"/api/orders/{scraped_masked_order}/verify").status_code == 404

    # Hop 2B: Even if attacker somehow knew raw `out_trade_no`, calling /verify, /sandbox-pay,
    # /sandbox/pay/{no}, or unsigned /api/alipay/return WITHOUT `poll_token` / RSA2 signature MUST return 403!
    assert client.get(f"/api/orders/{real_order_no}/verify").status_code == 403
    assert client.get(f"/api/orders/{real_order_no}/verify?poll_token=forged_pt").status_code == 403
    assert client.post(f"/api/orders/{real_order_no}/sandbox-pay").status_code == 403
    assert client.get(f"/sandbox/pay/{real_order_no}").status_code == 403
    assert client.get(f"/api/alipay/return?out_trade_no={real_order_no}", follow_redirects=False).status_code == 403

    # Legitimate buyer presenting valid `poll_token` succeeds (200)
    ok_ver = client.get(f"/api/orders/{real_order_no}/verify", headers={"X-Poll-Token": real_poll_token})
    assert ok_ver.status_code == 200
    assert ok_ver.json()["unlocked"] is True


def test_34_http_402_payment_proof_direct_retry_and_post_refund_revocation(isolated_env):
    """
    [P1 Regression]: Autonomous HTTP 402 agent (`alipay-bot 402-buyer-pay`) flow:
    1. Requesting unpaid `/full` returns 402 challenge (`outTradeNo`, `pollToken`, `Payment-Needed`).
    2. Completing Alipay payment allows agent to directly retry `--resource-url` (`/full` & `/export.docx`)
       carrying ONLY `Payment-Proof: <trade_no>` (or `Payment-Proof: <pollToken>`) -> 200 OK without calling `/verify`!
    3. Also verifies auto-reconciliation via `alipay.trade.query` when webhook hasn't arrived yet.
    4. Once refunded, retrying with the exact same `Payment-Proof` (`trade_no` or `pollToken`) is rejected!
    """
    client: TestClient = isolated_env["client"]
    svc: ContractShieldService = isolated_env["service"]

    # Case A: Webhook settled -> retry `--resource-url` directly with `Payment-Proof: <trade_no>`
    s_a = SYNTHETIC_CONTRACT_SAMPLES[2]
    prev_a = client.post("/api/audits/preview", json={"title": s_a["title"], "text": s_a["content"]}).json()
    aid_a = prev_a["audit_id"]

    r402 = client.get(f"/api/audits/{aid_a}/full")
    assert r402.status_code == 402
    ch = r402.json()
    order_no_a = ch["outTradeNo"]
    poll_tok_a = ch["pollToken"]

    # Settle via signed Alipay notify_url webhook (simulating real Alipay backend callback without calling /verify)
    signed_notify = svc.gateway.build_sandbox_signed_notify(
        out_trade_no=order_no_a,
        total_amount=ch["totalAmount"],
        subject=ch["orderTitle"],
    )
    assert client.post("/api/alipay/notify", data=signed_notify).status_code == 200
    trade_no_a = signed_notify["trade_no"]

    # Agent directly retries `/full` and `/export.docx` with `Payment-Proof: <trade_no>` -> 200 OK!
    retry_full_by_tradeno = client.get(f"/api/audits/{aid_a}/full", headers={"Payment-Proof": trade_no_a})
    assert retry_full_by_tradeno.status_code == 200
    assert len(retry_full_by_tradeno.json()["all_findings"]) >= 4

    retry_docx_by_tradeno = client.get(f"/api/audits/{aid_a}/export.docx", headers={"Payment-Proof": trade_no_a})
    assert retry_docx_by_tradeno.status_code == 200
    assert len(retry_docx_by_tradeno.content) > 8_000

    # `Payment-Proof: <pollToken>` also works
    assert client.get(f"/api/audits/{aid_a}/full", headers={"Payment-Proof": poll_tok_a}).status_code == 200

    # Refund the order -> retrying with the SAME `Payment-Proof` (`trade_no` or `pollToken`) MUST be rejected!
    ref = client.post(
        f"/api/orders/{order_no_a}/refund",
        headers={"X-Poll-Token": poll_tok_a},
        json={"reason": "402智能体测试退单"},
    )
    assert ref.status_code == 200
    assert client.get(f"/api/audits/{aid_a}/full", headers={"Payment-Proof": trade_no_a}).status_code == 402
    assert client.get(f"/api/audits/{aid_a}/export.docx", headers={"Payment-Proof": poll_tok_a}).status_code == 402

    # Case B: Webhook delayed (order still WAIT_BUYER_PAY locally, but paid at gateway) ->
    # Agent retrying `/full` with `Payment-Proof: <pollToken>` auto-triggers `alipay.trade.query` & unlocks 200!
    prev_b = client.post("/api/audits/preview", json={"title": "延迟回调对账测试", "text": s_a["content"]}).json()
    ch_b = client.get(f"/api/audits/{prev_b['audit_id']}/full").json()
    svc.gateway.build_sandbox_signed_notify(
        out_trade_no=ch_b["outTradeNo"],
        total_amount=ch_b["totalAmount"],
        subject=ch_b["orderTitle"],
    )  # Marks sandbox gateway trade TRADE_SUCCESS WITHOUT calling /api/alipay/notify!
    auto_sync_resp = client.get(
        f"/api/audits/{prev_b['audit_id']}/full",
        headers={"Payment-Proof": ch_b["pollToken"]},
    )
    assert auto_sync_resp.status_code == 200
    assert auto_sync_resp.json()["unlocked"] is True


def test_35_p0_security_xss_escape_prod_admin_refund_and_ledger_idor_masking(isolated_env, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    """P0 Regressions: Sandbox cashier escapes XSS; prod blocks buyer self-refund; /api/ledger masks audit_id & title; multi-order preserves owner."""
    client: TestClient = isolated_env["client"]
    svc: ContractShieldService = isolated_env["service"]

    # 1. Stored/Reflected XSS in sandbox cashier HTML MUST be escaped
    xss_title = "<script>alert(1)</script>保密协议"
    prev = client.post(
        "/api/audits/preview",
        json={"title": xss_title, "text": SYNTHETIC_CONTRACT_SAMPLES[0]["content"]},
    ).json()
    ord1 = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "skill_pay"}).json()
    cashier_html = client.get(f"/sandbox/pay/{ord1['out_trade_no']}?pt={ord1['poll_token']}")
    assert cashier_html.status_code == 200
    assert "<script>alert(1)</script>" not in cashier_html.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in cashier_html.text

    # 2. Multi-order overwrite protection + ledger IDOR masking
    ord2 = client.post("/api/orders/create", json={"audit_id": prev["audit_id"], "plan_code": "token_pay"}).json()
    client.post(f"/api/orders/{ord1['out_trade_no']}/sandbox-pay", headers={"X-Poll-Token": ord1["poll_token"]})
    client.post(f"/api/orders/{ord2['out_trade_no']}/sandbox-pay", headers={"X-Poll-Token": ord2["poll_token"]})
    with svc._connect() as conn:
        owner = conn.execute("SELECT unlocked_by_ref FROM audits WHERE audit_id = ?", (prev["audit_id"],)).fetchone()["unlocked_by_ref"]
    assert owner == ord1["out_trade_no"]

    ledger = client.get("/api/ledger").json()
    ledger_blob = json.dumps(ledger, ensure_ascii=False)
    assert prev["audit_id"] not in ledger_blob
    assert xss_title not in ledger_blob

    # 3. Production / live_openapi blocks ordinary buyer self-refund (requires CONTRACTSHIELD_ADMIN_TOKEN)
    priv_b64, _ = generate_rsa2_keypair_b64()
    _, pub_b64 = generate_rsa2_keypair_b64()
    monkeypatch.setenv("AP_CURRENT_ENV", "prod")
    monkeypatch.setenv("AP_APP_ID", "2026000111222333")
    monkeypatch.setenv("AP_APP_KEY", priv_b64)
    monkeypatch.setenv("AP_PUB_KEY", pub_b64)
    monkeypatch.setenv("CONTRACTSHIELD_ADMIN_TOKEN", "cs-prod-admin-2026")
    prod_gw = AlipayGateway(local_base_url="https://contractshield.example.com")
    prod_svc = ContractShieldService(db_path=tmp_path / "prod_cs.db", gateway=prod_gw)
    prod_client = TestClient(create_app(service=prod_svc))

    p_prod = prod_client.post("/api/audits/preview", json={"title": "实盘合同", "text": SYNTHETIC_CONTRACT_SAMPLES[0]["content"]}).json()
    with prod_svc._connect() as conn:
        conn.execute(
            """INSERT INTO orders (out_trade_no, audit_id, plan_code, amount, subject, status,
               gateway_mode, qr_code_url, qr_image_data_uri, page_pay_url, wap_pay_url,
               poll_token, buyer_unlock_token, created_at)
               VALUES (?, ?, 'skill_pay', '9.90', 'test', 'TRADE_SUCCESS', 'live_openapi',
               'https://qr.alipay.com/cs', 'data:image/png;base64,AA==', 'https://openapi.alipay.com/cs',
               'https://openapi.alipay.com/cs', 'poll-cs-1', 'unlock-cs-1', '2026-11-27T00:00:00Z')""",
            ("CS_PROD_ORD_1", p_prod["audit_id"]),
        )
        conn.commit()
    r_drain = prod_client.post(
        "/api/orders/CS_PROD_ORD_1/refund",
        json={"reason": "buyer drain attempt", "unlock_token": "unlock-cs-1"},
    )
    assert r_drain.status_code == 403
    assert "PROD_ADMIN_TOKEN_REQUIRED_403" in r_drain.json()["detail"]


def test_36_mcp_sandbox_strict_sign_type_utc8_dotenv_and_bad_notify_400(isolated_env, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    """P1 Regressions: MCP export_docx_dir sandbox, strict sign_type, UTC+8 timestamp, .env loader, 400/404 handling."""
    client: TestClient = isolated_env["client"]
    svc: ContractShieldService = isolated_env["service"]
    from backend.alipay_gateway import ALIPAY_TZ_SHANGHAI, load_local_dotenv, rsa2_verify_notify

    # 1. UTC+8 Shanghai timestamp & .env loader
    params = svc.gateway._build_common_params("alipay.trade.query", {"out_trade_no": "CS1"})
    expected_prefix = __import__("datetime").datetime.now(ALIPAY_TZ_SHANGHAI).strftime("%Y-%m-%d")
    assert params["timestamp"].startswith(expected_prefix)
    env_file = tmp_path / ".env"
    env_file.write_text("CS14_DOTENV_OK='yes14'\n", encoding="utf-8")
    monkeypatch.delenv("CS14_DOTENV_OK", raising=False)
    assert load_local_dotenv(env_file) is True
    assert __import__("os").environ.get("CS14_DOTENV_OK") == "yes14"

    # 2. Missing sign_type MUST fail rsa2_verify_notify
    payload = {"out_trade_no": "CS2", "total_amount": "9.90", "trade_status": "TRADE_SUCCESS"}
    payload["sign"] = rsa2_sign(payload, svc.gateway._sandbox_server_private_key, exclude_sign_type=True)
    assert rsa2_verify_notify(payload, svc.gateway.alipay_public_key) is False

    # 3. Malformed total_amount -> HTTP 400; unknown signed return -> HTTP 404
    bad_notify = {
        "app_id": svc.gateway.app_id,
        "out_trade_no": "NO_CS_ORD",
        "trade_status": "TRADE_SUCCESS",
        "total_amount": "NaN-bad",
        "sign_type": "RSA2",
    }
    bad_notify["sign"] = rsa2_sign(bad_notify, svc.gateway._sandbox_server_private_key, exclude_sign_type=True)
    assert client.post("/api/alipay/notify", data=bad_notify).status_code == 400

    ret_unknown = {
        "app_id": svc.gateway.app_id,
        "out_trade_no": "UNKNOWN_CS_RET",
        "total_amount": "9.90",
        "sign_type": "RSA2",
    }
    ret_unknown["sign"] = rsa2_sign(ret_unknown, svc.gateway._sandbox_server_private_key, exclude_sign_type=True)
    assert client.get("/api/alipay/return", params=ret_unknown).status_code == 404

    # 4. MCP export_docx_dir blocks paths outside data/exports and tempdir
    mcp = ContractShieldMCPServer(service=svc)
    prev = client.post("/api/audits/preview", json={"title": "MCP测试", "text": SYNTHETIC_CONTRACT_SAMPLES[0]["content"]}).json()
    ord_res = mcp.call_tool("create_alipay_payment", {"audit_id": prev["audit_id"], "plan_code": "skill_pay"})
    with pytest.raises(PermissionError, match="SANDBOX_EXPORT_DIR_FORBIDDEN"):
        mcp.call_tool(
            "verify_payment_and_unlock",
            {
                "out_trade_no": ord_res["out_trade_no"],
                "sandbox_simulate_scan": True,
                "export_docx_dir": str(pathlib.Path.home() / ".ssh"),
            },
        )

