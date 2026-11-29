"""
ContractShield SkillPay — SQLite WAL Transactional Fulfillment & Hash-Chained Revenue Ledger.

Guarantees:
1. Strict Zero-Trust Paywall & Two-Hop Isolation:
   - Each order mints a buyer-session-only `poll_token` (`secrets.token_urlsafe(18)`), issued exclusively in
     `POST /api/orders/create` and the caller's own `HTTP 402` challenge.
   - `/verify`, `/sandbox-pay`, and `/sandbox/pay/{no}` strictly validate `poll_token` in constant time (`403` otherwise).
   - Public `/api/ledger` and `/api/audits/{id}` mask all `out_trade_no`, `source_out_trade_no`, `trade_no`, and `VPASS`
     identifiers (`CS202611****XXXX`, `20261125****XXXX`, `VPASS-****-XXXX`) and never expose `poll_token` or `unlock_token`.
   - HTTP 402 autonomous agents (`alipay-bot 402-buyer-pay`) can retry `/full` and `/export.docx` directly with
     `Payment-Proof` matching a settled (`TRADE_SUCCESS`, non-refunded) order's `poll_token` or `trade_no`.
2. Idempotent Webhook Settlement: Concurrent Alipay `notify_url` callbacks execute `BEGIN IMMEDIATE` atomic locks.
3. Cascading SLA Refund Closed Loop: `request_sla_refund` invokes `alipay.trade.refund`, revokes order entitlements,
   and cascade-revokes all cross-contract Vibe Pass redemptions.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import secrets
import sqlite3
import threading
from decimal import Decimal, ROUND_HALF_UP
from typing import Any

from backend.alipay_gateway import AlipayGateway
from backend.docx_exporter import build_redline_docx_bytes
from backend.rules_kb import MANDATORY_COMPLIANCE_DISCLAIMER, audit_contract_text

GENESIS_HASH = "0" * 64


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def _to_dec(val: str | Decimal | float | int) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def mask_pass_code(code: str | None) -> str | None:
    """Mask plaintext Vibe Pass code `VPASS-726A-EC45` -> `VPASS-****-EC45` for public views."""
    if not code:
        return None
    clean = str(code).strip()
    if len(clean) >= 10 and clean.startswith("VPASS-"):
        return f"VPASS-****-{clean[-4:]}"
    if len(clean) > 4:
        return f"****{clean[-4:]}"
    return "****"


def mask_trade_id(val: str | None) -> str | None:
    """Mask merchant `out_trade_no` or Alipay `trade_no` (`CS202611****8EFA`) for public views."""
    if not val:
        return None
    clean = str(val).strip()
    if len(clean) > 12:
        return f"{clean[:8]}****{clean[-4:]}"
    if len(clean) > 4:
        return f"{clean[:2]}****{clean[-2:]}"
    return "****"


def _extract_proof_candidates(raw_credential: str | None) -> list[str]:
    """Extract candidate proof strings from plain token or structured JSON `Payment-Proof` header."""
    if not raw_credential or not raw_credential.strip():
        return []
    raw = raw_credential.strip()
    candidates = [raw]
    if raw.startswith("{") and raw.endswith("}"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                for key in ("unlock_token", "unlockToken", "poll_token", "pollToken", "trade_no", "tradeNo", "proof"):
                    v = obj.get(key)
                    if isinstance(v, str) and v.strip():
                        candidates.append(v.strip())
        except json.JSONDecodeError:
            pass
    return candidates


class ContractShieldService:
    """Core transactional domain service unifying Audit, Alipay Cashier, Fulfillment, SLA Refund, and Ledger."""

    def __init__(
        self,
        db_path: str | pathlib.Path | None = None,
        gateway: AlipayGateway | None = None,
    ) -> None:
        resolved_path = pathlib.Path(
            db_path or os.getenv("CONTRACTSHIELD_DB_PATH", "data/contractshield_ledger.db")
        )
        resolved_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = resolved_path
        self.gateway = gateway or AlipayGateway()
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audits (
                    audit_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    category_label TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    desensitized_text TEXT NOT NULL,
                    pii_masked_count INTEGER NOT NULL DEFAULT 0,
                    pii_breakdown_json TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    safety_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    counts_json TEXT NOT NULL,
                    free_preview_json TEXT NOT NULL,
                    locked_stubs_json TEXT NOT NULL,
                    all_findings_json TEXT NOT NULL,
                    pricing_json TEXT NOT NULL,
                    unlocked INTEGER NOT NULL DEFAULT 0,
                    unlock_token TEXT,
                    unlocked_by_ref TEXT,
                    unlocked_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS orders (
                    out_trade_no TEXT PRIMARY KEY,
                    audit_id TEXT NOT NULL REFERENCES audits(audit_id),
                    plan_code TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    amount TEXT NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'CNY',
                    status TEXT NOT NULL,
                    poll_token TEXT NOT NULL,
                    trade_no TEXT,
                    buyer_logon_id TEXT,
                    gateway_mode TEXT NOT NULL,
                    qr_code_url TEXT NOT NULL,
                    qr_image_data_uri TEXT NOT NULL,
                    page_pay_url TEXT NOT NULL,
                    wap_pay_url TEXT NOT NULL,
                    token_breakdown_json TEXT,
                    pass_code_issued TEXT,
                    buyer_unlock_token TEXT,
                    simulate_sla_fault INTEGER NOT NULL DEFAULT 0,
                    refund_request_no TEXT,
                    refund_reason TEXT,
                    refunded_at TEXT,
                    notify_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    paid_at TEXT
                );

                CREATE TABLE IF NOT EXISTS pass_wallets (
                    pass_code TEXT PRIMARY KEY,
                    source_out_trade_no TEXT NOT NULL UNIQUE,
                    total_quota INTEGER NOT NULL,
                    remaining_quota INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ledger_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    out_trade_no TEXT NOT NULL,
                    audit_id TEXT NOT NULL,
                    plan_code TEXT NOT NULL,
                    delta_cny TEXT NOT NULL,
                    net_balance_after_cny TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _append_ledger_tx(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        out_trade_no: str,
        audit_id: str,
        plan_code: str,
        delta_cny: Decimal,
        detail: dict[str, Any],
    ) -> dict[str, Any]:
        last_row = conn.execute(
            "SELECT entry_hash, net_balance_after_cny FROM ledger_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = last_row["entry_hash"] if last_row else GENESIS_HASH
        prev_net = _to_dec(last_row["net_balance_after_cny"]) if last_row else Decimal("0.00")
        new_net = (prev_net + delta_cny).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

        created_at = _now_iso()
        event_id = f"LED-{dt.datetime.now().strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3).upper()}"
        delta_str = f"{delta_cny:+.2f}" if delta_cny != Decimal("0.00") else "0.00"
        net_str = f"{new_net:.2f}"
        detail_json = json.dumps(detail, ensure_ascii=False, sort_keys=True)

        canonical = f"{prev_hash}|{event_id}|{event_type}|{out_trade_no}|{audit_id}|{plan_code}|{delta_str}|{net_str}|{detail_json}|{created_at}"
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        conn.execute(
            """
            INSERT INTO ledger_events (
                event_id, event_type, out_trade_no, audit_id, plan_code,
                delta_cny, net_balance_after_cny, detail_json, prev_hash, entry_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event_type,
                out_trade_no,
                audit_id,
                plan_code,
                delta_str,
                net_str,
                detail_json,
                prev_hash,
                entry_hash,
                created_at,
            ),
        )
        return {
            "event_id": event_id,
            "event_type": event_type,
            "delta_cny": delta_str,
            "net_balance_after_cny": net_str,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "created_at": created_at,
        }

    # ------------------------------------------------------------------
    # 1. Free-Hook Risk Preview & Strict Public vs. Authorized Views
    # ------------------------------------------------------------------
    def create_audit_preview(
        self,
        *,
        text: str,
        title: str = "待审查商事合同",
        category_hint: str | None = None,
    ) -> dict[str, Any]:
        if not text or len(text.strip()) < 10:
            raise ValueError("合同正文不能为空且不少于 10 个字符。")

        scan = audit_contract_text(text=text, title=title, category_hint=category_hint)
        audit_id = f"AUD-{dt.datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
        created_at = _now_iso()

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO audits (
                    audit_id, title, category, category_label, content_sha256, desensitized_text,
                    pii_masked_count, pii_breakdown_json, risk_score, safety_score, risk_level,
                    counts_json, free_preview_json, locked_stubs_json, all_findings_json, pricing_json,
                    unlocked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    audit_id,
                    scan["title"],
                    scan["category"],
                    scan["category_label"],
                    scan["content_sha256"],
                    scan["desensitized_text"],
                    scan["pii_masked_count"],
                    json.dumps(scan["pii_breakdown"], ensure_ascii=False),
                    scan["risk_score"],
                    scan["safety_score"],
                    scan["risk_level"],
                    json.dumps(scan["counts"], ensure_ascii=False),
                    json.dumps(scan["free_preview_finding"], ensure_ascii=False),
                    json.dumps(scan["locked_finding_stubs"], ensure_ascii=False),
                    json.dumps(scan["all_findings"], ensure_ascii=False),
                    json.dumps(scan["pricing"], ensure_ascii=False),
                    created_at,
                ),
            )
            conn.execute("COMMIT")

        return self.get_audit_public_state(audit_id)

    def _build_audit_dict(self, row: sqlite3.Row, latest_order: sqlite3.Row | None, *, include_secret: bool) -> dict[str, Any]:
        unlocked = bool(row["unlocked"])
        raw_ref = row["unlocked_by_ref"]
        if not include_secret and raw_ref:
            safe_ref = (
                mask_pass_code(raw_ref)
                if str(raw_ref).startswith("VPASS-")
                else mask_trade_id(raw_ref)
            )
        else:
            safe_ref = raw_ref

        latest_dict = None
        if latest_order is not None:
            latest_dict = dict(latest_order)
            if not include_secret:
                if latest_dict.get("out_trade_no"):
                    latest_dict["out_trade_no"] = mask_trade_id(latest_dict["out_trade_no"])
                if latest_dict.get("trade_no"):
                    latest_dict["trade_no"] = mask_trade_id(latest_dict["trade_no"])
                if latest_dict.get("refund_request_no"):
                    latest_dict["refund_request_no"] = mask_trade_id(latest_dict["refund_request_no"])
                if latest_dict.get("pass_code_issued"):
                    latest_dict["pass_code_issued"] = mask_pass_code(latest_dict["pass_code_issued"])

        result: dict[str, Any] = {
            "audit_id": row["audit_id"],
            "title": row["title"],
            "category": row["category"],
            "category_label": row["category_label"],
            "content_sha256": row["content_sha256"],
            "pii_masked_count": row["pii_masked_count"],
            "pii_breakdown": json.loads(row["pii_breakdown_json"]),
            "risk_score": row["risk_score"],
            "safety_score": row["safety_score"],
            "risk_level": row["risk_level"],
            "counts": json.loads(row["counts_json"]),
            "free_preview_finding": json.loads(row["free_preview_json"]),
            "locked_finding_stubs": json.loads(row["locked_stubs_json"]),
            "pricing": json.loads(row["pricing_json"]),
            "unlocked": unlocked,
            "unlocked_by_ref": safe_ref,
            "unlocked_at": row["unlocked_at"],
            "latest_order": latest_dict,
            "disclaimer": MANDATORY_COMPLIANCE_DISCLAIMER,
            "created_at": row["created_at"],
        }
        if unlocked and include_secret and row["unlock_token"]:
            result["all_findings"] = json.loads(row["all_findings_json"])
            result["unlock_token"] = row["unlock_token"]
            result["docx_download_path"] = (
                f"/api/audits/{row['audit_id']}/export.docx?unlock_token={row['unlock_token']}"
            )
        return result

    def get_audit_public_state(self, audit_id: str) -> dict[str, Any]:
        """Public endpoint (`GET /api/audits/{audit_id}`): masks trade/pass IDs and never leaks secrets."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM audits WHERE audit_id = ?", (audit_id,)).fetchone()
            if not row:
                raise KeyError(f"Audit not found: {audit_id}")
            latest_order = conn.execute(
                "SELECT out_trade_no, plan_code, amount, status, trade_no, pass_code_issued, refund_request_no, refund_reason "
                "FROM orders WHERE audit_id = ? ORDER BY rowid DESC LIMIT 1",
                (audit_id,),
            ).fetchone()
        return self._build_audit_dict(row, latest_order, include_secret=False)

    def _authorize_audit_credential(self, audit_id: str, credential: str | None, *, trusted_internal: bool = False) -> sqlite3.Row:
        """
        Validate caller access to an unlocked audit via:
        1. `audits.unlock_token`, OR
        2. HTTP 402 `Payment-Proof` / `poll_token` matching a settled (`TRADE_SUCCESS`, non-refunded) order's
           `poll_token` or Alipay `trade_no` for this `audit_id` (auto-reconciling pending 402 orders via
           `alipay.trade.query` if needed!).
        """
        candidates = _extract_proof_candidates(credential)

        # Auto-reconcile if caller presents a valid poll_token for a pending WAIT_BUYER_PAY order on this audit
        if not trusted_internal and candidates:
            pending_to_sync: str | None = None
            with self._connect() as conn:
                pending_rows = conn.execute(
                    "SELECT out_trade_no, poll_token FROM orders WHERE audit_id = ? AND status = 'WAIT_BUYER_PAY'",
                    (audit_id,),
                ).fetchall()
                for pr in pending_rows:
                    if any(secrets.compare_digest(str(pr["poll_token"]), c) for c in candidates):
                        pending_to_sync = pr["out_trade_no"]
                        break
            if pending_to_sync:
                try:
                    self.verify_payment_and_unlock(pending_to_sync, internal_mcp=True)
                except Exception:
                    pass

        with self._connect() as conn:
            row = conn.execute("SELECT * FROM audits WHERE audit_id = ?", (audit_id,)).fetchone()
            if not row:
                raise KeyError(f"Audit not found: {audit_id}")
            if not row["unlocked"] or not row["unlock_token"]:
                raise PermissionError("PAYMENT_REQUIRED_402: 该合同尚未完成支付宝支付解锁。")
            if trusted_internal:
                return row
            if not candidates:
                raise PermissionError("INVALID_UNLOCK_TOKEN_403: 缺失解锁凭证或 HTTP 402 Payment-Proof。")

            # Check 1: Direct audit unlock_token match
            if any(secrets.compare_digest(str(row["unlock_token"]), c) for c in candidates):
                return row

            # Check 2: Settled (`TRADE_SUCCESS`, non-refunded) order poll_token or trade_no for this audit
            settled_orders = conn.execute(
                "SELECT poll_token, trade_no FROM orders WHERE audit_id = ? AND status = 'TRADE_SUCCESS'",
                (audit_id,),
            ).fetchall()
            for so in settled_orders:
                pt = str(so["poll_token"] or "")
                tn = str(so["trade_no"] or "")
                if pt and any(secrets.compare_digest(pt, c) for c in candidates):
                    return row
                if len(tn) >= 10 and any(secrets.compare_digest(tn, c) for c in candidates):
                    return row

        raise PermissionError("INVALID_UNLOCK_TOKEN_403: 解锁令牌或 Payment-Proof 无效、不匹配或订单已退款吊销。")

    def get_audit_authorized_state(
        self,
        audit_id: str,
        *,
        unlock_token: str | None = None,
        trusted_internal: bool = False,
    ) -> dict[str, Any]:
        row = self._authorize_audit_credential(
            audit_id, unlock_token, trusted_internal=trusted_internal
        )
        with self._connect() as conn:
            latest_order = conn.execute(
                "SELECT out_trade_no, plan_code, amount, status, trade_no, pass_code_issued, refund_request_no, refund_reason "
                "FROM orders WHERE audit_id = ? ORDER BY rowid DESC LIMIT 1",
                (audit_id,),
            ).fetchone()
        return self._build_audit_dict(row, latest_order, include_secret=True)

    # ------------------------------------------------------------------
    # 2. Create Alipay Payment Order (Mints Session-Bound `poll_token`)
    # ------------------------------------------------------------------
    def create_payment_order(
        self,
        *,
        audit_id: str,
        plan_code: str = "skill_pay",
        channel: str = "qr_precreate",
        simulate_sla_fault: bool = False,
    ) -> dict[str, Any]:
        if plan_code not in ("skill_pay", "token_pay", "vibe_pass"):
            raise ValueError(f"Unsupported plan_code: {plan_code}")

        with self._lock, self._connect() as conn:
            audit_row = conn.execute("SELECT * FROM audits WHERE audit_id = ?", (audit_id,)).fetchone()
            if not audit_row:
                raise KeyError(f"Audit not found: {audit_id}")

            pricing = json.loads(audit_row["pricing_json"])
            plan_info = pricing[plan_code]
            amount_str = f"{_to_dec(plan_info['amount']):.2f}"
            subject = f"契卫AI-{plan_info['track_badge'].split('·')[0].strip()}-{audit_row['title'][:28]}"
            out_trade_no = f"CS{dt.datetime.now().strftime('%Y%m%d%H%M%S')}{secrets.token_hex(4).upper()}"
            poll_token = secrets.token_urlsafe(18)

            gw_order = self.gateway.create_order(
                out_trade_no=out_trade_no,
                total_amount=amount_str,
                subject=subject,
                channel=channel,
                poll_token=poll_token,
            )
            token_bd_json = (
                json.dumps(plan_info.get("token_breakdown"), ensure_ascii=False)
                if plan_code == "token_pay"
                else None
            )
            created_at = _now_iso()

            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO orders (
                    out_trade_no, audit_id, plan_code, subject, amount, currency, status, poll_token,
                    gateway_mode, qr_code_url, qr_image_data_uri, page_pay_url, wap_pay_url,
                    token_breakdown_json, simulate_sla_fault, created_at
                ) VALUES (?, ?, ?, ?, ?, 'CNY', 'WAIT_BUYER_PAY', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    out_trade_no,
                    audit_id,
                    plan_code,
                    subject,
                    amount_str,
                    poll_token,
                    gw_order["gateway_mode"],
                    gw_order["qr_code_url"],
                    gw_order["qr_image_data_uri"],
                    gw_order["page_pay_url"],
                    gw_order["wap_pay_url"],
                    token_bd_json,
                    1 if simulate_sla_fault else 0,
                    created_at,
                ),
            )
            self._append_ledger_tx(
                conn,
                event_type="ORDER_CREATED",
                out_trade_no=out_trade_no,
                audit_id=audit_id,
                plan_code=plan_code,
                delta_cny=Decimal("0.00"),
                detail={
                    "subject": subject,
                    "payable_cny": amount_str,
                    "gateway_mode": gw_order["gateway_mode"],
                    "simulate_sla_fault": simulate_sla_fault,
                },
            )
            conn.execute("COMMIT")

        return self.get_order_detail(out_trade_no, include_poll_token=True)

    def _assert_valid_poll_token(
        self,
        out_trade_no: str,
        poll_token: str | None,
        *,
        internal_mcp: bool = False,
    ) -> sqlite3.Row:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM orders WHERE out_trade_no = ?", (out_trade_no,)).fetchone()
            if not row:
                raise KeyError(f"Order not found: {out_trade_no}")
            if not internal_mcp:
                if not poll_token or not secrets.compare_digest(str(row["poll_token"]), str(poll_token).strip()):
                    raise PermissionError(
                        "INVALID_POLL_TOKEN_403: 缺失或无效的订单轮询令牌 poll_token，禁止越权查单或模拟支付。"
                    )
            return row

    def get_order_detail(
        self,
        out_trade_no: str,
        *,
        include_secrets: bool = False,
        include_poll_token: bool = False,
    ) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM orders WHERE out_trade_no = ?", (out_trade_no,)).fetchone()
            if not row:
                raise KeyError(f"Order not found: {out_trade_no}")
            pass_wallet = None
            if row["pass_code_issued"]:
                pw = conn.execute(
                    "SELECT * FROM pass_wallets WHERE pass_code = ?", (row["pass_code_issued"],)
                ).fetchone()
                if pw:
                    pw_dict = dict(pw)
                    if not include_secrets:
                        pw_dict["pass_code"] = mask_pass_code(pw_dict["pass_code"])
                        pw_dict["source_out_trade_no"] = mask_trade_id(pw_dict["source_out_trade_no"])
                    pass_wallet = pw_dict

        res = dict(row)
        res.pop("buyer_unlock_token", None)
        if not include_poll_token:
            res.pop("poll_token", None)
        if not include_secrets and res.get("pass_code_issued"):
            res["pass_code_issued"] = mask_pass_code(res["pass_code_issued"])
        res["token_breakdown"] = (
            json.loads(row["token_breakdown_json"]) if row["token_breakdown_json"] else None
        )
        res.pop("token_breakdown_json", None)
        res["simulate_sla_fault"] = bool(row["simulate_sla_fault"])
        res["pass_wallet"] = pass_wallet
        return res

    def verify_sandbox_page_access(self, out_trade_no: str, *, poll_token: str | None) -> dict[str, Any]:
        self._assert_valid_poll_token(out_trade_no, poll_token, internal_mcp=False)
        return self.get_order_detail(out_trade_no, include_secrets=False, include_poll_token=True)

    # ------------------------------------------------------------------
    # 3. RSA2 Webhook Verification & Idempotent Fulfillment + Auto-SLA
    # ------------------------------------------------------------------
    def process_alipay_notify(self, notify_params: dict[str, Any]) -> dict[str, Any]:
        if not self.gateway.verify_notify_payload(notify_params):
            raise PermissionError("INVALID_ALIPAY_RSA2_SIGNATURE: 支付宝异步通知 RSA2 验签失败，拒绝入账解锁！")

        out_trade_no = str(notify_params.get("out_trade_no", "")).strip()
        trade_status = str(notify_params.get("trade_status", "")).strip()
        trade_no = str(notify_params.get("trade_no", "")).strip() or None
        buyer_logon_id = str(notify_params.get("buyer_logon_id", "")).strip() or "alipay_buyer"
        try:
            notified_amount = _to_dec(notify_params.get("total_amount", "0.00"))
        except Exception as exc:
            raise ValueError(f"INVALID_TOTAL_AMOUNT: 无法解析支付宝回调金额 {notify_params.get('total_amount')!r}") from exc

        if not out_trade_no:
            raise ValueError("Missing out_trade_no in notify payload")

        return self._settle_verified_trade(
            out_trade_no=out_trade_no,
            trade_status=trade_status,
            trade_no=trade_no,
            buyer_logon_id=buyer_logon_id,
            verified_amount=notified_amount,
            source="notify_webhook",
        )

    def _settle_verified_trade(
        self,
        *,
        out_trade_no: str,
        trade_status: str,
        trade_no: str | None,
        buyer_logon_id: str | None,
        verified_amount: Decimal,
        source: str,
    ) -> dict[str, Any]:
        if trade_status not in ("TRADE_SUCCESS", "TRADE_FINISHED"):
            return {"status": "ignored", "reason": f"Non-final trade_status={trade_status}"}

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            order_row = conn.execute(
                "SELECT * FROM orders WHERE out_trade_no = ?", (out_trade_no,)
            ).fetchone()
            if not order_row:
                conn.execute("ROLLBACK")
                raise KeyError(f"Order not found: {out_trade_no}")

            expected_amount = _to_dec(order_row["amount"])
            if verified_amount != expected_amount:
                conn.execute("ROLLBACK")
                raise ValueError(
                    f"ORDER_AMOUNT_TAMPERED: expected ¥{expected_amount:.2f}, got ¥{verified_amount:.2f}"
                )

            if order_row["status"] in ("TRADE_SUCCESS", "REFUNDED_SLA"):
                conn.execute(
                    "UPDATE orders SET notify_count = notify_count + 1 WHERE out_trade_no = ?",
                    (out_trade_no,),
                )
                conn.execute("COMMIT")
                return {
                    "idempotent_replay": True,
                    "out_trade_no": out_trade_no,
                    "order_status": order_row["status"],
                    "audit_id": order_row["audit_id"],
                    "unlock_token": order_row["buyer_unlock_token"],
                    "pass_code_issued": order_row["pass_code_issued"],
                }

            audit_row = conn.execute(
                "SELECT * FROM audits WHERE audit_id = ?", (order_row["audit_id"],)
            ).fetchone()
            if not audit_row:
                conn.execute("ROLLBACK")
                raise KeyError(f"Audit missing for order {out_trade_no}")

            now_str = _now_iso()
            self._append_ledger_tx(
                conn,
                event_type="PAYMENT_SETTLED",
                out_trade_no=out_trade_no,
                audit_id=order_row["audit_id"],
                plan_code=order_row["plan_code"],
                delta_cny=expected_amount,
                detail={
                    "trade_no": trade_no,
                    "buyer_logon_id": buyer_logon_id,
                    "verification_source": source,
                },
            )

            audit_dict_for_doc = {
                "audit_id": audit_row["audit_id"],
                "title": audit_row["title"],
                "category_label": audit_row["category_label"],
                "risk_score": audit_row["risk_score"],
                "risk_level": audit_row["risk_level"],
                "pii_masked_count": audit_row["pii_masked_count"],
                "all_findings": json.loads(audit_row["all_findings_json"]),
                "desensitized_text": audit_row["desensitized_text"],
            }
            order_dict_for_doc = {
                "out_trade_no": out_trade_no,
                "trade_no": trade_no,
                "amount": order_row["amount"],
                "plan_code": order_row["plan_code"],
            }

            try:
                docx_bytes = build_redline_docx_bytes(
                    audit_dict_for_doc,
                    order_dict_for_doc,
                    simulate_fault=bool(order_row["simulate_sla_fault"]),
                )
                if len(docx_bytes) < 512:
                    raise RuntimeError("SLA_CORRUPT_DOCX: 生成修订文档体积异常")
            except Exception as fulfillment_exc:
                refund_req_no = f"SLAREF-{out_trade_no}"
                refund_reason = f"SLA履约异常自动原路全额退款：{fulfillment_exc}"
                gw_refund = self.gateway.refund_trade(
                    out_trade_no=out_trade_no,
                    refund_amount=f"{expected_amount:.2f}",
                    out_request_no=refund_req_no,
                    refund_reason=refund_reason,
                )
                conn.execute(
                    """
                    UPDATE orders
                    SET status = 'REFUNDED_SLA',
                        trade_no = ?,
                        buyer_logon_id = ?,
                        paid_at = ?,
                        refund_request_no = ?,
                        refund_reason = ?,
                        refunded_at = ?,
                        notify_count = notify_count + 1
                    WHERE out_trade_no = ?
                    """,
                    (
                        trade_no or gw_refund.get("trade_no"),
                        buyer_logon_id,
                        now_str,
                        refund_req_no,
                        refund_reason,
                        now_str,
                        out_trade_no,
                    ),
                )
                self._append_ledger_tx(
                    conn,
                    event_type="SLA_AUTO_REFUND",
                    out_trade_no=out_trade_no,
                    audit_id=order_row["audit_id"],
                    plan_code=order_row["plan_code"],
                    delta_cny=-expected_amount,
                    detail={
                        "refund_request_no": refund_req_no,
                        "refund_reason": refund_reason,
                        "alipay_refund_code": gw_refund.get("code"),
                        "fund_change": gw_refund.get("fund_change"),
                    },
                )
                conn.execute("COMMIT")
                return {
                    "idempotent_replay": False,
                    "sla_auto_refund_triggered": True,
                    "out_trade_no": out_trade_no,
                    "order_status": "REFUNDED_SLA",
                    "refund_reason": refund_reason,
                    "refund_receipt": gw_refund,
                }

            # Preserve original unlock owner when audit was already unlocked by an earlier paid order
            existing_unlocked = bool(audit_row["unlocked"] and audit_row["unlocked_by_ref"])
            unlock_token = audit_row["unlock_token"] or secrets.token_urlsafe(24)
            owner_ref = str(audit_row["unlocked_by_ref"]) if existing_unlocked else out_trade_no
            pass_code_issued: str | None = None
            if order_row["plan_code"] == "vibe_pass":
                pass_code_issued = f"VPASS-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
                expires_at = (
                    dt.datetime.now(dt.timezone.utc).astimezone() + dt.timedelta(days=30)
                ).isoformat(timespec="seconds")
                conn.execute(
                    """
                    INSERT INTO pass_wallets (
                        pass_code, source_out_trade_no, total_quota, remaining_quota, status, expires_at, created_at
                    ) VALUES (?, ?, 10, 9, 'ACTIVE', ?, ?)
                    """,
                    (pass_code_issued, out_trade_no, expires_at, now_str),
                )

            conn.execute(
                """
                UPDATE orders
                SET status = 'TRADE_SUCCESS',
                    trade_no = ?,
                    buyer_logon_id = ?,
                    pass_code_issued = ?,
                    buyer_unlock_token = ?,
                    paid_at = ?,
                    notify_count = notify_count + 1
                WHERE out_trade_no = ?
                """,
                (trade_no, buyer_logon_id, pass_code_issued, unlock_token, now_str, out_trade_no),
            )
            if not existing_unlocked:
                conn.execute(
                    """
                    UPDATE audits
                    SET unlocked = 1,
                        unlock_token = ?,
                        unlocked_by_ref = ?,
                        unlocked_at = ?
                    WHERE audit_id = ?
                    """,
                    (unlock_token, owner_ref, now_str, order_row["audit_id"]),
                )
            conn.execute("COMMIT")

        return {
            "idempotent_replay": False,
            "sla_auto_refund_triggered": False,
            "out_trade_no": out_trade_no,
            "order_status": "TRADE_SUCCESS",
            "audit_id": order_row["audit_id"],
            "unlock_token": unlock_token,
            "pass_code_issued": pass_code_issued,
        }

    # ------------------------------------------------------------------
    # 4. Sandbox Scan Pay + Active Query Poll (Requires `poll_token`)
    # ------------------------------------------------------------------
    def simulate_sandbox_scan_and_callback(
        self,
        out_trade_no: str,
        *,
        poll_token: str | None = None,
        internal_mcp: bool = False,
        buyer_logon_id: str = "payathon_judge***@alipay.example",
    ) -> dict[str, Any]:
        if self.gateway.mode != "local_sandbox" or self.gateway.current_env == "prod":
            raise PermissionError("SANDBOX_DISABLED_IN_PROD: 生产环境严格禁用沙箱模拟支付。")

        order_row = self._assert_valid_poll_token(out_trade_no, poll_token, internal_mcp=internal_mcp)
        signed_notify = self.gateway.build_sandbox_signed_notify(
            out_trade_no=out_trade_no,
            total_amount=order_row["amount"],
            subject=order_row["subject"],
            buyer_logon_id=buyer_logon_id,
        )
        settlement = self.process_alipay_notify(signed_notify)
        if settlement.get("order_status") == "TRADE_SUCCESS":
            audit_state = self.get_audit_authorized_state(order_row["audit_id"], trusted_internal=True)
        else:
            audit_state = self.get_audit_public_state(order_row["audit_id"])
        return {
            "sandbox_signed_notify": {
                "out_trade_no": signed_notify["out_trade_no"],
                "trade_no": signed_notify["trade_no"],
                "trade_status": signed_notify["trade_status"],
                "sign_type": signed_notify["sign_type"],
                "sign_prefix": signed_notify["sign"][:36] + "...",
            },
            "settlement": settlement,
            "audit_state": audit_state,
        }

    def verify_payment_and_unlock(
        self,
        out_trade_no: str,
        *,
        poll_token: str | None = None,
        internal_mcp: bool = False,
    ) -> dict[str, Any]:
        """
        Poll local order status + fallback active `alipay.trade.query` reconciliation.
        Requires valid buyer `poll_token` (unless `internal_mcp=True`), blocking two-hop ledger scraping!
        """
        order_row = self._assert_valid_poll_token(out_trade_no, poll_token, internal_mcp=internal_mcp)
        if order_row["status"] == "WAIT_BUYER_PAY":
            remote = self.gateway.query_trade(out_trade_no)
            if remote.get("code") == "10000" and remote.get("trade_status") in ("TRADE_SUCCESS", "TRADE_FINISHED"):
                self._settle_verified_trade(
                    out_trade_no=out_trade_no,
                    trade_status=remote["trade_status"],
                    trade_no=remote.get("trade_no"),
                    buyer_logon_id=remote.get("buyer_logon_id"),
                    verified_amount=_to_dec(remote.get("total_amount") or "0.00"),
                    source="active_trade_query",
                )

        is_paid = self._is_order_paid_and_unlocked(out_trade_no)
        refreshed_order = self.get_order_detail(
            out_trade_no,
            include_secrets=is_paid,
            include_poll_token=True,
        )
        if refreshed_order["status"] == "TRADE_SUCCESS":
            try:
                audit_state = self.get_audit_authorized_state(refreshed_order["audit_id"], trusted_internal=True)
            except PermissionError:
                audit_state = self.get_audit_public_state(refreshed_order["audit_id"])
        else:
            audit_state = self.get_audit_public_state(refreshed_order["audit_id"])

        return {
            "order": refreshed_order,
            "audit": audit_state,
            "unlocked": audit_state["unlocked"],
        }

    def _is_order_paid_and_unlocked(self, out_trade_no: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT status FROM orders WHERE out_trade_no = ?", (out_trade_no,)).fetchone()
            return bool(row and row["status"] == "TRADE_SUCCESS")

    # ------------------------------------------------------------------
    # 5. Vibe Pass Quota Redemption (with UTC Expiration Guard)
    # ------------------------------------------------------------------
    def redeem_vibe_pass(self, *, audit_id: str, pass_code: str) -> dict[str, Any]:
        clean_code = pass_code.strip().upper()
        if "*" in clean_code:
            raise PermissionError("INVALID_MASKED_PASS_403: 脱敏掩码通行证不可用于核销，请输入购买时下发的完整通行证码。")

        now_utc = dt.datetime.now(dt.timezone.utc)
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            audit_row = conn.execute("SELECT * FROM audits WHERE audit_id = ?", (audit_id,)).fetchone()
            if not audit_row:
                conn.execute("ROLLBACK")
                raise KeyError(f"Audit not found: {audit_id}")

            pw = conn.execute(
                "SELECT * FROM pass_wallets WHERE pass_code = ?", (clean_code,)
            ).fetchone()
            if not pw or pw["status"] != "ACTIVE":
                conn.execute("ROLLBACK")
                raise PermissionError("PASS_INACTIVE_403: 通行证不存在或已因退款失效。")

            try:
                expires_dt = dt.datetime.fromisoformat(str(pw["expires_at"]))
                if expires_dt.tzinfo is None:
                    expires_dt = expires_dt.replace(tzinfo=dt.timezone.utc)
                else:
                    expires_dt = expires_dt.astimezone(dt.timezone.utc)
            except ValueError as exc:
                conn.execute("ROLLBACK")
                raise PermissionError("PASS_EXPIRY_INVALID_403: 通行证有效期格式异常。") from exc

            if expires_dt <= now_utc:
                conn.execute("ROLLBACK")
                raise PermissionError("PASS_EXPIRED_403: 通行证已超过 30 天有效期，请重新开通。")

            if audit_row["unlocked"]:
                if audit_row["unlocked_by_ref"] == clean_code:
                    conn.execute("COMMIT")
                    return self.get_audit_authorized_state(audit_id, trusted_internal=True)
                conn.execute("ROLLBACK")
                raise PermissionError("ALREADY_UNLOCKED_BY_OTHER_403: 该合同已由其他订单解锁。")

            if pw["remaining_quota"] <= 0:
                conn.execute("ROLLBACK")
                raise PermissionError("PASS_EXHAUSTED_403: 通行证剩余精审次数已用尽，请重新购买。")

            now_str = _now_iso()
            unlock_token = secrets.token_urlsafe(24)
            new_quota = pw["remaining_quota"] - 1
            conn.execute(
                "UPDATE pass_wallets SET remaining_quota = ? WHERE pass_code = ?",
                (new_quota, clean_code),
            )
            conn.execute(
                """
                UPDATE audits
                SET unlocked = 1, unlock_token = ?, unlocked_by_ref = ?, unlocked_at = ?
                WHERE audit_id = ?
                """,
                (unlock_token, clean_code, now_str, audit_id),
            )
            self._append_ledger_tx(
                conn,
                event_type="PASS_REDEEMED",
                out_trade_no=pw["source_out_trade_no"],
                audit_id=audit_id,
                plan_code="vibe_pass",
                delta_cny=Decimal("0.00"),
                detail={
                    "pass_code_masked": mask_pass_code(clean_code),
                    "remaining_quota": new_quota,
                },
            )
            conn.execute("COMMIT")

        return self.get_audit_authorized_state(audit_id, trusted_internal=True)

    # ------------------------------------------------------------------
    # 6. Authenticated Post-Payment SLA Refund + Cascade Pass Revocation
    # ------------------------------------------------------------------
    def request_sla_refund(
        self,
        *,
        out_trade_no: str,
        reason: str = "SLA超时或交付异议原路全额退款",
        unlock_token: str | None = None,
        admin_token: str | None = None,
        internal_mcp: bool = False,
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            order_row = conn.execute(
                "SELECT * FROM orders WHERE out_trade_no = ?", (out_trade_no,)
            ).fetchone()
            if not order_row:
                conn.execute("ROLLBACK")
                raise KeyError(f"Order not found: {out_trade_no}")

            if not internal_mcp:
                env_admin = os.getenv("CONTRACTSHIELD_ADMIN_TOKEN", "").strip()
                is_admin_ok = bool(
                    env_admin
                    and admin_token
                    and secrets.compare_digest(env_admin, str(admin_token).strip())
                )
                is_live_or_prod = (
                    self.gateway.mode == "live_openapi"
                    or self.gateway.current_env == "prod"
                    or os.getenv("AP_CURRENT_ENV", "sandbox").strip().lower() == "prod"
                    or str(order_row["gateway_mode"] or "") == "live_openapi"
                )
                if is_live_or_prod:
                    if not is_admin_ok:
                        conn.execute("ROLLBACK")
                        raise PermissionError(
                            "PROD_ADMIN_TOKEN_REQUIRED_403: 生产/实盘环境人工退单强制要求管理员令牌 CONTRACTSHIELD_ADMIN_TOKEN，"
                            "严禁公网买方下载 Word 修订稿或消耗通行证后凭订单令牌自助全额退款！"
                        )
                else:
                    expected_buyer_tok = order_row["buyer_unlock_token"]
                    expected_poll_tok = order_row["poll_token"]
                    is_buyer_ok = bool(
                        unlock_token
                        and (
                            (expected_buyer_tok and secrets.compare_digest(str(expected_buyer_tok), str(unlock_token).strip()))
                            or (expected_poll_tok and secrets.compare_digest(str(expected_poll_tok), str(unlock_token).strip()))
                        )
                    )
                    if not (is_admin_ok or is_buyer_ok):
                        conn.execute("ROLLBACK")
                        raise PermissionError(
                            "UNAUTHORIZED_REFUND_403: 拒绝未授权退单，必须提供买方有效 unlock_token / poll_token 或管理员 CONTRACTSHIELD_ADMIN_TOKEN。"
                        )

            if order_row["status"] == "REFUNDED_SLA":
                conn.execute("COMMIT")
                return {
                    "idempotent_replay": True,
                    "out_trade_no": out_trade_no,
                    "status": "REFUNDED_SLA",
                    "refund_request_no": order_row["refund_request_no"],
                    "refund_reason": order_row["refund_reason"],
                }

            if order_row["status"] != "TRADE_SUCCESS":
                conn.execute("ROLLBACK")
                raise PermissionError(f"ORDER_NOT_REFUNDABLE_409: 仅已支付成功订单可发起退款（当前状态：{order_row['status']}）。")

            refund_amount = _to_dec(order_row["amount"])
            refund_req_no = f"REF-{out_trade_no}"
            gw_refund = self.gateway.refund_trade(
                out_trade_no=out_trade_no,
                refund_amount=f"{refund_amount:.2f}",
                out_request_no=refund_req_no,
                refund_reason=reason,
            )
            if not gw_refund.get("ok"):
                conn.execute("ROLLBACK")
                raise RuntimeError(f"Alipay refund failed: {gw_refund.get('msg')}")

            now_str = _now_iso()
            conn.execute(
                """
                UPDATE orders
                SET status = 'REFUNDED_SLA',
                    refund_request_no = ?,
                    refund_reason = ?,
                    refunded_at = ?
                WHERE out_trade_no = ?
                """,
                (refund_req_no, reason, now_str, out_trade_no),
            )
            conn.execute(
                """
                UPDATE audits
                SET unlocked = 0, unlock_token = NULL
                WHERE audit_id = ? AND unlocked_by_ref = ?
                """,
                (order_row["audit_id"], out_trade_no),
            )
            revoked_pass_audits = 0
            if order_row["pass_code_issued"]:
                pass_code = order_row["pass_code_issued"]
                conn.execute(
                    "UPDATE pass_wallets SET status = 'REVOKED_REFUND', remaining_quota = 0 WHERE pass_code = ?",
                    (pass_code,),
                )
                cur = conn.execute(
                    "UPDATE audits SET unlocked = 0, unlock_token = NULL WHERE unlocked_by_ref = ?",
                    (pass_code,),
                )
                revoked_pass_audits = cur.rowcount

            ledger_entry = self._append_ledger_tx(
                conn,
                event_type="SLA_AUTO_REFUND",
                out_trade_no=out_trade_no,
                audit_id=order_row["audit_id"],
                plan_code=order_row["plan_code"],
                delta_cny=-refund_amount,
                detail={
                    "refund_request_no": refund_req_no,
                    "refund_reason": reason,
                    "alipay_refund_code": gw_refund.get("code"),
                    "fund_change": gw_refund.get("fund_change"),
                    "cascade_revoked_pass_audits": revoked_pass_audits,
                },
            )
            conn.execute("COMMIT")

        return {
            "idempotent_replay": False,
            "out_trade_no": out_trade_no,
            "status": "REFUNDED_SLA",
            "refund_amount": f"{refund_amount:.2f}",
            "refund_request_no": refund_req_no,
            "refund_reason": reason,
            "cascade_revoked_pass_audits": revoked_pass_audits,
            "gateway_receipt": gw_refund,
            "ledger_entry": ledger_entry,
        }

    # ------------------------------------------------------------------
    # 7. Paywall & Bearer / HTTP 402 Payment-Proof Protected .docx Export
    # ------------------------------------------------------------------
    def export_unlocked_docx(self, *, audit_id: str, unlock_token: str | None = None) -> tuple[str, bytes]:
        row = self._authorize_audit_credential(
            audit_id, unlock_token, trusted_internal=False
        )
        with self._connect() as conn:
            order_row = conn.execute(
                "SELECT out_trade_no, trade_no, amount, plan_code FROM orders WHERE out_trade_no = ?",
                (row["unlocked_by_ref"],),
            ).fetchone()

        audit_dict = {
            "audit_id": row["audit_id"],
            "title": row["title"],
            "category_label": row["category_label"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "pii_masked_count": row["pii_masked_count"],
            "all_findings": json.loads(row["all_findings_json"]),
            "desensitized_text": row["desensitized_text"],
        }
        order_dict = dict(order_row) if order_row else None
        docx_bytes = build_redline_docx_bytes(audit_dict, order_dict)
        safe_filename = f"ContractShield_{audit_id}_红线修订稿.docx"
        return safe_filename, docx_bytes

    # ------------------------------------------------------------------
    # 8. Revenue Ledger Summary (Full Masking of All Trade & Pass IDs)
    # ------------------------------------------------------------------
    def get_revenue_ledger(self, limit: int = 30) -> dict[str, Any]:
        with self._connect() as conn:
            events_asc = conn.execute("SELECT * FROM ledger_events ORDER BY seq ASC").fetchall()
            orders = conn.execute("SELECT * FROM orders ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
            passes = conn.execute("SELECT * FROM pass_wallets ORDER BY rowid DESC LIMIT 10").fetchall()

        expected_prev = GENESIS_HASH
        chain_valid = True
        gross_settled = Decimal("0.00")
        refunded_total = Decimal("0.00")
        by_track: dict[str, Decimal] = {
            "skill_pay": Decimal("0.00"),
            "token_pay": Decimal("0.00"),
            "vibe_pass": Decimal("0.00"),
        }

        for ev in events_asc:
            canonical = (
                f"{ev['prev_hash']}|{ev['event_id']}|{ev['event_type']}|{ev['out_trade_no']}|"
                f"{ev['audit_id']}|{ev['plan_code']}|{ev['delta_cny']}|{ev['net_balance_after_cny']}|"
                f"{ev['detail_json']}|{ev['created_at']}"
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if ev["prev_hash"] != expected_prev or recomputed != ev["entry_hash"]:
                chain_valid = False
            expected_prev = ev["entry_hash"]

            delta = _to_dec(ev["delta_cny"])
            if ev["event_type"] == "PAYMENT_SETTLED":
                gross_settled += delta
                if ev["plan_code"] in by_track:
                    by_track[ev["plan_code"]] += delta
            elif ev["event_type"] == "SLA_AUTO_REFUND":
                refunded_total += abs(delta)
                if ev["plan_code"] in by_track:
                    by_track[ev["plan_code"]] += delta

        net_revenue = (gross_settled - refunded_total).quantize(Decimal("0.01"))
        paid_count = sum(1 for o in orders if o["status"] == "TRADE_SUCCESS")
        refund_count = sum(1 for o in orders if o["status"] == "REFUNDED_SLA")

        recent_events: list[dict[str, Any]] = []
        for ev in reversed(events_asc[-limit:]):
            det = dict(json.loads(ev["detail_json"]))
            if det.get("trade_no"):
                det["trade_no"] = mask_trade_id(det["trade_no"])
            if det.get("refund_request_no"):
                det["refund_request_no"] = mask_trade_id(det["refund_request_no"])
            recent_events.append(
                {
                    "seq": ev["seq"],
                    "event_id": ev["event_id"],
                    "event_type": ev["event_type"],
                    "out_trade_no": mask_trade_id(ev["out_trade_no"]),
                    "audit_id": mask_trade_id(ev["audit_id"]),
                    "plan_code": ev["plan_code"],
                    "delta_cny": ev["delta_cny"],
                    "net_balance_after_cny": ev["net_balance_after_cny"],
                    "detail": det,
                    "entry_hash_short": ev["entry_hash"][:16],
                    "created_at": ev["created_at"],
                }
            )

        return {
            "gateway": self.gateway.runtime_metadata(),
            "summary": {
                "currency": "CNY",
                "gross_settled_cny": f"{gross_settled:.2f}",
                "sla_refunded_cny": f"{refunded_total:.2f}",
                "net_revenue_cny": f"{net_revenue:.2f}",
                "paid_orders_count": paid_count,
                "sla_refund_orders_count": refund_count,
                "total_ledger_events": len(events_asc),
                "hash_chain_integrity_verified": chain_valid,
                "latest_chain_head_hash": expected_prev[:24],
                "net_by_track_cny": {k: f"{v:.2f}" for k, v in by_track.items()},
            },
            "recent_orders": [
                {
                    "out_trade_no": mask_trade_id(o["out_trade_no"]),
                    "audit_id": mask_trade_id(o["audit_id"]),
                    "plan_code": o["plan_code"],
                    "subject": f"契卫 AI 合同合规精审（{o['plan_code']}·客户标题已脱敏）",
                    "amount": o["amount"],
                    "status": o["status"],
                    "trade_no": mask_trade_id(o["trade_no"]),
                    "pass_code_issued": mask_pass_code(o["pass_code_issued"]),
                    "notify_count": o["notify_count"],
                    "refund_reason": o["refund_reason"],
                    "created_at": o["created_at"],
                    "paid_at": o["paid_at"],
                }
                for o in orders
            ],
            "active_passes": [
                {
                    "pass_code": mask_pass_code(p["pass_code"]),
                    "source_out_trade_no": mask_trade_id(p["source_out_trade_no"]),
                    "total_quota": p["total_quota"],
                    "remaining_quota": p["remaining_quota"],
                    "status": p["status"],
                    "expires_at": p["expires_at"],
                    "created_at": p["created_at"],
                }
                for p in passes
            ],
            "ledger_events": recent_events,
        }
