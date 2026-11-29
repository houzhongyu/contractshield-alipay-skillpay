"""
ContractShield SkillPay — Dual-Mode Alipay Payment Gateway.

1. Production / Alipay Open Platform Sandbox Mode (`live_openapi`):
   Activated automatically whenever `AP_APP_ID`, `AP_APP_KEY`, and `AP_PUB_KEY` are all set.
   Implements authentic Alipay OpenAPI 2.0 `gateway.do` protocol with strict `RSA2`
   (`SHA256WithRSA`, PKCS#1 v1.5) request signing, `rsaCheckV1` async webhook verification,
   and synchronous OpenAPI response node JSON signature verification:
   - `alipay.trade.precreate` (当面付扫码预下单)
   - `alipay.trade.page.pay`   (电脑网站收银台跳转支付)
   - `alipay.trade.wap.pay`    (手机网站 H5 唤起支付宝支付)
   - `alipay.trade.query`      (统一收单交易状态主动查询)
   - `alipay.trade.refund`     (统一收单交易原路退款 / SLA 履约保障退款)
   Also generates canonical `@alipay/mcp-server-alipay@2.0.0` tool payloads defaulting to
   `create-alipay-payment-agent` (`outTradeNo`, `totalAmount` float, `agentName`) for
   license-free individual developers.

2. Zero-Key Judge Review Deterministic Sandbox Mode (`local_sandbox`):
   Activated ONLY when `AP_CURRENT_ENV` is `"sandbox"` (default when unconfigured) and all three
   live keys are empty. Strictly fail-closed (`RuntimeError` / HTTP 403) if `AP_CURRENT_ENV=prod`
   without complete credentials or if partial credentials are provided.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import textwrap
import urllib.parse
from decimal import Decimal
from typing import Any, Mapping

import httpx
import qrcode
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ALIPAY_PROD_GATEWAY = "https://openapi.alipay.com/gateway.do"
ALIPAY_SANDBOX_GATEWAY = "https://openapi-sandbox.dl.alipaydev.com/gateway.do"
ALIPAY_TZ_SHANGHAI = dt.timezone(dt.timedelta(hours=8))


def load_local_dotenv(env_path: pathlib.Path | None = None) -> bool:
    """Zero-dependency `.env` loader (preserves existing environment variables)."""
    path = env_path or (pathlib.Path(__file__).resolve().parent.parent / ".env")
    if not path.is_file():
        return False
    loaded = False
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        if key not in os.environ:
            os.environ[key] = val
            loaded = True
    return loaded


# ---------------------------------------------------------------------------
# PEM Normalization & Standard Alipay RSA2 (SHA256WithRSA) Cryptography
# ---------------------------------------------------------------------------

def normalize_private_key_pem(raw_key: str) -> bytes:
    cleaned = raw_key.strip().replace("\\n", "\n")
    if "-----BEGIN " in cleaned:
        return cleaned.encode("utf-8")
    body = "".join(cleaned.split())
    wrapped = "\n".join(textwrap.wrap(body, 64))
    return f"-----BEGIN PRIVATE KEY-----\n{wrapped}\n-----END PRIVATE KEY-----\n".encode("utf-8")


def normalize_public_key_pem(raw_key: str) -> bytes:
    cleaned = raw_key.strip().replace("\\n", "\n")
    if "-----BEGIN " in cleaned:
        return cleaned.encode("utf-8")
    body = "".join(cleaned.split())
    wrapped = "\n".join(textwrap.wrap(body, 64))
    return f"-----BEGIN PUBLIC KEY-----\n{wrapped}\n-----END PUBLIC KEY-----\n".encode("utf-8")


def load_private_key(raw_key: str):
    pem_bytes = normalize_private_key_pem(raw_key)
    try:
        return serialization.load_pem_private_key(pem_bytes, password=None)
    except ValueError:
        body = "".join(raw_key.strip().replace("\\n", "").split())
        wrapped = "\n".join(textwrap.wrap(body, 64))
        rsa_pem = f"-----BEGIN RSA PRIVATE KEY-----\n{wrapped}\n-----END RSA PRIVATE KEY-----\n".encode("utf-8")
        return serialization.load_pem_private_key(rsa_pem, password=None)


def load_public_key(raw_key: str):
    pem_bytes = normalize_public_key_pem(raw_key)
    return serialization.load_pem_public_key(pem_bytes)


def build_sign_content(params: Mapping[str, Any], *, exclude_sign_type: bool = False) -> str:
    """
    Build canonical Alipay ASCII-sorted query string for RSA2 signing/verification.
    - Request signing (`rsaSign`): excludes `sign` and empty values (`None` / `""`), keeps `sign_type`.
    - Async webhook verification (`rsaCheckV1`): excludes BOTH `sign` and `sign_type` and empty values.
    """
    filtered: list[tuple[str, str]] = []
    for key, val in params.items():
        if key == "sign":
            continue
        if exclude_sign_type and key == "sign_type":
            continue
        if val is None:
            continue
        str_val = str(val)
        if str_val == "":
            continue
        filtered.append((key, str_val))
    filtered.sort(key=lambda pair: pair[0])
    return "&".join(f"{k}={v}" for k, v in filtered)


def rsa2_sign(params: Mapping[str, Any], private_key_str: str, *, exclude_sign_type: bool = False) -> str:
    """Compute Base64-encoded SHA256WithRSA signature over canonical Alipay parameters."""
    content = build_sign_content(params, exclude_sign_type=exclude_sign_type)
    priv_key = load_private_key(private_key_str)
    signature = priv_key.sign(
        content.encode("utf-8"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("ascii")


def rsa2_sign_raw_bytes(raw_bytes: bytes, private_key_str: str) -> str:
    """Compute Base64-encoded SHA256WithRSA signature over raw UTF-8 response node bytes."""
    priv_key = load_private_key(private_key_str)
    signature = priv_key.sign(raw_bytes, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")


def rsa2_verify_notify(params: Mapping[str, Any], alipay_public_key_str: str) -> bool:
    """
    Standard Alipay `AlipaySignature.rsaCheckV1` verification for `notify_url` / `return_url`.
    Returns True iff explicit `sign_type == RSA2` and signature matches `AP_PUB_KEY`.
    """
    sign_b64 = params.get("sign")
    if not sign_b64 or not isinstance(sign_b64, str):
        return False
    sign_type = str(params.get("sign_type") or "").strip().upper()
    if sign_type != "RSA2":
        return False
    try:
        sig_bytes = base64.b64decode(sign_b64, validate=False)
        content = build_sign_content(params, exclude_sign_type=True)
        pub_key = load_public_key(alipay_public_key_str)
        pub_key.verify(
            sig_bytes,
            content.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def extract_json_node_raw_substring(raw_json_text: str, node_key: str) -> str:
    """
    Extract exact raw JSON object substring for `"{node_key}": { ... }` per Alipay OpenAPI
    synchronous response signature verification specification (preserving exact whitespace & key order).
    """
    marker = f'"{node_key}"'
    key_idx = raw_json_text.find(marker)
    if key_idx == -1:
        raise ValueError(f"Missing response node {node_key} in Alipay OpenAPI payload")
    colon_idx = raw_json_text.find(":", key_idx + len(marker))
    if colon_idx == -1:
        raise ValueError(f"Malformed JSON colon after {node_key}")
    brace_start = raw_json_text.find("{", colon_idx + 1)
    if brace_start == -1:
        raise ValueError(f"Malformed JSON object start for {node_key}")

    depth = 0
    in_str = False
    escaped = False
    for idx in range(brace_start, len(raw_json_text)):
        ch = raw_json_text[idx]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return raw_json_text[brace_start : idx + 1]
    raise ValueError(f"Unterminated JSON object for {node_key}")


def verify_sync_openapi_response(
    raw_json_text: str,
    response_node_key: str,
    alipay_public_key_str: str,
) -> dict[str, Any]:
    """
    Parse and verify Alipay OpenAPI 2.0 synchronous JSON response using `AP_PUB_KEY`
    over the exact raw JSON substring of `response_node_key` (or `error_response`).
    """
    parsed = json.loads(raw_json_text)
    if "error_response" in parsed and response_node_key not in parsed:
        err_body = parsed.get("error_response") if isinstance(parsed.get("error_response"), dict) else {}
        sign_b64_err = parsed.get("sign")
        if sign_b64_err and isinstance(sign_b64_err, str):
            raw_err = extract_json_node_raw_substring(raw_json_text, "error_response")
            try:
                load_public_key(alipay_public_key_str).verify(
                    base64.b64decode(sign_b64_err, validate=False),
                    raw_err.encode("utf-8"),
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
            except (InvalidSignature, ValueError, TypeError) as exc:
                raise PermissionError(
                    "INVALID_ALIPAY_SYNC_SIGN: OpenAPI error_response failed RSA2 signature check"
                ) from exc
        raise RuntimeError(
            f"ALIPAY_OPENAPI_ERROR_RESPONSE: code={err_body.get('code')} "
            f"sub_code={err_body.get('sub_code')} msg={err_body.get('sub_msg') or err_body.get('msg')}"
        )
    sign_b64 = parsed.get("sign")
    if not sign_b64 or not isinstance(sign_b64, str):
        raise PermissionError(f"MISSING_ALIPAY_SYNC_SIGN: OpenAPI response {response_node_key} missing top-level sign")
    raw_node = extract_json_node_raw_substring(raw_json_text, response_node_key)
    try:
        sig_bytes = base64.b64decode(sign_b64, validate=False)
        pub_key = load_public_key(alipay_public_key_str)
        pub_key.verify(
            sig_bytes,
            raw_node.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise PermissionError(
            f"INVALID_ALIPAY_SYNC_SIGN: OpenAPI response {response_node_key} failed RSA2 signature check"
        ) from exc
    body = parsed.get(response_node_key)
    if not isinstance(body, dict):
        raise ValueError(f"Invalid response object for {response_node_key}")
    return body


def render_qr_png_data_uri(qr_url: str) -> str:
    """Generate crisp Alipay Cashier QR code PNG encoded as a `data:image/png;base64,...` URI."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(qr_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0A2540", back_color="#FFFFFF")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def generate_rsa2_keypair_b64() -> tuple[str, str]:
    """Generate a fresh 2048-bit RSA keypair formatted as raw single-line Base64 strings (Alipay style)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    priv_b64 = "".join(
        line for line in priv_pem.splitlines() if not line.startswith("-----")
    )
    pub_b64 = "".join(
        line for line in pub_pem.splitlines() if not line.startswith("-----")
    )
    return priv_b64, pub_b64


_SANDBOX_MERCHANT_PRIV, _SANDBOX_MERCHANT_PUB = generate_rsa2_keypair_b64()
_SANDBOX_ALIPAY_SERVER_PRIV, _SANDBOX_ALIPAY_SERVER_PUB = generate_rsa2_keypair_b64()


# ---------------------------------------------------------------------------
# Dual-Mode Alipay Gateway Client (Strict Fail-Closed in Production)
# ---------------------------------------------------------------------------

class AlipayGateway:
    """
    Unified Alipay Gateway supporting both live OpenAPI 2.0 (`openapi.alipay.com` /
    `openapi-sandbox.dl.alipaydev.com`) and zero-key deterministic local RSA2 sandbox.
    """

    def __init__(
        self,
        *,
        app_id: str | None = None,
        app_private_key: str | None = None,
        alipay_public_key: str | None = None,
        current_env: str | None = None,
        return_url: str | None = None,
        notify_url: str | None = None,
        invoke_auth_token: str | None = None,
        local_base_url: str = "http://127.0.0.1:8090",
    ) -> None:
        env_app_id = (app_id if app_id is not None else os.getenv("AP_APP_ID", "")).strip()
        env_app_key = (app_private_key if app_private_key is not None else os.getenv("AP_APP_KEY", "")).strip()
        env_pub_key = (alipay_public_key if alipay_public_key is not None else os.getenv("AP_PUB_KEY", "")).strip()

        raw_env = current_env if current_env is not None else os.getenv("AP_CURRENT_ENV", "sandbox")
        self.current_env = (raw_env.strip().lower() or "sandbox")
        if self.current_env not in ("prod", "sandbox"):
            raise RuntimeError(f"INVALID_AP_CURRENT_ENV: expected 'prod' or 'sandbox', got {self.current_env!r}")

        creds = (env_app_id, env_app_key, env_pub_key)
        if any(creds) and not all(creds):
            raise RuntimeError(
                "INCOMPLETE_ALIPAY_CREDENTIALS: AP_APP_ID, AP_APP_KEY, and AP_PUB_KEY must all be configured together."
            )
        if self.current_env == "prod" and not all(creds):
            raise RuntimeError(
                "PROD_CREDENTIALS_REQUIRED: AP_CURRENT_ENV=prod strictly forbids empty credentials or local sandbox fallback."
            )

        self.local_base_url = local_base_url.rstrip("/")
        self.return_url = (return_url or os.getenv("AP_RETURN_URL") or f"{self.local_base_url}/api/alipay/return").strip()
        self.notify_url = (notify_url or os.getenv("AP_NOTIFY_URL") or f"{self.local_base_url}/api/alipay/notify").strip()
        self.invoke_auth_token = (invoke_auth_token or os.getenv("AP_INVOKE_AUTH_TOKEN", "")).strip()

        if all(creds):
            self.mode = "live_openapi"
            self.app_id = env_app_id
            self.app_private_key = env_app_key
            self.alipay_public_key = env_pub_key
            self.gateway_url = (
                ALIPAY_SANDBOX_GATEWAY if self.current_env == "sandbox" else ALIPAY_PROD_GATEWAY
            )
            self._sandbox_server_private_key: str | None = None
        else:
            self.mode = "local_sandbox"
            self.app_id = "20260000PAYATHON"
            self.app_private_key = _SANDBOX_MERCHANT_PRIV
            self.alipay_public_key = _SANDBOX_ALIPAY_SERVER_PUB
            self._sandbox_server_private_key = _SANDBOX_ALIPAY_SERVER_PRIV
            self.gateway_url = f"{self.local_base_url}/sandbox/gateway.do"

        self._sandbox_trades: dict[str, dict[str, Any]] = {}

    def runtime_metadata(self) -> dict[str, Any]:
        merchant_tier = os.getenv("AP_MERCHANT_TIER", "personal_agent").strip() or "personal_agent"
        return {
            "mode": self.mode,
            "current_env": self.current_env,
            "merchant_tier": merchant_tier,
            "recommended_personal_mcp_tool": "create-alipay-payment-agent",
            "mode_label": (
                "支付宝开放平台真实网关（个人免执照 Agent 收款 / 企业 RSA2 实时收款）"
                if self.mode == "live_openapi" and self.current_env == "prod"
                else "支付宝开放平台沙箱网关（openapi-sandbox）"
                if self.mode == "live_openapi"
                else "内置零密钥高保真 RSA2 评审沙箱（填入密钥并将 AP_CURRENT_ENV=prod 即刻切换真金白银收款）"
            ),
            "app_id_masked": (
                f"{self.app_id[:4]}****{self.app_id[-4:]}" if len(self.app_id) >= 8 else self.app_id
            ),
            "gateway_url": self.gateway_url,
            "sign_type": "RSA2 (SHA256WithRSA)",
            "mcp_compatible_package": "@alipay/mcp-server-alipay@2.0.0",
            "payment_skills_402_cli": "@alipay/agent-payment@1.0.31 (alipay-bot HTTP 402)",
            "personal_developer_tools": [
                "create-alipay-payment-agent",
                "query-alipay-payment",
                "refund-alipay-payment",
                "query-alipay-refund",
            ],
            "enterprise_merchant_tools": [
                "create-web-page-alipay-payment",
                "create-mobile-alipay-payment",
            ],
            "supported_openapi_methods": [
                "alipay.trade.precreate",
                "alipay.trade.page.pay",
                "alipay.trade.wap.pay",
                "alipay.trade.query",
                "alipay.trade.refund",
            ],
        }

    @staticmethod
    def build_mcp_agent_tool_call(
        *,
        out_trade_no: str,
        total_amount: str | float | Decimal,
        order_title: str,
        enterprise: bool = False,
    ) -> dict[str, Any]:
        """
        Build canonical Zod-validated tool invocation payload for `@alipay/mcp-server-alipay@2.0.0`:
        - Personal license-free mode (`create-alipay-payment-agent`):
          requires `outTradeNo` (str <=64), `totalAmount` (JSON number >=0.01), `agentName` (str <=128).
        - Enterprise mode (`create-web-page-alipay-payment`):
          requires `outTradeNo` (str <=64), `totalAmount` (JSON number >=0.01), `orderTitle` (str <=256).
        """
        amount_num = float(Decimal(str(total_amount)))
        if enterprise:
            return {
                "server": "mcp-server-alipay",
                "tool": "create-web-page-alipay-payment",
                "license_requirement": "企业营业执照商户",
                "arguments": {
                    "outTradeNo": out_trade_no[:64],
                    "totalAmount": amount_num,
                    "orderTitle": order_title[:256],
                },
            }
        return {
            "server": "mcp-server-alipay",
            "tool": "create-alipay-payment-agent",
            "license_requirement": "个人开发者免营业执照准入（支付宝实名即可收款）",
            "arguments": {
                "outTradeNo": out_trade_no[:64],
                "totalAmount": amount_num,
                "agentName": order_title[:128],
            },
        }

    def _build_common_params(self, method: str, biz_content: dict[str, Any], *, include_return_url: bool = False) -> dict[str, str]:
        params: dict[str, str] = {
            "app_id": self.app_id,
            "method": method,
            "format": "JSON",
            "charset": "utf-8",
            "sign_type": "RSA2",
            "timestamp": dt.datetime.now(ALIPAY_TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S"),
            "version": "1.0",
            "notify_url": self.notify_url,
            "biz_content": json.dumps(biz_content, ensure_ascii=False, separators=(",", ":")),
        }
        if include_return_url and self.return_url:
            params["return_url"] = self.return_url
        if self.invoke_auth_token:
            params["app_auth_token"] = self.invoke_auth_token
        params["sign"] = rsa2_sign(params, self.app_private_key, exclude_sign_type=False)
        return params

    def _invoke_personal_mcp_payment_agent(
        self,
        *,
        out_trade_no: str,
        total_amount: str,
        order_title: str,
    ) -> str | None:
        """Optional stdio bridge to official `@alipay/mcp-server-alipay` `create-alipay-payment-agent`."""
        npx_bin = shutil.which("npx")
        if not npx_bin:
            return None
        tool_call = self.build_mcp_agent_tool_call(
            out_trade_no=out_trade_no,
            total_amount=total_amount,
            order_title=order_title,
            enterprise=False,
        )
        env = os.environ.copy()
        env["AP_APP_ID"] = self.app_id
        env["AP_APP_KEY"] = self.app_private_key
        env["AP_PUB_KEY"] = self.alipay_public_key
        env["AP_CURRENT_ENV"] = self.current_env
        if self.return_url:
            env["AP_RETURN_URL"] = self.return_url
        if self.notify_url:
            env["AP_NOTIFY_URL"] = self.notify_url
        msgs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "contractshield-skillpay", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_call["tool"], "arguments": tool_call["arguments"]},
            },
        ]
        stdin_payload = "\n".join(json.dumps(m, ensure_ascii=False) for m in msgs) + "\n"
        try:
            proc = subprocess.run(
                [npx_bin, "-y", "@alipay/mcp-server-alipay@2.0.0"],
                input=stdin_payload,
                capture_output=True,
                text=True,
                timeout=20,
                env=env,
            )
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("id") == 2 and isinstance(obj.get("result"), dict):
                    blob = json.dumps(obj["result"], ensure_ascii=False)
                    m_url = re.search(r"https?://[^\s\"'<>]+", blob)
                    if m_url:
                        return m_url.group(0)
        except Exception:
            return None
        return None

    def build_page_pay_url(
        self,
        *,
        out_trade_no: str,
        total_amount: str,
        subject: str,
        poll_token: str | None = None,
    ) -> str:
        biz = {
            "out_trade_no": out_trade_no,
            "product_code": "FAST_INSTANT_TRADE_PAY",
            "total_amount": total_amount,
            "subject": subject[:256],
        }
        signed_params = self._build_common_params("alipay.trade.page.pay", biz, include_return_url=True)
        if self.mode == "local_sandbox":
            pt_q = f"&pt={urllib.parse.quote(poll_token)}" if poll_token else ""
            return f"{self.local_base_url}/sandbox/pay/{out_trade_no}?channel=page_pay{pt_q}"
        return f"{self.gateway_url}?{urllib.parse.urlencode(signed_params)}"

    def build_wap_pay_url(
        self,
        *,
        out_trade_no: str,
        total_amount: str,
        subject: str,
        poll_token: str | None = None,
    ) -> str:
        biz = {
            "out_trade_no": out_trade_no,
            "product_code": "QUICK_WAP_WAY",
            "total_amount": total_amount,
            "subject": subject[:256],
        }
        signed_params = self._build_common_params("alipay.trade.wap.pay", biz, include_return_url=True)
        if self.mode == "local_sandbox":
            pt_q = f"&pt={urllib.parse.quote(poll_token)}" if poll_token else ""
            return f"{self.local_base_url}/sandbox/pay/{out_trade_no}?channel=wap_pay{pt_q}"
        return f"{self.gateway_url}?{urllib.parse.urlencode(signed_params)}"

    def create_order(
        self,
        *,
        out_trade_no: str,
        total_amount: str,
        subject: str,
        channel: str = "qr_precreate",
        poll_token: str | None = None,
    ) -> dict[str, Any]:
        biz = {
            "out_trade_no": out_trade_no,
            "total_amount": total_amount,
            "subject": subject[:256],
        }
        precreate_params = self._build_common_params("alipay.trade.precreate", biz, include_return_url=False)
        page_pay_url = self.build_page_pay_url(
            out_trade_no=out_trade_no, total_amount=total_amount, subject=subject, poll_token=poll_token
        )
        wap_pay_url = self.build_wap_pay_url(
            out_trade_no=out_trade_no, total_amount=total_amount, subject=subject, poll_token=poll_token
        )

        if self.mode == "live_openapi":
            qr_code_url = page_pay_url
            merchant_tier = os.getenv("AP_MERCHANT_TIER", "personal_agent").strip().lower()
            use_personal_mcp = os.getenv("AP_USE_PERSONAL_MCP_BRIDGE", "0").strip().lower() in ("1", "true", "yes")
            if merchant_tier == "personal_agent" and use_personal_mcp:
                mcp_pay_url = self._invoke_personal_mcp_payment_agent(
                    out_trade_no=out_trade_no,
                    total_amount=total_amount,
                    order_title=subject,
                )
                if mcp_pay_url:
                    qr_code_url = mcp_pay_url
                    wap_pay_url = mcp_pay_url
            elif channel == "qr_precreate":
                with httpx.Client(timeout=12.0) as client:
                    resp = client.post(self.gateway_url, data=precreate_params)
                    resp.raise_for_status()
                body = verify_sync_openapi_response(
                    resp.text,
                    "alipay_trade_precreate_response",
                    self.alipay_public_key,
                )
                if body.get("code") == "10000" and body.get("qr_code"):
                    qr_code_url = body["qr_code"]
                else:
                    raise RuntimeError(
                        f"ALIPAY_PRECREATE_REJECTED: code={body.get('code')} "
                        f"sub_code={body.get('sub_code')} sub_msg={body.get('sub_msg') or body.get('msg')}"
                    )
            qr_image_data_uri = render_qr_png_data_uri(qr_code_url)
            return {
                "gateway_mode": self.mode,
                "out_trade_no": out_trade_no,
                "total_amount": total_amount,
                "subject": subject,
                "qr_code_url": qr_code_url,
                "qr_image_data_uri": qr_image_data_uri,
                "page_pay_url": page_pay_url,
                "wap_pay_url": wap_pay_url,
                "signed_request_preview": {
                    "app_id": precreate_params["app_id"],
                    "method": precreate_params["method"],
                    "sign_type": precreate_params["sign_type"],
                    "timestamp": precreate_params["timestamp"],
                    "sign_prefix": precreate_params["sign"][:36] + "...",
                },
            }

        pt_suffix = f"?pt={urllib.parse.quote(poll_token)}" if poll_token else ""
        qr_code_url = f"{self.local_base_url}/sandbox/pay/{out_trade_no}{pt_suffix}"
        qr_image_data_uri = render_qr_png_data_uri(qr_code_url)
        self._sandbox_trades[out_trade_no] = {
            "out_trade_no": out_trade_no,
            "trade_no": None,
            "total_amount": total_amount,
            "subject": subject,
            "trade_status": "WAIT_BUYER_PAY",
            "buyer_logon_id": None,
            "gmt_payment": None,
            "refunded_amount": "0.00",
        }
        return {
            "gateway_mode": self.mode,
            "out_trade_no": out_trade_no,
            "total_amount": total_amount,
            "subject": subject,
            "qr_code_url": qr_code_url,
            "qr_image_data_uri": qr_image_data_uri,
            "page_pay_url": page_pay_url,
            "wap_pay_url": wap_pay_url,
            "signed_request_preview": {
                "app_id": precreate_params["app_id"],
                "method": precreate_params["method"],
                "sign_type": precreate_params["sign_type"],
                "timestamp": precreate_params["timestamp"],
                "sign_prefix": precreate_params["sign"][:36] + "...",
            },
        }

    def build_sandbox_signed_notify(
        self,
        *,
        out_trade_no: str,
        total_amount: str,
        subject: str,
        buyer_logon_id: str = "pay***@sandbox.example",
    ) -> dict[str, str]:
        if self.mode != "local_sandbox" or self.current_env == "prod" or not self._sandbox_server_private_key:
            raise PermissionError("Sandbox payment simulation is strictly disabled in production or live_openapi mode.")

        now_str = dt.datetime.now(ALIPAY_TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S")
        trade_hash = hashlib.sha256(f"{out_trade_no}:{now_str}".encode("utf-8")).hexdigest()[:12]
        numeric_tail = "".join(str(int(ch, 16) % 10) for ch in trade_hash)
        trade_no = f"20261125220014{numeric_tail}"

        self._sandbox_trades[out_trade_no] = {
            "out_trade_no": out_trade_no,
            "trade_no": trade_no,
            "total_amount": total_amount,
            "subject": subject,
            "trade_status": "TRADE_SUCCESS",
            "buyer_logon_id": buyer_logon_id,
            "gmt_payment": now_str,
            "refunded_amount": "0.00",
        }

        notify_payload: dict[str, str] = {
            "notify_time": now_str,
            "notify_type": "trade_status_sync",
            "notify_id": hashlib.md5(f"notify:{trade_no}".encode("utf-8")).hexdigest(),
            "app_id": self.app_id,
            "charset": "utf-8",
            "version": "1.0",
            "sign_type": "RSA2",
            "trade_no": trade_no,
            "out_trade_no": out_trade_no,
            "buyer_logon_id": buyer_logon_id,
            "trade_status": "TRADE_SUCCESS",
            "total_amount": total_amount,
            "receipt_amount": total_amount,
            "buyer_pay_amount": total_amount,
            "subject": subject[:256],
            "gmt_payment": now_str,
        }
        notify_payload["sign"] = rsa2_sign(
            notify_payload,
            self._sandbox_server_private_key,
            exclude_sign_type=True,
        )
        return notify_payload

    def verify_notify_payload(self, params: Mapping[str, Any]) -> bool:
        if str(params.get("app_id", "")) != self.app_id:
            return False
        return rsa2_verify_notify(params, self.alipay_public_key)

    def query_trade(self, out_trade_no: str) -> dict[str, Any]:
        """Invoke `alipay.trade.query` and verify synchronous OpenAPI response signature."""
        biz = {"out_trade_no": out_trade_no}
        params = self._build_common_params("alipay.trade.query", biz)
        if self.mode == "live_openapi":
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(self.gateway_url, data=params)
                resp.raise_for_status()
            body = verify_sync_openapi_response(
                resp.text,
                "alipay_trade_query_response",
                self.alipay_public_key,
            )
            return {
                "code": body.get("code", "40004"),
                "msg": body.get("msg", "Business Failed"),
                "out_trade_no": out_trade_no,
                "trade_no": body.get("trade_no"),
                "trade_status": body.get("trade_status", "WAIT_BUYER_PAY"),
                "total_amount": body.get("total_amount"),
                "buyer_logon_id": body.get("buyer_logon_id"),
            }

        trade = self._sandbox_trades.get(out_trade_no)
        if not trade:
            return {
                "code": "40004",
                "msg": "ACQ.TRADE_NOT_EXIST",
                "out_trade_no": out_trade_no,
                "trade_no": None,
                "trade_status": "WAIT_BUYER_PAY",
                "total_amount": None,
            }
        return {
            "code": "10000",
            "msg": "Success",
            "out_trade_no": out_trade_no,
            "trade_no": trade["trade_no"],
            "trade_status": trade["trade_status"],
            "total_amount": trade["total_amount"],
            "buyer_logon_id": trade.get("buyer_logon_id"),
        }

    def refund_trade(
        self,
        *,
        out_trade_no: str,
        refund_amount: str,
        out_request_no: str,
        refund_reason: str,
    ) -> dict[str, Any]:
        """Invoke `alipay.trade.refund` and verify synchronous OpenAPI response signature."""
        biz = {
            "out_trade_no": out_trade_no,
            "refund_amount": refund_amount,
            "out_request_no": out_request_no,
            "refund_reason": refund_reason[:256],
        }
        params = self._build_common_params("alipay.trade.refund", biz)
        if self.mode == "live_openapi":
            with httpx.Client(timeout=12.0) as client:
                resp = client.post(self.gateway_url, data=params)
                resp.raise_for_status()
            body = verify_sync_openapi_response(
                resp.text,
                "alipay_trade_refund_response",
                self.alipay_public_key,
            )
            ok = body.get("code") == "10000"
            return {
                "ok": ok,
                "code": body.get("code", "40004"),
                "msg": body.get("msg", "Refund Failed"),
                "out_trade_no": out_trade_no,
                "trade_no": body.get("trade_no"),
                "out_request_no": out_request_no,
                "refund_fee": body.get("refund_fee", refund_amount),
                "fund_change": body.get("fund_change", "Y" if ok else "N"),
                "gmt_refund_pay": body.get("gmt_refund_pay") or dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }

        now_str = dt.datetime.now(ALIPAY_TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S")
        trade = self._sandbox_trades.get(out_trade_no)
        trade_no = (
            trade["trade_no"]
            if trade and trade.get("trade_no")
            else "20261125220014" + "".join(str(int(c, 16) % 10) for c in hashlib.md5(out_trade_no.encode()).hexdigest()[:12])
        )
        if trade:
            trade["trade_status"] = "TRADE_CLOSED"
            trade["refunded_amount"] = refund_amount
        return {
            "ok": True,
            "code": "10000",
            "msg": "Success",
            "out_trade_no": out_trade_no,
            "trade_no": trade_no,
            "out_request_no": out_request_no,
            "refund_fee": refund_amount,
            "fund_change": "Y",
            "gmt_refund_pay": now_str,
            "signed_refund_request_sig": params["sign"][:32] + "...",
        }
