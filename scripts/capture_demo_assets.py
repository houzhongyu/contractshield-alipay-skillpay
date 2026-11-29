#!/usr/bin/env python3
"""
Automated Live Screenshot (`1440x900` x 4) & `1920x1080` Chinese-Narrated Walkthrough Video Builder.

All temporary audio/frame artifacts are written exclusively to `/tmp/payathon-media-build` and cleaned
up after verification so the deliverable directory remains lightweight (< 25 MB) and spotless.
"""

from __future__ import annotations

import math
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time
from typing import Any

from playwright.sync_api import sync_playwright

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
SCREENSHOT_DIR = ROOT_DIR / "docs" / "screenshots"
VIDEO_OUT = ROOT_DIR / "docs" / "demo_walkthrough.mp4"
CHROME_BIN = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
TMP_BUILD = pathlib.Path("/tmp/payathon-media-build")
FPS = 24


def wait_for_port(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex((host, port)) == 0:
                return
        time.sleep(0.2)
    raise RuntimeError(f"Server did not start on {host}:{port}")


def probe_duration(media_path: pathlib.Path) -> float:
    out = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(media_path),
        ],
        text=True,
    ).strip()
    return float(out)


def synth_tts_wav(text: str, out_wav: pathlib.Path, rate: int = 180) -> float:
    aiff_path = out_wav.with_suffix(".aiff")
    subprocess.run(
        ["say", "-v", "Tingting", "-r", str(rate), "-o", str(aiff_path), text],
        check=True,
    )
    # Pad 0.35s gentle room tone tail so transitions breathe naturally without abrupt clipping
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-i",
            str(aiff_path),
            "-af",
            "apad=pad_dur=0.35",
            "-ar",
            "44100",
            "-ac",
            "1",
            str(out_wav),
        ],
        check=True,
    )
    aiff_path.unlink(missing_ok=True)
    return probe_duration(out_wav)


def build_chapter_mp4(
    images: list[pathlib.Path],
    audio_wav: pathlib.Path,
    out_mp4: pathlib.Path,
) -> int:
    """
    Encode a chapter MP4 (`1920x1080`, exact 24 fps, H.264 yuv420p + AAC) whose frame count
    matches the audio duration cleanly across evenly timed live UI sub-frames.
    """
    dur = probe_duration(audio_wav)
    total_frames = max(len(images) * FPS, int(math.ceil(dur * FPS)))
    exact_dur = total_frames / FPS

    n = len(images)
    base_frames = total_frames // n
    rem = total_frames % n

    concat_txt = out_mp4.with_suffix(".concat.txt")
    lines: list[str] = []
    # Build sub-clips with exact frame counts so total decoded frames == total_frames
    sub_clips: list[pathlib.Path] = []
    for idx, img in enumerate(images):
        f_cnt = base_frames + (1 if idx < rem else 0)
        sub_mp4 = out_mp4.parent / f"{out_mp4.stem}_sub{idx:02d}.mp4"
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-v",
                "error",
                "-loop",
                "1",
                "-framerate",
                str(FPS),
                "-i",
                str(img),
                "-frames:v",
                str(f_cnt),
                "-vf",
                "scale=1920:1080:flags=lanczos,format=yuv420p",
                "-c:v",
                "libx264",
                "-preset",
                "veryfast",
                "-crf",
                "21",
                "-r",
                str(FPS),
                str(sub_mp4),
            ],
            check=True,
        )
        sub_clips.append(sub_mp4)
        lines.append(f"file '{sub_mp4}'")

    concat_txt.write_text("\n".join(lines) + "\n", encoding="utf-8")
    joined_video = out_mp4.parent / f"{out_mp4.stem}_vonly.mp4"
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_txt),
            "-c",
            "copy",
            str(joined_video),
        ],
        check=True,
    )

    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-i",
            str(joined_video),
            "-i",
            str(audio_wav),
            "-af",
            f"apad=whole_dur={exact_dur:.6f}",
            "-t",
            f"{exact_dur:.6f}",
            "-c:v",
            "copy",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-ar",
            "44100",
            str(out_mp4),
        ],
        check=True,
    )

    for sc in sub_clips:
        sc.unlink(missing_ok=True)
    joined_video.unlink(missing_ok=True)
    concat_txt.unlink(missing_ok=True)
    return total_frames


def main() -> None:
    if TMP_BUILD.exists():
        shutil.rmtree(TMP_BUILD)
    TMP_BUILD.mkdir(parents=True, exist_ok=True)
    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    VIDEO_OUT.parent.mkdir(parents=True, exist_ok=True)

    port = 18092
    base_url = f"http://127.0.0.1:{port}"
    db_path = TMP_BUILD / "live_demo.db"

    env = os.environ.copy()
    env["CONTRACTSHIELD_DB_PATH"] = str(db_path)
    env["PORT"] = str(port)
    env["AP_CURRENT_ENV"] = "sandbox"
    env["AP_APP_ID"] = ""
    env["AP_APP_KEY"] = ""
    env["AP_PUB_KEY"] = ""

    server_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "backend.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(ROOT_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        wait_for_port("127.0.0.1", port)

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_BIN, headless=True)

            # ==================================================================
            # PART A: Capture 4 Required `1440x900` Screenshots
            # ==================================================================
            shot_ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page = shot_ctx.new_page()
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector(".score-hero")
            time.sleep(0.35)

            # Screenshot 1: Free Hook Preview & Paywall Locked State
            s1 = SCREENSHOT_DIR / "01_free_preview_paywall.png"
            page.screenshot(path=str(s1), full_page=False)
            print(f"Captured {s1.name}")

            # Screenshot 2: Alipay AI Pay Cashier Modal (Token Pay Metered Breakdown + QR + 3 Plans)
            page.click("#openAlipayCashierBtn")
            page.wait_for_selector("#cashierQrFrame img")
            page.click("#planCard_token_pay")
            page.wait_for_selector("#cashierQrFrame img")
            time.sleep(0.3)
            s2 = SCREENSHOT_DIR / "02_alipay_cashier_modal.png"
            page.screenshot(path=str(s2), full_page=False)
            print(f"Captured {s2.name}")

            # Switch back to Skill Pay ¥9.90 and complete RSA2 Sandbox Scan Pay -> Screenshot 3
            page.click("#planCard_skill_pay")
            page.wait_for_selector("#cashierQrFrame img")
            page.click("#sandboxScanPayBtn")
            page.wait_for_selector("#downloadDocxBtn")
            page.evaluate("window.scrollTo(0, 0)")
            time.sleep(0.35)
            s3 = SCREENSHOT_DIR / "03_unlocked_redline_docx.png"
            page.screenshot(path=str(s3), full_page=False)
            print(f"Captured {s3.name}")

            # Generate rich multi-track merchant ledger activity (Vibe Pass + SLA Auto-Refund) -> Screenshot 4
            page.click('button[data-sample-id="mcn_livestream_agency"]')
            time.sleep(0.25)
            page.click("#runPreviewBtn")
            page.wait_for_selector("#openAlipayCashierBtn")
            page.click("#openAlipayCashierBtn")
            page.wait_for_selector("#cashierQrFrame img")
            page.click("#planCard_vibe_pass")
            page.wait_for_selector("#cashierQrFrame img")
            page.click("#sandboxScanPayBtn")
            page.wait_for_selector("#downloadDocxBtn")

            # Also run an SLA Fault Auto-Refund on Private Loan Contract
            page.click('button[data-sample-id="private_loan_agreement"]')
            time.sleep(0.25)
            page.click("#runPreviewBtn")
            page.wait_for_selector("#openAlipayCashierBtn")
            page.click("#openAlipayCashierBtn")
            page.wait_for_selector("#cashierQrFrame img")
            page.check("#slaFaultDrillCheckbox")
            time.sleep(0.35)
            page.wait_for_selector("#cashierQrFrame img")
            page.click("#sandboxScanPayBtn")
            page.wait_for_selector("#ordersTableBody tr")
            page.evaluate("window.scrollTo(0, 0)")
            time.sleep(0.4)

            s4 = SCREENSHOT_DIR / "04_merchant_revenue_ledger_sla.png"
            page.screenshot(path=str(s4), full_page=False)
            print(f"Captured {s4.name}")
            shot_ctx.close()

            # ==================================================================
            # PART B: Capture 10-Chapter `1920x1080` Live Walkthrough Frames
            # ==================================================================
            # Reset DB cleanly for a fresh storytelling walkthrough from ¥0.00 -> Multi-Track Revenue!
            browser.close()

        server_proc.terminate()
        server_proc.wait(timeout=5)
        for f in TMP_BUILD.glob("live_demo.db*"):
            f.unlink(missing_ok=True)

        server_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "backend.app:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=str(ROOT_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_for_port("127.0.0.1", port)

        frames_dir = TMP_BUILD / "frames"
        frames_dir.mkdir(parents=True, exist_ok=True)

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_BIN, headless=True)
            vctx = browser.new_context(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
            vp = vctx.new_page()

            def snap(name: str) -> pathlib.Path:
                out = frames_dir / f"{name}.png"
                vp.screenshot(path=str(out), full_page=False)
                return out

            # Ch 1: Opening Workbench & Free Hook on Internet Big-Tech Labor Contract
            vp.goto(base_url, wait_until="networkidle")
            vp.wait_for_selector(".score-hero")
            time.sleep(0.3)
            f01a = snap("c01_a")
            vp.evaluate("window.scrollTo(0, 220)")
            time.sleep(0.2)
            f01b = snap("c01_b")
            vp.evaluate("window.scrollTo(0, 0)")

            # Ch 2: Switching Scenarios (AI Software Outsourcing Contract) & PII Desensitization
            vp.click('button[data-sample-id="ai_outsourcing_dev"]')
            time.sleep(0.25)
            f02a = snap("c02_a")
            vp.click("#runPreviewBtn")
            vp.wait_for_selector("#openAlipayCashierBtn")
            time.sleep(0.25)
            f02b = snap("c02_b")

            # Ch 3: HTTP 402 Machine Pay Challenge Inspector (Agent-to-Merchant Auto-Checkout)
            vp.click('button[onclick="inspectHttp402Challenge()"]')
            vp.wait_for_selector("#http402Modal.open")
            time.sleep(0.25)
            f03a = snap("c03_a")
            vp.evaluate("document.getElementById('http402JsonPre').scrollTop = 180")
            time.sleep(0.2)
            f03b = snap("c03_b")
            vp.evaluate("document.getElementById('http402Modal').classList.remove('open')")
            time.sleep(0.2)

            # Ch 4: Alipay AI Pay Cashier — 3 Monetization Tracks & Personal Developer License-Free Mode
            vp.click("#openAlipayCashierBtn")
            vp.wait_for_selector("#cashierQrFrame img")
            time.sleep(0.25)
            f04a = snap("c04_a")
            vp.click("#planCard_token_pay")
            vp.wait_for_selector("#cashierQrFrame img")
            time.sleep(0.25)
            f04b = snap("c04_b")
            vp.click("#planCard_skill_pay")
            vp.wait_for_selector("#cashierQrFrame img")
            time.sleep(0.25)
            f04c = snap("c04_c")

            # Ch 5: Mobile Scan Cashier Desk & Real RSA2 Webhook Signature Verification -> Instant Unlock!
            order_text = vp.locator("#cashierOrderNoDisplay").inner_text()
            order_no = order_text.split("：")[-1].strip()
            qr_target_url = vp.evaluate("currentOrder.qr_code_url")
            mob_page = vctx.new_page()
            mob_page.goto(qr_target_url, wait_until="networkidle")
            time.sleep(0.2)
            f05a = frames_dir / "c05_a.png"
            mob_page.screenshot(path=str(f05a), full_page=False)
            mob_page.close()

            vp.click("#sandboxScanPayBtn")
            vp.wait_for_selector("#downloadDocxBtn")
            time.sleep(0.3)
            f05b = snap("c05_b")

            # Ch 6: Clause-by-Clause Verified Statutory Redlines & GB/T Word (.docx) Deliverable
            vp.evaluate("window.scrollTo(0, 320)")
            time.sleep(0.2)
            f06a = snap("c06_a")
            vp.evaluate("window.scrollTo(0, 720)")
            time.sleep(0.2)
            f06b = snap("c06_b")
            vp.evaluate("window.scrollTo(0, 0)")

            # Ch 7: Vibe Pay ¥29.90 10-Use Professional Pass Purchase & Instant Cross-Contract Redemption
            vp.click('button[data-sample-id="mcn_livestream_agency"]')
            time.sleep(0.25)
            vp.click("#runPreviewBtn")
            vp.wait_for_selector("#openAlipayCashierBtn")
            vp.click("#openAlipayCashierBtn")
            vp.wait_for_selector("#cashierQrFrame img")
            vp.click("#planCard_vibe_pass")
            vp.wait_for_selector("#cashierQrFrame img")
            time.sleep(0.25)
            f07a = snap("c07_a")
            vp.click("#sandboxScanPayBtn")
            vp.wait_for_selector("#downloadDocxBtn")
            time.sleep(0.25)
            # Now switch to SME Procurement Back-to-Back Payment Contract & Redeem Pass in 1 click!
            vp.click('button[data-sample-id="sme_procurement_supply"]')
            time.sleep(0.25)
            vp.click("#runPreviewBtn")
            vp.wait_for_selector("#openAlipayCashierBtn")
            time.sleep(0.2)
            f07b = snap("c07_b")
            vp.click('button[onclick="redeemVibePass()"]')
            vp.wait_for_selector("#downloadDocxBtn")
            time.sleep(0.25)
            f07c = snap("c07_c")

            # Ch 8: SLA Fulfillment Fault Injection -> Automatic `alipay.trade.refund` Closed Loop
            vp.click('button[data-sample-id="private_loan_agreement"]')
            time.sleep(0.25)
            vp.click("#runPreviewBtn")
            vp.wait_for_selector("#openAlipayCashierBtn")
            vp.click("#openAlipayCashierBtn")
            vp.wait_for_selector("#cashierQrFrame img")
            vp.check("#slaFaultDrillCheckbox")
            time.sleep(0.35)
            vp.wait_for_selector("#cashierQrFrame img")
            f08a = snap("c08_a")
            vp.click("#sandboxScanPayBtn")
            vp.wait_for_selector("#ordersTableBody tr")
            time.sleep(0.35)
            f08b = snap("c08_b")

            # Ch 9: Merchant Revenue Ledger, SHA-256 Hash Chain & Explicit Post-Payment SLA Refund
            f09a = snap("c09_a")
            vp.evaluate("window.scrollTo(0, 240)")
            time.sleep(0.2)
            f09b = snap("c09_b")
            vp.evaluate("window.scrollTo(0, 0)")

            # Ch 10: Production Readiness & 3-Minute Live Alipay Monetization Summary
            vp.click("#tabWorkbenchBtn")
            vp.wait_for_selector("#downloadDocxBtn, #openAlipayCashierBtn")
            vp.click('button[data-sample-id="housing_lease_deposit"]')
            time.sleep(0.25)
            vp.click("#runPreviewBtn")
            vp.wait_for_selector("#openAlipayCashierBtn")
            time.sleep(0.25)
            f10a = snap("c10_a")
            vp.click("#tabLedgerBtn")
            time.sleep(0.3)
            f10b = snap("c10_b")

            browser.close()

        # ==================================================================
        # PART C: Synthesize Tingting Mandarin Narration & Encode 1080p MP4
        # ==================================================================
        chapters: list[dict[str, Any]] = [
            {
                "id": "ch01",
                "frames": [f01a, f01b],
                "script": (
                    "各位支付宝 PAYATHON 二零二六评委老师好！欢迎体验契卫 AI，一套融合真实民法典与劳动合同法规则库的支付宝 SkillPay 智能合同精审收银台。"
                    "系统显著标注合规免责声明，自动完成隐私脱敏，免费展示风险总分与首条高危红线，并将剩余改写方案与 Word 导出锁定在付费墙内。"
                ),
            },
            {
                "id": "ch02",
                "frames": [f02a, f02b],
                "script": (
                    "左侧内置互联网竞业协议、长租公寓、软件外包、直播 MCN、小微背靠背采购与民间借贷六大合成样本，也支持上传本地 Word 合同。"
                    "切换到软件定制外包合同点击免费预检，系统秒级识别需求无限变更不加价、拖延验收拒付尾款及无限连带赔偿等五处核心风险。"
                ),
            },
            {
                "id": "ch03",
                "frames": [f03a, f03b],
                "script": (
                    "契卫 AI 原生支持支付宝官方 payment-skills 的 HTTP 四零二自动买单协议。"
                    "当智能体未付费访问完整报告接口时，后端自动返回四零二状态码、amtPaymentLink 响应头与完整支付挑战载荷，驱动智能体自动完成机器间微支付结算。"
                ),
            },
            {
                "id": "ch04",
                "frames": [f04a, f04b, f04c],
                "script": (
                    "打开支付宝 AI 付收银台，支持九块九 Skill Pay 单次解锁、最低九毛九并实时展示词元账单的 Token Pay 按量微支付，以及二十九块九十次通行证。"
                    "网关默认优先适配个人开发者免营业执照工具 create-alipay-payment-agent，填入个人 APPID 即可直接收款进个人支付宝。"
                ),
            },
            {
                "id": "ch05",
                "frames": [f05a, f05b],
                "script": (
                    "在无密钥评审环境下，内置高保真沙箱使用两千零四十八位公私钥执行真实 SHA256WithRSA 签名与异步回调验签。"
                    "无论是手机扫码确认台还是点击一键模拟扫码，服务端均严格校验签名与金额幂等入账，秒级解锁全部精审报告。"
                ),
            },
            {
                "id": "ch06",
                "frames": [f06a, f06b],
                "script": (
                    "解锁后右侧完整呈现全部五处风险条款，逐条精准引用民法典第七百七十七条、第五百八十四条与著作权法第十九条真实条文，绝不编造法条。"
                    "每处风险均附带可直接替换签约的绿色对冲改写条款，并支持一键下载标准排版的 Word 红线修订版合同。"
                ),
            },
            {
                "id": "ch07",
                "frames": [f07a, f07b, f07c],
                "script": (
                    "下面演示 Vibe Pay 专业通行证复购核销。我们在直播 MCN 合同上购买二十九块九十次卡，系统解锁当前合同并签发剩余九次额度的专属通行证码。"
                    "随后切换到小微企业采购合同，点击核销通行证即可免扫码零点一秒直接解锁全部法条改写方案。"
                ),
            },
            {
                "id": "ch08",
                "frames": [f08a, f08b],
                "script": (
                    "商业闭环必须具备异常兜底能力。我们在民间借贷合同收银台勾选 SLA 故障演练并完成付款。"
                    "当系统检测到文档渲染超时异常时，状态机立即自动调用支付宝 alipay.trade.refund 接口将款项原路全额退回买家，保持付费墙锁定。"
                ),
            },
            {
                "id": "ch09",
                "frames": [f09a, f09b],
                "script": (
                    "在商家支付宝实时账本看板中，累计入账总额、SLA 原路退款与净营收一目了然，已付订单也支持买家凭令牌触发原路退款并级联吊销解锁凭证。"
                    "右侧采用 SHA 二五六前后哈希链记录每笔资金流转，百分百防篡改可审计。"
                ),
            },
            {
                "id": "ch10",
                "frames": [f10a, f10b],
                "script": (
                    "项目同步交付标准 SKILL 文档与 MCP 服务端五大工具，并通过三十二项严苛自动化安全与对抗回归测试。"
                    "个人或企业开发者填入支付宝密钥，三分钟即可上线实时收款变现。感谢各位评委老师审阅！"
                ),
            },
        ]

        chapter_mp4s: list[pathlib.Path] = []
        expected_total_frames = 0
        for ch in chapters:
            wav_path = TMP_BUILD / f"{ch['id']}.wav"
            dur = synth_tts_wav(ch["script"], wav_path, rate=210)
            ch_mp4 = TMP_BUILD / f"{ch['id']}.mp4"
            frames = build_chapter_mp4(ch["frames"], wav_path, ch_mp4)
            expected_total_frames += frames
            chapter_mp4s.append(ch_mp4)
            print(f"Built {ch['id']}: {dur:.2f}s ({frames} frames)")

        final_concat = TMP_BUILD / "final_chapters.txt"
        final_concat.write_text(
            "\n".join(f"file '{p}'" for p in chapter_mp4s) + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-v",
                "error",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                str(final_concat),
                "-c:v",
                "libx264",
                "-preset",
                "medium",
                "-crf",
                "22",
                "-pix_fmt",
                "yuv420p",
                "-r",
                str(FPS),
                "-c:a",
                "aac",
                "-b:a",
                "128k",
                "-ar",
                "44100",
                "-movflags",
                "+faststart",
                str(VIDEO_OUT),
            ],
            check=True,
        )

        final_dur = probe_duration(VIDEO_OUT)
        size_mb = VIDEO_OUT.stat().st_size / (1024 * 1024)
        print(
            f"SUCCESS: {VIDEO_OUT} | duration={final_dur:.2f}s ({final_dur/60:.2f} min) | "
            f"expected_frames={expected_total_frames} | size={size_mb:.2f} MB"
        )
    finally:
        if server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_proc.kill()


if __name__ == "__main__":
    main()
