"""
ContractShield SkillPay — GB/T Style Word (.docx) Redline & Statutory Review Exporter.
"""

from __future__ import annotations

import datetime as dt
import io
from typing import Any

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from backend.rules_kb import MANDATORY_COMPLIANCE_DISCLAIMER


def _set_east_asian_font(run, font_name: str = "PingFang SC", size_pt: float = 10.5, bold: bool = False, color: RGBColor | None = None) -> None:
    run.font.name = font_name
    run.font.size = Pt(size_pt)
    run.bold = bold
    if color is not None:
        run.font.color.rgb = color
    r_pr = run._element.get_or_add_rPr()
    r_fonts = r_pr.get_or_add_rFonts()
    r_fonts.set(qn("w:eastAsia"), font_name)


def build_redline_docx_bytes(
    audit_record: dict[str, Any],
    order_record: dict[str, Any] | None = None,
    *,
    simulate_fault: bool = False,
) -> bytes:
    """
    Generate a GB/T-styled Word (.docx) contract statutory review & counter-clause deliverable.
    If `simulate_fault=True` (used for SLA auto-refund fault drill), raises RuntimeError so the
    transactional fulfillment engine automatically triggers `alipay.trade.refund`.
    """
    if simulate_fault:
        raise RuntimeError("SLA_FULFILLMENT_TIMEOUT: Word 批注排版引擎渲染超时（触发 SLA 自动原路退款保护）")

    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.85)
        section.bottom_margin = Inches(0.85)
        section.left_margin = Inches(0.9)
        section.right_margin = Inches(0.9)

    # 1. Header Banner & Document Title
    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_title = title_p.add_run("契卫 AI · 合同合规精审与红线对冲修订报告")
    _set_east_asian_font(r_title, size_pt=18, bold=True, color=RGBColor(10, 37, 64))

    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_sub = sub_p.add_run(
        f"报告编号：{audit_record['audit_id']}  |  生成时间：{dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  参考排版：GB/T 9704 商事文书规范"
    )
    _set_east_asian_font(r_sub, size_pt=9.5, color=RGBColor(95, 108, 123))

    # Mandatory Compliance Notice Box
    disc_p = doc.add_paragraph()
    r_disc = disc_p.add_run(f"【合规声明】{MANDATORY_COMPLIANCE_DISCLAIMER}")
    _set_east_asian_font(r_disc, size_pt=9.5, bold=True, color=RGBColor(180, 83, 9))

    # 2. Executive Summary & Alipay Settlement Receipt Table
    h1 = doc.add_paragraph()
    _set_east_asian_font(h1.add_run("一、审查总览与支付宝履约凭证"), size_pt=13, bold=True, color=RGBColor(22, 119, 255))

    meta_table = doc.add_table(rows=5, cols=2)
    meta_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    meta_table.style = "Table Grid"
    findings = audit_record.get("all_findings", [])
    high_cnt = sum(1 for f in findings if f["severity"] == "HIGH")
    med_cnt = sum(1 for f in findings if f["severity"] == "MEDIUM")

    receipt_line = "权益通行证核销解锁"
    if order_record:
        receipt_line = (
            f"商户单号 {order_record.get('out_trade_no')} | "
            f"支付宝流水 {order_record.get('trade_no') or 'PASS-REDEEM'} | "
            f"实付 ¥{order_record.get('amount')} ({order_record.get('plan_code')})"
        )

    rows_data = [
        ("合同名称与类别", f"{audit_record['title']}（{audit_record.get('category_label', '商事合同')}）"),
        ("综合风险指数", f"{audit_record['risk_score']} / 100 — {audit_record['risk_level']}"),
        ("检出风险条款统计", f"共检出 {len(findings)} 处核心条款风险（高危红线 {high_cnt} 处，中度风险 {med_cnt} 处）"),
        ("隐私合规脱敏保护", f"已自动掩码脱敏 {audit_record.get('pii_masked_count', 0)} 处敏感个人信息标识"),
        ("支付宝履约结算凭证", receipt_line),
    ]
    for idx, (label, val) in enumerate(rows_data):
        c0, c1 = meta_table.rows[idx].cells
        c0.text = ""
        c1.text = ""
        _set_east_asian_font(c0.paragraphs[0].add_run(label), size_pt=10, bold=True, color=RGBColor(15, 23, 42))
        _set_east_asian_font(c1.paragraphs[0].add_run(val), size_pt=10, color=RGBColor(51, 65, 85))

    # 3. Clause-by-Clause Statutory Redline & Counter-Clause Section
    h2 = doc.add_paragraph()
    h2.paragraph_format.space_before = Pt(14)
    _set_east_asian_font(h2.add_run("二、逐条法条引用精审与可签约对冲改写方案"), size_pt=13, bold=True, color=RGBColor(22, 119, 255))

    for idx, item in enumerate(findings, start=1):
        sev_label = "【高危红线】" if item["severity"] == "HIGH" else "【中度风险】" if item["severity"] == "MEDIUM" else "【合规提示】"
        sev_color = RGBColor(220, 38, 38) if item["severity"] == "HIGH" else RGBColor(217, 119, 6)

        cp = doc.add_paragraph()
        cp.paragraph_format.space_before = Pt(10)
        _set_east_asian_font(cp.add_run(f"{idx}. {sev_label} {item['title']}（规则号：{item['rule_id']}）"), size_pt=11.5, bold=True, color=sev_color)

        p_orig = doc.add_paragraph()
        _set_east_asian_font(p_orig.add_run("▸ 原合同命中高危表述："), size_pt=10, bold=True)
        _set_east_asian_font(p_orig.add_run(item["matched_clause"]), size_pt=10, color=RGBColor(127, 29, 29))

        p_law = doc.add_paragraph()
        _set_east_asian_font(p_law.add_run("▸ 法条依据："), size_pt=10, bold=True)
        _set_east_asian_font(p_law.add_run(f"{item['statute_citation']} — {item['statute_summary']}"), size_pt=10, color=RGBColor(30, 58, 138))

        p_risk = doc.add_paragraph()
        _set_east_asian_font(p_risk.add_run("▸ 风险穿透剖析："), size_pt=10, bold=True)
        _set_east_asian_font(p_risk.add_run(item["risk_explanation"]), size_pt=10, color=RGBColor(51, 65, 85))

        p_fix = doc.add_paragraph()
        _set_east_asian_font(p_fix.add_run("▸ 建议替换签约条款："), size_pt=10, bold=True, color=RGBColor(5, 150, 105))
        _set_east_asian_font(p_fix.add_run(item["hedged_rewrite"]), size_pt=10, bold=True, color=RGBColor(6, 95, 70))

    # 4. Desensitized Original Text Appendix & Signature Placeholder
    h3 = doc.add_paragraph()
    h3.paragraph_format.space_before = Pt(14)
    _set_east_asian_font(h3.add_run("三、脱敏后送审合同原文留档与签署栏"), size_pt=13, bold=True, color=RGBColor(22, 119, 255))

    for line in audit_record.get("desensitized_text", "").splitlines():
        if line.strip():
            lp = doc.add_paragraph()
            lp.paragraph_format.space_after = Pt(3)
            _set_east_asian_font(lp.add_run(line.strip()), size_pt=9.5, color=RGBColor(71, 85, 105))

    sig_p = doc.add_paragraph()
    sig_p.paragraph_format.space_before = Pt(16)
    _set_east_asian_font(
        sig_p.add_run("甲方（盖章/签字）：____________________        乙方（盖章/签字）：____________________\n签署日期：______年____月____日"),
        size_pt=10.5,
        bold=True,
    )

    footer_p = doc.add_paragraph()
    footer_p.paragraph_format.space_before = Pt(10)
    _set_east_asian_font(
        footer_p.add_run(f"契卫 AI · Alipay PAYATHON 2026 SkillPay 商业履约引擎生成 | {MANDATORY_COMPLIANCE_DISCLAIMER}"),
        size_pt=8.5,
        color=RGBColor(148, 163, 184),
    )

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
