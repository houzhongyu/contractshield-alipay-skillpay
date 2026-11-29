// ContractShield SkillPay — Frontend Workbench & Alipay Cashier Controller

let SAMPLES = [];
let currentSampleId = null;
let currentAudit = null;
let currentOrder = null;
let selectedPlan = "skill_pay";
let gatewayRuntime = null;

// Session-scoped buyer bearer tokens (never leaked by public /api/audits/{id} or /api/ledger)
const unlockTokensByAudit = {};
const unlockTokensByOrder = {};
const pollTokensByOrder = {};
const myRealOrdersByMasked = {};

function maskTradeClientSide(val) {
  if (!val) return "";
  const s = String(val).trim();
  return s.length > 12 ? `${s.slice(0, 8)}****${s.slice(-4)}` : s;
}

function rememberUnlockCredentials(auditState, orderNo) {
  if (orderNo) {
    myRealOrdersByMasked[maskTradeClientSide(orderNo)] = orderNo;
  }
  if (auditState && auditState.audit_id && auditState.unlock_token) {
    unlockTokensByAudit[auditState.audit_id] = auditState.unlock_token;
    if (orderNo) {
      unlockTokensByOrder[orderNo] = auditState.unlock_token;
    }
    if (auditState.unlocked_by_ref && String(auditState.unlocked_by_ref).startsWith("CS") && !String(auditState.unlocked_by_ref).includes("*")) {
      unlockTokensByOrder[auditState.unlocked_by_ref] = auditState.unlock_token;
      myRealOrdersByMasked[maskTradeClientSide(auditState.unlocked_by_ref)] = auditState.unlocked_by_ref;
    }
  }
}

function showToast(msg) {
  const el = document.getElementById("toastBox");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.remove("show"), 4200);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function switchView(view) {
  document.getElementById("viewWorkbench").classList.toggle("active", view === "workbench");
  document.getElementById("viewLedger").classList.toggle("active", view === "ledger");
  document.getElementById("tabWorkbenchBtn").classList.toggle("active", view === "workbench");
  document.getElementById("tabLedgerBtn").classList.toggle("active", view === "ledger");
  window.scrollTo(0, 0);
  if (view === "ledger") {
    loadLedger();
  }
}

async function initApp() {
  const ct = document.getElementById("contractText");
  ct.addEventListener("input", () => {
    document.getElementById("charCounter").textContent = `当前字数：${ct.value.replace(/\s+/g, "").length} 字`;
  });

  const [healthRes, samplesRes] = await Promise.all([
    fetch("/api/health").then((r) => r.json()),
    fetch("/api/samples").then((r) => r.json()),
  ]);

  gatewayRuntime = healthRes.gateway;
  document.getElementById("gatewayModeBadge").textContent =
    `${gatewayRuntime.mode === "live_openapi" ? "🟢 生产网关" : "🧪 评审沙箱"} · ${gatewayRuntime.mode_label}`;

  SAMPLES = samplesRes.samples || [];
  renderSamplePills();
  await loadLedgerSummaryChip();

  // Handle synchronous return redirect `/?audit_id=...&order=...&pt=...`
  const params = new URLSearchParams(window.location.search);
  const retOrder = params.get("order");
  const retPt = params.get("pt") || "";
  if (retOrder && retPt) {
    pollTokensByOrder[retOrder] = retPt;
    const vRes = await fetch(`/api/orders/${encodeURIComponent(retOrder)}/verify`, {
      headers: { "X-Poll-Token": retPt },
    });
    if (vRes.ok) {
      const vData = await vRes.json();
      if (vData.unlocked && vData.audit) {
        rememberUnlockCredentials(vData.audit, retOrder);
        currentAudit = vData.audit;
        renderAuditResult(currentAudit);
        return;
      }
    }
  }

  if (SAMPLES.length > 0) {
    await selectSample(SAMPLES[0].sample_id, true);
  }
}

function renderSamplePills() {
  const grid = document.getElementById("sampleGrid");
  grid.innerHTML = SAMPLES.map(
    (s) => `
    <button class="sample-pill ${s.sample_id === currentSampleId ? "selected" : ""}"
            data-sample-id="${escapeHtml(s.sample_id)}"
            onclick="selectSample('${escapeHtml(s.sample_id)}', false)">
      <span class="sp-badge">${escapeHtml(s.badge)}</span>
      <span class="sp-name">${escapeHtml(s.title.replace("（合成样本）", ""))}</span>
    </button>
  `
  ).join("");
}

async function selectSample(sampleId, autoRunPreview = false) {
  currentSampleId = sampleId;
  renderSamplePills();
  const detail = await fetch(`/api/samples/${encodeURIComponent(sampleId)}`).then((r) => r.json());
  document.getElementById("contractTitle").value = detail.title;
  document.getElementById("contractText").value = detail.content;
  document.getElementById("charCounter").textContent =
    `当前字数：${detail.content.replace(/\s+/g, "").length} 字`;
  if (autoRunPreview) {
    await runFreePreview();
  }
}

async function handleFileUpload(event) {
  const file = event.target.files?.[0];
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  const btn = document.getElementById("runPreviewBtn");
  btn.textContent = "⏳ 正在解析文件并执行法条扫描...";
  try {
    const resp = await fetch("/api/audits/upload", { method: "POST", body: fd });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "上传失败");
    currentAudit = data;
    document.getElementById("contractTitle").value = data.title;
    renderAuditResult(data);
    showToast(`已成功解析《${data.title}》并完成免费风险预检！`);
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.textContent = "🔍 立即免费初筛预检（秒级识别首条高危红线）";
  }
}

async function runFreePreview() {
  const title = document.getElementById("contractTitle").value.trim() || "待审查商事合同";
  const text = document.getElementById("contractText").value;
  if (text.trim().length < 10) {
    showToast("请先选择样本或粘贴不少于 10 个字的合同内容。");
    return;
  }
  const btn = document.getElementById("runPreviewBtn");
  btn.disabled = true;
  btn.textContent = "⏳ 正在执行 PII 隐私脱敏与法条扫描...";
  try {
    const resp = await fetch("/api/audits/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title, text }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "预检失败");
    currentAudit = data;
    renderAuditResult(data);
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "🔍 立即免费初筛预检（秒级识别首条高危红线）";
  }
}

function renderFindingCard(f, idxLabel, isFreeHook = false) {
  const isHigh = f.severity === "HIGH";
  return `
    <div class="finding-card ${isHigh ? "high" : "medium"}">
      <div class="finding-head">
        <div>
          <span class="sev-tag ${isHigh ? "" : "medium"}">${isHigh ? "高危红线" : "中度风险"} · ${escapeHtml(f.rule_id)}</span>
          <strong style="margin-left:6px;font-size:14.5px;">${escapeHtml(idxLabel)} ${escapeHtml(f.title)}</strong>
        </div>
        ${isFreeHook ? '<span class="free-tag">🎁 免费引流钩子已完整展示</span>' : '<span class="free-tag">✅ 支付宝验签已解锁</span>'}
      </div>
      <div class="clause-quote"><strong>原合同命中风险表述：</strong>${escapeHtml(f.matched_clause)}</div>
      <div class="law-cite"><strong>真实法条依据：</strong>${escapeHtml(f.statute_citation)} —— ${escapeHtml(f.statute_summary)}</div>
      <div style="font-size:12.5px;color:#334155;margin-top:6px;"><strong>风险穿透剖析：</strong>${escapeHtml(f.risk_explanation)}</div>
      <div class="rewrite-box">✍️ 建议可直接替换签约条款：${escapeHtml(f.hedged_rewrite)}</div>
    </div>
  `;
}

function renderAuditResult(audit) {
  const container = document.getElementById("auditResultContainer");
  const deg = Math.round((audit.risk_score / 100) * 360);
  const tokenPayPrice = audit.pricing?.token_pay?.amount || "0.99";
  const skillPayPrice = audit.pricing?.skill_pay?.amount || "9.90";
  const unlockTok = audit.unlock_token || unlockTokensByAudit[audit.audit_id] || "";
  const docxHref = unlockTok
    ? `/api/audits/${encodeURIComponent(audit.audit_id)}/export.docx?unlock_token=${encodeURIComponent(unlockTok)}`
    : "#";
  const hasFullAuthorizedView = Boolean(audit.unlocked && Array.isArray(audit.all_findings) && unlockTok);

  let bodyHtml = `
    <div class="score-hero">
      <div class="score-ring" style="--deg:${deg}deg;">
        <div class="score-ring-inner">
          <div class="score-num">${audit.risk_score}</div>
          <div class="score-lbl">风险指数 /100</div>
        </div>
      </div>
      <div class="score-meta">
        <div style="font-size:11.5px;color:#93c5fd;font-weight:600;">审查单号 ${escapeHtml(audit.audit_id)} · ${escapeHtml(audit.category_label)}</div>
        <h2>${escapeHtml(audit.title)}</h2>
        <div style="font-size:13px;color:#fca5a5;font-weight:600;">综合判定：${escapeHtml(audit.risk_level)}</div>
        <div class="badge-row">
          <span class="stat-pill high">检出高危红线 ${audit.counts.high} 处</span>
          <span class="stat-pill">中度风险 ${audit.counts.medium} 处</span>
          <span class="stat-pill">🛡️ PII 隐私已自动脱敏 ${audit.pii_masked_count} 处</span>
          ${
            hasFullAuthorizedView
              ? `<span class="stat-pill unlocked">🔓 已通过支付宝验签解锁（凭证 ${escapeHtml(audit.unlocked_by_ref)}）</span>`
              : `<span class="stat-pill">🔒 免费试读 1 条 / 待解锁 ${audit.counts.locked} 条核心红线</span>`
          }
        </div>
      </div>
      <div>
        ${
          hasFullAuthorizedView
            ? `<a class="btn-emerald" href="${escapeHtml(docxHref)}" target="_blank">📥 下载 GB/T Word 红线修订稿 (.docx)</a>`
            : `<button class="btn-primary" style="white-space:nowrap;" onclick="openCashierModal('skill_pay')">支 唤起支付宝收银台解锁</button>`
        }
      </div>
    </div>
  `;

  if (hasFullAuthorizedView) {
    const orderRef = audit.unlocked_by_ref || "";
    const canRefundOrder = orderRef.startsWith("CS");
    bodyHtml += `
      <div class="unlocked-toolbar">
        <div>
          <strong style="color:#065f46;">✅ 支付宝履约交付已完成！</strong>
          <span style="font-size:12.5px;color:#047857;margin-left:6px;">
            已完整解锁全部 ${audit.all_findings.length} 处真实法条引用、可签约对冲改写方案与 Word 批注修订稿导出权限。
          </span>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <a class="btn-emerald" id="downloadDocxBtn" href="${escapeHtml(docxHref)}" download>📥 导出 Word 修订版合同 (.docx)</a>
          ${
            canRefundOrder
              ? `<button class="btn-outline-danger" onclick="triggerOrderRefund('${escapeHtml(orderRef)}')">↩️ 演示 SLA 异常原路退款</button>`
              : ""
          }
        </div>
      </div>
      ${audit.all_findings.map((f, idx) => renderFindingCard(f, `第 ${idx + 1} 处 ·`, false)).join("")}
    `;
  } else {
    bodyHtml += renderFindingCard(audit.free_preview_finding, "第 1 处 ·", true);
    bodyHtml += `
      <div class="paywall-panel">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
          <div>
            <strong style="font-size:15.5px;color:#0a2540;">🔒 剩余 ${audit.counts.locked} 处致命签约红线与《GB/T 可签约 Word 修订版合同》已锁定</strong>
            <div style="font-size:12.5px;color:#475569;margin-top:3px;">
              支持 <strong>Token Pay 按量微支付（本篇仅需 ¥${escapeHtml(tokenPayPrice)}）</strong>、<strong>Skill Pay 单次全量解锁（¥${escapeHtml(skillPayPrice)}）</strong> 或 <strong>Vibe Pay 10次通行证（¥29.90）</strong>
            </div>
          </div>
          <span style="font-size:11.5px;color:#1677ff;background:#fff;border:1px solid #bfdbfe;padding:4px 10px;border-radius:8px;font-weight:700;">
            承诺 SLA：交付生成失败/超时自动触发 alipay.trade.refund 原路全额退款
          </span>
        </div>

        <div class="locked-stub-list">
          ${audit.locked_finding_stubs
            .map(
              (stub) => `
            <div class="locked-stub">
              <span>${escapeHtml(stub.masked_title)}</span>
              <span class="sev-tag ${stub.severity === "HIGH" ? "" : "medium"}">${escapeHtml(stub.statute_domain)}</span>
            </div>
          `
            )
            .join("")}
        </div>

        <div class="paywall-cta-row">
          <button class="btn-primary" style="flex:1;min-width:260px;" id="openAlipayCashierBtn" onclick="openCashierModal('skill_pay')">
            支 打开支付宝 AI 付收银台（扫码秒级解锁全部 ${audit.counts.total} 处改写方案 + Word 导出）
          </button>
          <button class="btn-secondary" onclick="inspectHttp402Challenge()">
            🤖 查看 HTTP 402 自动买单协议载荷
          </button>
        </div>
      </div>
    `;
  }

  bodyHtml += `
    <div style="margin-top:14px;font-size:11.5px;color:#64748b;text-align:right;">
      ⚖️ ${escapeHtml(audit.disclaimer)}
    </div>
  `;
  container.innerHTML = bodyHtml;
}

// ==================== ALIPAY CASHIER MODAL LOGIC ====================

async function openCashierModal(defaultPlan = "skill_pay") {
  if (!currentAudit) return;
  selectedPlan = defaultPlan;
  document.getElementById("slaFaultDrillCheckbox").checked = false;
  document.getElementById("cashierModal").classList.add("open");
  renderCashierPlanCards();
  await recreateOrderForPlan();
}

let livePollTimer = null;

function stopLivePayPolling() {
  if (livePollTimer) {
    clearInterval(livePollTimer);
    livePollTimer = null;
  }
}

function startLivePayPolling() {
  stopLivePayPolling();
  livePollTimer = setInterval(() => {
    pollVerifyCurrentOrder(true);
  }, 3000);
}

function closeCashierModal() {
  stopLivePayPolling();
  document.getElementById("cashierModal").classList.remove("open");
}

function renderCashierPlanCards() {
  if (!currentAudit) return;
  const p = currentAudit.pricing;
  const plans = [p.skill_pay, p.token_pay, p.vibe_pass];
  const wrap = document.getElementById("cashierPlanCards");
  wrap.innerHTML = plans
    .map(
      (pl) => `
    <div class="plan-card ${pl.plan_code === selectedPlan ? "active" : ""}"
         id="planCard_${escapeHtml(pl.plan_code)}"
         onclick="switchCashierPlan('${escapeHtml(pl.plan_code)}')">
      <div class="plan-card-top">
        <span class="plan-badge">${escapeHtml(pl.track_badge)}</span>
        <span class="plan-price">¥${escapeHtml(pl.amount)}</span>
      </div>
      <div class="plan-desc">${escapeHtml(pl.title)}</div>
    </div>
  `
    )
    .join("");

  const tb = p.token_pay.token_breakdown;
  const meterEl = document.getElementById("cashierMeterDetail");
  if (selectedPlan === "token_pay" && tb) {
    meterEl.innerHTML =
      `【Token Pay / Machine Pay 实时透明算力账单明细】\n` +
      `• 脱敏后有效字符数：${tb.clean_char_count} 字 → 文本预扫费 ¥${tb.char_scan_fee_cny} (¥0.02/千字)\n` +
      `• 词元消耗：输入 ${tb.input_contract_tokens} + 法条检索 ${tb.statutory_rag_tokens} + 改写 ${tb.hedged_rewrite_tokens} = ${tb.total_tokens} Tokens\n` +
      `• 推理词元费：¥${tb.reasoning_fee_cny} (¥0.35/千Tokens) | 保底门槛 ¥0.99 → 实付 ¥${tb.final_payable_cny}`;
  } else if (selectedPlan === "vibe_pass") {
    meterEl.innerHTML =
      `【Vibe Pay 专业通行证权益明细】\n` +
      `• 支付成功后立即自动解锁当前合同，并额外签发 1 张含 9 次剩余额度的 VPASS 通行证码\n` +
      `• 支持团队或个人在 30 天内跨合同免扫码秒级核销，退款时自动级联吊销名下核销合同`;
  } else {
    meterEl.innerHTML =
      `【Skill Pay 单次履约交付与个人免执照 MCP 映射】\n` +
      `• 默认兼容个人开发者免营业执照工具：@alipay/mcp-server-alipay → create-alipay-payment-agent\n` +
      `• 验签通过秒级解锁全部 ${currentAudit.counts.total} 处法条对冲改写条款 + GB/T Word (.docx) 批注合同导出`;
  }
}

async function switchCashierPlan(planCode) {
  selectedPlan = planCode;
  renderCashierPlanCards();
  await recreateOrderForPlan();
}

async function recreateOrderForPlan() {
  if (!currentAudit) return;
  const simulateFault = document.getElementById("slaFaultDrillCheckbox").checked;
  document.getElementById("cashierQrFrame").innerHTML =
    '<span style="font-size:12px;color:#64748b;">正在生成 RSA2 签名订单...</span>';

  const resp = await fetch("/api/orders/create", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      audit_id: currentAudit.audit_id,
      plan_code: selectedPlan,
      simulate_sla_fault: simulateFault,
    }),
  });
  const order = await resp.json();
  currentOrder = order;
  if (order.out_trade_no && order.poll_token) {
    pollTokensByOrder[order.out_trade_no] = order.poll_token;
    myRealOrdersByMasked[maskTradeClientSide(order.out_trade_no)] = order.out_trade_no;
  }
  document.getElementById("cashierAmountDisplay").textContent = `¥${order.amount}`;
  document.getElementById("cashierOrderNoDisplay").textContent = `商户单号：${order.out_trade_no}`;
  document.getElementById("cashierQrFrame").innerHTML = `<img src="${order.qr_image_data_uri}" alt="支付宝收款二维码" />`;

  const sandboxBtn = document.getElementById("sandboxScanPayBtn");
  const isLive = order.gateway_mode === "live_openapi";
  sandboxBtn.style.display = isLive ? "none" : "inline-flex";
  const slaToggle = document.querySelector(".sla-drill-toggle");
  if (slaToggle) slaToggle.style.display = isLive ? "none" : "flex";
  if (isLive) {
    startLivePayPolling();
  } else {
    stopLivePayPolling();
  }
}

async function triggerSandboxScanPay() {
  if (!currentOrder) return;
  const btn = document.getElementById("sandboxScanPayBtn");
  btn.disabled = true;
  btn.textContent = "⏳ 正在模拟手机扫码并验证 RSA2 异步回调...";
  try {
    const pt = currentOrder.poll_token || pollTokensByOrder[currentOrder.out_trade_no] || "";
    const resp = await fetch(`/api/orders/${encodeURIComponent(currentOrder.out_trade_no)}/sandbox-pay`, {
      method: "POST",
      headers: { "X-Poll-Token": pt },
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "沙箱支付失败");

    rememberUnlockCredentials(data.audit_state, currentOrder.out_trade_no);
    currentAudit = data.audit_state;
    renderAuditResult(currentAudit);
    await loadLedgerSummaryChip();
    closeCashierModal();

    if (data.settlement.sla_auto_refund_triggered) {
      showToast(`⚠️ SLA 故障演练生效：检测到 Word 渲染超时，已自动调用 alipay.trade.refund 原路全额退款 ¥${currentOrder.amount}！`);
      switchView("ledger");
    } else if (data.settlement.pass_code_issued) {
      document.getElementById("passCodeInput").value = data.settlement.pass_code_issued;
      showToast(`🎉 支付宝验签成功！已解锁本合同并签发 10 次通行证：${data.settlement.pass_code_issued}`);
    } else {
      showToast(`🎉 支付宝 RSA2 验签通过！已秒级解锁全部红线改写方案与 Word 修订稿下载。`);
    }
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "📱 沙箱一键模拟支付宝扫码付款（RSA2 签名回调）";
  }
}

async function pollVerifyCurrentOrder(silent = false) {
  if (!currentOrder) return;
  const pt = currentOrder.poll_token || pollTokensByOrder[currentOrder.out_trade_no] || "";
  const resp = await fetch(`/api/orders/${encodeURIComponent(currentOrder.out_trade_no)}/verify`, {
    headers: { "X-Poll-Token": pt },
  });
  const data = await resp.json();
  if (data.unlocked && data.audit) {
    stopLivePayPolling();
    rememberUnlockCredentials(data.audit, currentOrder.out_trade_no);
    currentAudit = data.audit;
    renderAuditResult(currentAudit);
    await loadLedgerSummaryChip();
    closeCashierModal();
    showToast("✅ alipay.trade.query 核验支付成功，已自动解锁！");
  } else if (!silent) {
    showToast(`当前支付宝订单状态：${data.order.status}（尚未完成扫码付款）`);
  }
}

async function redeemVibePass() {
  if (!currentAudit) {
    showToast("请先对一份合同执行免费初筛预检。");
    return;
  }
  const code = document.getElementById("passCodeInput").value.trim();
  if (!code) {
    showToast("请输入有效的 VPASS 通行证编码。");
    return;
  }
  const resp = await fetch("/api/passes/redeem", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ audit_id: currentAudit.audit_id, pass_code: code }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    showToast(data.detail || "通行证核销失败");
    return;
  }
  rememberUnlockCredentials(data, null);
  currentAudit = data;
  renderAuditResult(currentAudit);
  await loadLedgerSummaryChip();
  showToast(`⚡ 通行证核销成功！已免扫码秒级解锁全部法条精审与 Word 导出。`);
}

async function inspectHttp402Challenge() {
  if (!currentAudit) return;
  const resp = await fetch(`/api/audits/${encodeURIComponent(currentAudit.audit_id)}/full?plan_code=token_pay`);
  const body = await resp.json();
  const headersPreview = {
    HTTP_STATUS: resp.status,
    amtPaymentLink: resp.headers.get("amtPaymentLink"),
    "Payment-Needed": (resp.headers.get("Payment-Needed") || "").slice(0, 64) + "...",
    "WWW-Authenticate": resp.headers.get("WWW-Authenticate"),
  };
  document.getElementById("http402JsonPre").textContent = JSON.stringify(
    { responseHeaders: headersPreview, challengePayload: body },
    null,
    2
  );
  document.getElementById("http402Modal").classList.add("open");
}

// ==================== MERCHANT LEDGER & SLA REFUND ====================

async function loadLedgerSummaryChip() {
  const data = await fetch("/api/ledger?limit=10").then((r) => r.json());
  document.getElementById("navNetRevenue").textContent = `¥${data.summary.net_revenue_cny}`;
}

async function loadLedger() {
  const data = await fetch("/api/ledger?limit=30").then((r) => r.json());
  const s = data.summary;
  document.getElementById("navNetRevenue").textContent = `¥${s.net_revenue_cny}`;
  document.getElementById("kpiGross").textContent = `¥${s.gross_settled_cny}`;
  document.getElementById("kpiRefund").textContent = `¥${s.sla_refunded_cny}`;
  document.getElementById("kpiNet").textContent = `¥${s.net_revenue_cny}`;
  document.getElementById("kpiChain").textContent = s.hash_chain_integrity_verified
    ? `✅ 100% 验真 (${s.total_ledger_events} 区块)`
    : "❌ 链校验异常";

  const tracks = [
    { key: "skill_pay", label: "Skill Pay · 单次精审 (¥9.90)" },
    { key: "token_pay", label: "Machine Pay / HTTP 402 按量微付" },
    { key: "vibe_pass", label: "Vibe Pay · 专业10次通行证 (¥29.90)" },
  ];
  document.getElementById("trackBreakdownBar").innerHTML = tracks
    .map(
      (t) => `
    <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:11px;padding:12px 14px;">
      <div style="font-size:12px;color:#64748b;font-weight:600;">${escapeHtml(t.label)}</div>
      <div class="mono" style="font-size:21px;font-weight:800;color:#0a2540;margin-top:4px;">¥${escapeHtml(s.net_by_track_cny[t.key] || "0.00")}</div>
    </div>
  `
    )
    .join("");

  const passes = data.active_passes || [];
  document.getElementById("activePassesWrap").innerHTML = passes.length
    ? `<div style="font-size:12.5px;color:#334155;"><strong>🎫 已签发 Vibe Pay 通行证钱包（公共账本自动掩码保护）：</strong> ` +
      passes
        .map(
          (pw) =>
            `<span class="mono" style="background:#eff6ff;border:1px solid #bfdbfe;padding:3px 9px;border-radius:6px;margin-right:8px;">
              ${escapeHtml(pw.pass_code)} (剩余 ${pw.remaining_quota}/${pw.total_quota} 次 · ${escapeHtml(pw.status)})
            </span>`
        )
        .join("") +
      `</div>`
    : "";

  const ordersBody = document.getElementById("ordersTableBody");
  if (!data.recent_orders.length) {
    ordersBody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:#94a3b8;padding:24px;">暂无订单记录</td></tr>';
  } else {
    ordersBody.innerHTML = data.recent_orders
      .map(
        (o) => {
          const realOrderNo = myRealOrdersByMasked[o.out_trade_no] || "";
          const canRefund = o.status === "TRADE_SUCCESS" && realOrderNo && unlockTokensByOrder[realOrderNo];
          return `
      <tr>
        <td class="mono">
          <strong>${escapeHtml(o.out_trade_no)}</strong><br/>
          <span style="color:#64748b;">${escapeHtml(o.trade_no || "待扫码付款")}</span>
        </td>
        <td>${escapeHtml(o.plan_code)}</td>
        <td class="mono" style="font-weight:700;">¥${escapeHtml(o.amount)}</td>
        <td>
          <span class="status-badge ${escapeHtml(o.status)}">${escapeHtml(o.status)}</span>
          <span style="font-size:11px;color:#64748b;margin-left:4px;">回调×${o.notify_count}</span>
        </td>
        <td>
          ${
            canRefund
              ? `<button class="btn-outline-danger" style="padding:5px 10px;font-size:11.5px;" onclick="triggerOrderRefund('${escapeHtml(realOrderNo)}')">↩️ 触发 SLA 原路退款</button>`
              : o.status === "REFUNDED_SLA"
              ? `<span style="font-size:11px;color:#dc2626;">已全额退回支付宝</span>`
              : o.status === "TRADE_SUCCESS"
              ? `<span style="font-size:11px;color:#059669;">已验签入账（掩码保护）</span>`
              : `<span style="font-size:11px;color:#94a3b8;">—</span>`
          }
        </td>
      </tr>
    `;
        }
      )
      .join("");
  }

  const evBody = document.getElementById("ledgerEventsBody");
  evBody.innerHTML = data.ledger_events
    .map(
      (ev) => `
    <tr>
      <td class="mono">${ev.seq}</td>
      <td><strong style="font-size:11.5px;">${escapeHtml(ev.event_type)}</strong></td>
      <td class="mono" style="font-weight:700;color:${ev.delta_cny.startsWith("-") ? "#dc2626" : ev.delta_cny.startsWith("+") ? "#059669" : "#64748b"};">
        ${escapeHtml(ev.delta_cny)}
      </td>
      <td class="mono">¥${escapeHtml(ev.net_balance_after_cny)}</td>
      <td class="mono" style="color:#64748b;">${escapeHtml(ev.entry_hash_short)}…</td>
    </tr>
  `
    )
    .join("");
}

async function triggerOrderRefund(outTradeNo) {
  const unlockTok = unlockTokensByOrder[outTradeNo] || (currentAudit && unlockTokensByAudit[currentAudit.audit_id]) || "";
  const resp = await fetch(`/api/orders/${encodeURIComponent(outTradeNo)}/refund`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      reason: "买家/工作台演练 SLA 超时保障原路全额退款 (alipay.trade.refund)",
      unlock_token: unlockTok,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    showToast(data.detail || "退款失败");
    return;
  }
  delete unlockTokensByOrder[outTradeNo];
  if (currentAudit) {
    delete unlockTokensByAudit[currentAudit.audit_id];
    const refreshed = await fetch(`/api/audits/${encodeURIComponent(currentAudit.audit_id)}`).then((r) => r.json());
    currentAudit = refreshed;
    renderAuditResult(currentAudit);
  }
  await loadLedger();
  showToast(`↩️ 订单 ${outTradeNo} 已通过 alipay.trade.refund 原路退回 ¥${data.refund_amount}，解锁凭证已级联吊销！`);
}

window.addEventListener("DOMContentLoaded", initApp);
