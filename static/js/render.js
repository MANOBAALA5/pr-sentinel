function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "") node.textContent = text;
  return node;
}

function getSeverityMeta(level) {
  switch (String(level || "").toUpperCase()) {
    case "CRITICAL":
    case "CHANGES_REQUESTED_BLOCKED":
    case "BLOCK_PR":
      return { cls: "badge-status badge-critical", label: `\u26D4 ${level}` };
    case "HIGH":
    case "MEDIUM":
    case "PENDING_REVIEW":
    case "REQUEST_CHANGES":
      return { cls: "badge-status badge-high", label: `\u26A0 ${level}` };
    default:
      return { cls: "badge-status badge-clean", label: `\u2713 ${level || "CLEAN"}` };
  }
}

export function renderDashboard(state, activeDetail, latestTrace = []) {
  const reviews = state.reviews || [];
  const audits = state.audit_logs || [];

  // 1. KPI Summary Strip
  const blockedCount = reviews.filter(
    (r) => r.recommendation === "BLOCK_PR" || r.status === "CHANGES_REQUESTED_BLOCKED"
  ).length;
  const avgLatency = reviews.length
    ? Math.round(reviews.reduce((sum, r) => sum + Number(r.latency_ms || 0), 0) / reviews.length)
    : 0;

  document.getElementById("kpiTotalReviews").textContent = String(reviews.length);
  document.getElementById("kpiBlockedCount").textContent = String(blockedCount);
  document.getElementById("kpiAvgLatency").textContent = `${avgLatency} ms`;
  document.getElementById("kpiAuditSignoffs").textContent = String(audits.length);

  // 2. Active PR Security Verdict & Line-by-Line Findings
  const detailContainer = document.getElementById("activeReviewContainer");
  detailContainer.replaceChildren();

  if (!activeDetail) {
    const empty = el(
      "div",
      "p-6 rounded-xl border border-dashed border-[#D4CCF0] bg-[#F8F7FC] text-sm text-[#4C4563] leading-relaxed"
    );
    empty.textContent =
      "No Pull Request audited yet. Paste any public GitHub PR URL above or click 'Load Sample Vulnerable PR' to run Tier-1 AST + Tier-2 Cyclic LangGraph Audit.";
    detailContainer.appendChild(empty);
  } else {
    const rep = activeDetail.report || {};
    const wrap = el("div", "space-y-4 animate-enter");

    // Top Verdict Header Card
    const headerBox = el("div", "p-4 rounded-xl border border-[#E9E5F5] bg-[#F8F7FC] space-y-3");
    const topRow = el("div", "flex flex-wrap items-center justify-between gap-2");
    const idAndTitle = el("div");
    idAndTitle.append(
      el("span", "mono-code text-xs font-semibold text-[#7C3AED]", `${activeDetail.review_id} • ${activeDetail.files_changed} file(s) • ${activeDetail.latency_ms} ms`),
      el("h3", "text-base font-bold text-[#0F0A1F] mt-0.5", activeDetail.pr_title)
    );

    const badges = el("div", "flex flex-wrap items-center gap-2");
    const riskMeta = getSeverityMeta(rep.overall_risk);
    const statusMeta = getSeverityMeta(activeDetail.status);
    badges.append(
      el("span", riskMeta.cls, riskMeta.label),
      el("span", statusMeta.cls, statusMeta.label),
      el("span", "badge-status badge-violet tabular-metric", `Confidence ${rep.confidence_score ?? 95}%`)
    );
    topRow.append(idAndTitle, badges);

    const execSummary = el("p", "text-sm text-[#0F0A1F] leading-relaxed", rep.executive_summary || "");

    // HITL Merge Gate Controls
    const hitlRow = el("div", "flex flex-wrap items-center gap-2.5 pt-1");
    const blockBtn = el("button", "btn-ui btn-danger-light text-xs", "\u26D4 Request Changes & Block PR");
    blockBtn.type = "button";
    blockBtn.dataset.action = "decide";
    blockBtn.dataset.reviewId = activeDetail.review_id;
    blockBtn.dataset.decision = "CHANGES_REQUESTED_BLOCKED";

    const approveBtn = el("button", "btn-ui btn-emerald-light text-xs", "\u2713 Approve Merge (HITL Sign-Off)");
    approveBtn.type = "button";
    approveBtn.dataset.action = "decide";
    approveBtn.dataset.reviewId = activeDetail.review_id;
    approveBtn.dataset.decision = "MERGE_APPROVED";

    hitlRow.append(blockBtn, approveBtn);
    headerBox.append(topRow, execSummary, hitlRow);
    wrap.appendChild(headerBox);

    // LangGraph Execution Trace (if present from live run)
    if (latestTrace && latestTrace.length > 0) {
      const traceBox = el("div", "p-3.5 rounded-xl border border-[#D4CCF0] bg-[#F3F0FF]/60 space-y-1.5");
      traceBox.appendChild(el("div", "text-xs font-bold text-[#6D28D9]", "LangGraph Cyclic Agent Execution Trace"));
      latestTrace.forEach((step) => {
        traceBox.appendChild(el("div", "mono-code text-xs text-[#0F0A1F]", `→ ${step}`));
      });
      wrap.appendChild(traceBox);
    }

    // Line-by-Line Findings Cards
    const findings = rep.findings || [];
    if (findings.length === 0) {
      const cleanNote = el(
        "div",
        "p-4 rounded-xl border border-[#A7F3D0] bg-[#ECFDF5] text-xs font-semibold text-[#059669]",
        "\u2713 Zero security vulnerabilities or coding standard violations detected across modified lines."
      );
      wrap.appendChild(cleanNote);
    } else {
      const listHeader = el("div", "text-xs font-bold uppercase tracking-wider text-[#4C4563]", `Line-Level Findings (${findings.length})`);
      wrap.appendChild(listHeader);

      findings.forEach((f) => {
        const sev = getSeverityMeta(f.severity);
        const fCard = el("article", "p-4 rounded-xl border border-[#E9E5F5] bg-white space-y-2.5 shadow-sm");
        const fTop = el("div", "flex flex-wrap items-center justify-between gap-2");
        fTop.append(
          el("span", "mono-code text-xs font-bold text-[#0F0A1F] tabular-metric", `${f.file_path} : Line ${f.line_number}`),
          el("div", "flex items-center gap-1.5")
        );
        fTop.lastChild.append(
          el("span", sev.cls, sev.label),
          el("span", "badge-status badge-violet", f.rule_citation)
        );

        const issueText = el("p", "text-sm text-[#0F0A1F] leading-relaxed", f.issue_summary);
        const fixBox = el("pre", "mono-code text-xs p-3 rounded-lg bg-[#F8F7FC] border border-[#E9E5F5] text-[#0F0A1F] overflow-x-auto whitespace-pre-wrap");
        fixBox.textContent = `Suggested Fix: ${f.suggested_fix}`;

        fCard.append(fTop, issueText, fixBox);
        wrap.appendChild(fCard);
      });
    }

    detailContainer.appendChild(wrap);
  }

  // 3. Recent Pull Request Audit History
  const historyList = document.getElementById("recentReviewsList");
  historyList.replaceChildren();
  if (reviews.length === 0) {
    historyList.appendChild(el("p", "text-xs text-[#71698A]", "No PR review history recorded yet."));
  } else {
    reviews.forEach((r) => {
      const isSelected = activeDetail && activeDetail.review_id === r.review_id;
      const btn = el(
        "button",
        `history-item w-full text-left p-3 rounded-xl border transition-all space-y-1 ${
          isSelected
            ? "border-[#7C3AED] bg-[#F3E8FF]/50"
            : "border-[#E9E5F5] bg-white hover:border-[#D4CCF0] hover:bg-[#F8F7FC]"
        }`
      );
      btn.type = "button";
      btn.dataset.action = "select-review";
      btn.dataset.reviewId = r.review_id;

      const row1 = el("div", "flex items-center justify-between gap-2");
      const meta = getSeverityMeta(r.overall_risk);
      row1.append(
        el("span", "mono-code text-xs font-bold text-[#7C3AED]", r.review_id),
        el("span", meta.cls, meta.label)
      );
      const row2 = el("div", "text-xs font-semibold text-[#0F0A1F] truncate", r.pr_title);
      const row3 = el("div", "text-[11px] text-[#71698A] tabular-metric", `Status: ${r.status} • AST Hits: ${r.static_findings_count} • ${r.latency_ms} ms`);
      btn.append(row1, row2, row3);
      historyList.appendChild(btn);
    });
  }

  // 4. Immutable HITL Merge-Gate Audit Trail
  const auditContainer = document.getElementById("auditLogsList");
  auditContainer.replaceChildren();
  if (audits.length === 0) {
    auditContainer.appendChild(el("p", "text-xs text-[#71698A]", "No human merge-gate decisions logged yet."));
  } else {
    audits.forEach((a) => {
      const row = el("div", "p-3 rounded-xl border border-[#E9E5F5] bg-[#F8F7FC] text-xs space-y-1 animate-enter");
      const top = el("div", "flex items-center justify-between gap-2");
      const dMeta = getSeverityMeta(a.decision);
      top.append(
        el("span", "mono-code font-bold text-[#0F0A1F]", `${a.review_id} (${a.reviewer_id})`),
        el("span", dMeta.cls, dMeta.label)
      );
      row.append(
        top,
        el("div", "text-[#4C4563] truncate", a.pr_title),
        el("div", "mono-code text-[11px] text-[#71698A]", a.decided_at)
      );
      auditContainer.appendChild(row);
    });
  }
}