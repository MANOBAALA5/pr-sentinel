import {
  fetchDashboardState,
  fetchReviewDetail,
  fetchSampleDiff,
  postMergeDecision,
  postScanPR,
} from "./api.js";
import { renderDashboard } from "./render.js";
import { subscribeToReviewStream } from "./stream.js";

let appState = { reviews: [], latest_detail: null, audit_logs: [] };
let activeDetail = null;
let latestTrace = [];
let toastTimer = null;

function showToast(message, isError = false) {
  const box = document.getElementById("statusToast");
  box.textContent = message;
  box.className = isError
    ? "animate-enter text-xs font-semibold px-4 py-3 rounded-xl border border-[#FECDD3] bg-[#FFF1F2] text-[#E11D48]"
    : "animate-enter text-xs font-semibold px-4 py-3 rounded-xl border border-[#D4CCF0] bg-[#F3E8FF] text-[#6D28D9]";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    box.className = "hidden";
  }, 4500);
}

async function refreshState(keepSelected = true) {
  try {
    appState = await fetchDashboardState();
    if (keepSelected && activeDetail) {
      const updated = await fetchReviewDetail(activeDetail.review_id);
      if (updated) activeDetail = updated;
    } else {
      activeDetail = appState.latest_detail;
    }
    renderDashboard(appState, activeDetail, latestTrace);
  } catch (err) {
    showToast("Unable to sync dashboard state. Verify FastAPI server is running.", true);
  }
}

document.getElementById("prScanForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const prUrl = document.getElementById("prUrlInput").value.trim();
  const rawDiff = document.getElementById("rawDiffInput").value.trim();
  const prTitle = document.getElementById("prTitleInput").value.trim() || "Pull Request Security Audit";

  if (!prUrl && !rawDiff) {
    showToast("Enter a public GitHub PR URL or paste a unified git diff first.", true);
    document.getElementById("prUrlInput").focus();
    return;
  }

  const submitBtn = document.getElementById("btnRunScan");
  submitBtn.disabled = true;
  submitBtn.textContent = "Running AST + LangGraph Audit...";
  showToast("Running Tier-1 AST Pre-Scanner + Tier-2 Hybrid OWASP RAG + Cyclic LangGraph Critic...");

  try {
    const res = await postScanPR({
      pr_url: prUrl || null,
      raw_diff: rawDiff || null,
      pr_title: prTitle,
    });
    activeDetail = res.review;
    latestTrace = res.trace_log || [];
    await refreshState(true);
    showToast(`Audit complete (${res.revisions} pass(es)) — verdict persisted.`);
  } catch (err) {
    showToast(err.message || "PR scan failed.", true);
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Run PR-Sentinel Audit";
  }
});

document.getElementById("btnLoadSample").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    const sample = await fetchSampleDiff();
    document.getElementById("prUrlInput").value = "";
    document.getElementById("prTitleInput").value = sample.pr_title;
    document.getElementById("rawDiffInput").value = sample.raw_diff;
    showToast("Sample vulnerable PR diff loaded. Click 'Run PR-Sentinel Audit' to inspect!");
  } catch (_) {
    showToast("Could not load sample diff.", true);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("activeReviewContainer").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action='decide']");
  if (!btn) return;
  btn.disabled = true;
  try {
    const rec = await postMergeDecision(btn.dataset.reviewId, btn.dataset.decision, "TECH_LEAD_MANO");
    await refreshState(true);
    showToast(`Merge Gate updated: ${rec.review_id} -> ${rec.status}`);
  } catch (err) {
    showToast(err.message || "Failed to apply decision.", true);
    btn.disabled = false;
  }
});

document.getElementById("recentReviewsList").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action='select-review']");
  if (!btn) return;
  try {
    latestTrace = [];
    activeDetail = await fetchReviewDetail(btn.dataset.reviewId);
    renderDashboard(appState, activeDetail, latestTrace);
  } catch (_) {
    showToast("Could not load selected review.", true);
  }
});

subscribeToReviewStream(() => refreshState(true));
refreshState(false);