export async function fetchDashboardState() {
  const res = await fetch("api/state");
  if (!res.ok) throw new Error(`State load failed (${res.status})`);
  return res.json();
}

export async function fetchReviewDetail(reviewId) {
  const res = await fetch(`api/reviews/${encodeURIComponent(reviewId)}`);
  if (!res.ok) throw new Error(`Failed to load review ${reviewId}`);
  return res.json();
}

export async function fetchSampleDiff() {
  const res = await fetch("api/sample-diff");
  if (!res.ok) throw new Error("Failed to fetch sample PR diff");
  return res.json();
}

export async function postScanPR(payload) {
  const res = await fetch("api/reviews/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || "PR review scan failed");
  return data;
}

export async function postMergeDecision(reviewId, decision, reviewerId = "TECH_LEAD_MANO", notes = "") {
  const res = await fetch("api/decisions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      review_id: reviewId,
      decision,
      reviewer_id: reviewerId,
      notes,
    }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || "Failed to record decision");
  return data;
}