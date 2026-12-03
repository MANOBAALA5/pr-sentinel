export function subscribeToReviewStream(onEvent) {
  const source = new EventSource("api/stream");
  source.addEventListener("review_completed", (e) => {
    let data = {};
    try { data = JSON.parse(e.data); } catch (_) {}
    onEvent("review_completed", data);
  });
  source.addEventListener("decision_applied", (e) => {
    let data = {};
    try { data = JSON.parse(e.data); } catch (_) {}
    onEvent("decision_applied", data);
  });
  return source;
}