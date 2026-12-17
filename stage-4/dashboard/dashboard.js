"use strict";

const testId = name => document.querySelector(`[data-testid="${name}"]`);
const form = document.querySelector("#access");
const field = testId("dashboard-token");
const filter = testId("exposures-ecosystem");
const rows = testId("exposures");
const error = testId("dashboard-error");
const activity = document.querySelector("#activity");
const fleet = document.querySelector("#fleet");
const metrics = document.querySelector(".metrics");
const results = document.querySelector("#results");
const historyForm = document.querySelector("#history");
const historyDay = document.querySelector("#history-day");
const historyKnown = document.querySelector("#history-known");
const currentDay = document.querySelector("#history-current");
const summary = ["day", "open_exposures", "overdue", "exploited_open", "risk"];
let activeToken = "";
let asOf = "";
let known = "";
let request;
let summaryRequest;

async function get(path, token, signal) {
  const bytes = new TextEncoder().encode(token);
  const header = Array.from(bytes, byte => String.fromCharCode(byte)).join("");
  const response = await fetch(path, {signal, headers: {Authorization: `Bearer ${header}`}});
  if (response.status === 401 || response.status === 403) {
    const failure = new Error("Enter a valid ops token to view the fleet.");
    failure.authentication = true;
    throw failure;
  }
  if (response.status === 422) throw new Error("That day or known cutoff is outside the available history.");
  if (!response.ok) throw new Error("The fleet could not be loaded. Try again.");
  // Preserve exact decimal days and counters on browsers that parse JSON numbers as doubles.
  const raw = await response.text();
  return JSON.parse(raw.replace(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g,
    literal => literal.startsWith('"') ? literal : `"${literal}"`));
}

function element(tag, value, name, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (name) node.dataset.testid = name;
  if (value !== undefined) node.textContent = value;
  return node;
}

function exposure(row) {
  const name = `exposure-${row.deployment_id}/${row.advisory_id}`;
  const state = row.exploited ? "exploited" : row.overdue ? "overdue" : "open";
  const details = element("details", undefined, name, "exposure-row");
  const heading = element("summary", undefined, undefined, "row-summary");
  heading.append(
    element("span", `${row.ecosystem} ${row.package}`, `${name}-package`, "package"),
    element("span", row.deployment_id, undefined, "deployment"),
    element("span", row.version, `${name}-version`, "version"),
    element("span", row.fix_by, `${name}-due`, "due"),
    element("span", state, `${name}-state`, `state ${state}`),
  );
  const info = element("dl", undefined, undefined, "detail");
  const acceptedText = row.accepted_until !== null && row.accepted_until !== undefined
    ? `Day ${row.accepted_until}`
    : "Not accepted";
  for (const [label, value, cls] of [
    ["Advisory", row.advisory_id, undefined],
    ["Opened on day", row.opened_day, undefined],
    ["Accepted until", acceptedText, row.accepted_until !== null ? "accepted-note" : undefined],
    ["Top-level packages", row.via?.join(", ") || "None", undefined],
  ]) {
    const pair = element("div");
    pair.append(element("dt", label), element("dd", value, undefined, cls));
    info.append(pair);
  }
  details.append(heading, info);
  return details;
}

function clearFleet() {
  fleet.hidden = true;
  rows.replaceChildren();
  results.textContent = "";
  for (const key of summary) testId(`summary-${key.replaceAll("_", "-")}`).textContent = "";
}

function historyParams(base) {
  const query = new URLSearchParams(base || {});
  if (asOf) query.set("as_of", asOf);
  if (known) query.set("known", known);
  return query;
}

async function load(token, full, refreshing = false) {
  request?.abort();
  const controller = new AbortController();
  request = controller;
  if (full) {
    summaryRequest?.controller.abort();
    const summaryController = new AbortController();
    const summaryQuery = historyParams();
    const summaryPath = summaryQuery.toString() ? `/summary?${summaryQuery}` : "/summary";
    summaryRequest = {
      controller: summaryController,
      response: get(summaryPath, token, summaryController.signal),
    };
  }
  // Filters replace only the exposure read. A refresh still owes its summary.
  const pendingSummary = summaryRequest;
  error.hidden = true;
  if (full && !refreshing) clearFleet();
  results.textContent = "Loading exposures…";
  rows.replaceChildren();
  activity.hidden = !pendingSummary;
  metrics.hidden = Boolean(pendingSummary);
  if (pendingSummary) activity.textContent = "Loading fleet…";
  try {
    const query = historyParams({limit: "50"});
    if (filter.value) query.set("ecosystem", filter.value);
    const [overview] = await Promise.all([
      pendingSummary?.response,
      get(`/exposures?${query}`, token, controller.signal).then(data => {
        if (request !== controller) return;
        rows.replaceChildren(...data.exposures.map(exposure));
        const count = data.exposures.length;
        results.textContent = count ? `Showing ${count}${data.has_more ? "+" : ""} exposures` :
          "No open exposures for this view.";
      }),
    ]);
    if (request !== controller) return;
    if (overview) {
      for (const key of summary) {
        testId(`summary-${key.replaceAll("_", "-")}`).textContent = overview[key];
      }
    }
    activeToken = token;
    historyForm.hidden = false;
    currentDay.hidden = !asOf && !known;
    document.querySelector("#day-label").textContent = asOf
      ? (known ? `As of (known d${known})` : "Historical day")
      : "Current day";
    fleet.hidden = false;
  } catch (failure) {
    if (request !== controller) return;
    controller.abort();
    pendingSummary?.controller.abort();
    clearFleet();
    if (failure.authentication) {
      activeToken = "";
      historyForm.hidden = true;
    }
    const message = failure instanceof TypeError && token !== "" ?
      "The fleet could not be loaded. Try again." : failure.message;
    document.querySelector("#error-message").textContent = message;
    error.hidden = false;
  } finally {
    if (request === controller) {
      summaryRequest = undefined;
      activity.hidden = true;
      metrics.hidden = false;
    }
  }
}

form.addEventListener("submit", event => {
  event.preventDefault();
  activeToken = "";
  asOf = "";
  known = "";
  historyDay.value = "";
  historyKnown.value = "";
  historyForm.hidden = true;
  load(field.value, true);
});
testId("dashboard-refresh").addEventListener("click", () => load(activeToken, true, true));
document.querySelector("#retry").addEventListener("click", () => load(activeToken || field.value, true));
filter.addEventListener("change", () => load(activeToken, false));
historyForm.addEventListener("submit", event => {
  event.preventDefault();
  asOf = historyDay.value.trim();
  known = historyKnown.value.trim();
  currentDay.hidden = !asOf && !known;
  load(activeToken, true, true);
});
currentDay.addEventListener("click", () => {
  asOf = known = historyDay.value = historyKnown.value = "";
  load(activeToken, true, true);
});
