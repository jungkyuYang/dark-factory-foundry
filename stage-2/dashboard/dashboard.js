"use strict";

const testId = name => document.querySelector(`[data-testid="${name}"]`);
const form = document.querySelector("#access");
const field = testId("dashboard-token");
const filter = testId("exposures-ecosystem");
const rows = testId("exposures");
const error = testId("dashboard-error");
const activity = document.querySelector("#activity");
const fleet = document.querySelector("#fleet");
const results = document.querySelector("#results");
const summary = ["day", "open_exposures", "overdue", "exploited_open", "risk"];
let activeToken = "";
let request;

async function get(path, token, signal) {
  const bytes = new TextEncoder().encode(token);
  const header = Array.from(bytes, byte => String.fromCharCode(byte)).join("");
  const response = await fetch(path, {signal, headers: {Authorization: `Bearer ${header}`}});
  if (response.status === 401 || response.status === 403) {
    throw new Error("Enter a valid ops token to view the fleet.");
  }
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
  for (const [label, value] of [["Advisory", row.advisory_id], ["Opened on day", row.opened_day]]) {
    const pair = element("div");
    pair.append(element("dt", label), element("dd", value));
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

async function load(token, full, refreshing = false) {
  request?.abort();
  const controller = new AbortController();
  request = controller;
  error.hidden = true;
  if (full && !refreshing) clearFleet();
  results.textContent = "Loading exposures…";
  rows.replaceChildren();
  activity.hidden = !full;
  if (full) activity.textContent = "Loading fleet…";
  try {
    const query = new URLSearchParams({limit: "50"});
    if (filter.value) query.set("ecosystem", filter.value);
    const [overview, data] = await Promise.all([
      full ? get("/summary", token, controller.signal) : null,
      get(`/exposures?${query}`, token, controller.signal),
    ]);
    if (request !== controller) return;
    if (overview) {
      for (const key of summary) {
        testId(`summary-${key.replaceAll("_", "-")}`).textContent = overview[key];
      }
    }
    rows.replaceChildren(...data.exposures.map(exposure));
    const count = data.exposures.length;
    results.textContent = count ? `Showing ${count}${data.has_more ? "+" : ""} exposures` :
      "No open exposures for this view.";
    activeToken = token;
    fleet.hidden = false;
  } catch (failure) {
    if (request !== controller) return;
    clearFleet();
    const message = failure instanceof TypeError && token !== "" ?
      "The fleet could not be loaded. Try again." : failure.message;
    document.querySelector("#error-message").textContent = message;
    error.hidden = false;
  } finally {
    if (request === controller) activity.hidden = true;
  }
}

form.addEventListener("submit", event => {
  event.preventDefault();
  load(field.value, true);
});
testId("dashboard-refresh").addEventListener("click", () => load(activeToken, true, true));
document.querySelector("#retry").addEventListener("click", () => load(field.value, true));
filter.addEventListener("change", () => load(activeToken, false));
