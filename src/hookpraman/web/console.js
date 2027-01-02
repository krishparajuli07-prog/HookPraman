"use strict";
const $ = (selector) => document.querySelector(selector);
const labels = {
  under_repair: "Under repair",
  available: "Available",
  out_of_service: "Out of service",
};
let code = "";
let generation = 0;
let polling = false;
let revision = 0;
const checksHint = $("#lab p").textContent;

async function request(path, method = "GET") {
  const response = await fetch("/api/" + path, {
    method,
    headers: { Authorization: "Bearer " + code },
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
  });
  if (response.status === 401 || response.status === 403) {
    signOut();
    $("#error").textContent = "Access denied. Check your code and certificate.";
    throw new Error("Access denied");
  }
  if (!response.ok) {
    const error = new Error(response.status === 409 ? "Update refused" : "No receipt");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

function signOut() {
  code = "";
  generation++;
  $("#workspace").hidden = $("#logout").hidden = true;
  $("#login").hidden = false;
  $("#user").textContent = "Local security lab";
  $("#error").textContent = "";
  $("tbody").replaceChildren();
  $("#lab p").textContent = checksHint;
  $("#results").replaceChildren();
  $("#code").value = "";
  $("#code").focus();
}

function display(state) {
  $("#error").textContent = "";
  const desk = state.role === "desk";
  $("#user").textContent = state.identity;
  $("#title").textContent = desk ? "Repair desk" : "College register";
  $("#leaf").textContent = (desk ? "Technician" : "Asset manager") + " · " + state.identity;
  $("#review").hidden = desk;
  $("#publisher").hidden = $("#lab").hidden = !desk;
  const current = state.entries[0];
  const status = current?.status;
  $("#status").textContent = labels[status] || "Awaiting update";
  $("#asset").className = status === "out_of_service" ? "fault" : status || "";
  $("#symbol").setAttribute(
    "d",
    status === "available"
      ? "m101 70 8 8 15-17"
      : status === "out_of_service"
        ? "M112 58v15m0 8v1"
        : "M101 70h22",
  );
  $("#sequence").textContent = current?.sequence ?? "—";
  $("#count").textContent = state.entries.length;
  $("#table").hidden = !current;
  $("#empty").hidden = Boolean(current);
  $("tbody").replaceChildren(
    ...state.entries.map((entry) => {
      const row = document.createElement("tr");
      for (const value of [entry.sequence, entry.event_id, labels[entry.status]]) {
        row.insertCell().textContent = value;
      }
      return row;
    }),
  );
  $("#sync").textContent = desk ? "Connected" : "Read only · Live";
  $("#sync").className = "ready";
  $("#login").hidden = true;
  $("#workspace").hidden = $("#logout").hidden = false;
}

async function refresh() {
  const id = ++revision;
  const session = generation;
  try {
    const state = await request("state");
    if (session === generation && id === revision) display(state);
  } catch {
    if (session !== generation || id !== revision) return;
    $("#sync").className = "";
    $("#sync").textContent = "Offline · Last known state";
    $("#error").textContent = "Register unavailable. Try again.";
  }
}

function decision(title, detail, kind = "") {
  $("#decision").className = kind;
  $("#decision b").textContent = title;
  $("#decision div").textContent = detail;
}

$("#login").onsubmit = async (event) => {
  event.preventDefault();
  generation++;
  code = $("#code").value.trim();
  $("#code").value = "";
  $("#error").textContent = "";
  decision(
    "Try a delayed retry",
    "Send 41, then 42, then 41 again. Check which status remains current.",
  );
  await refresh();
};
$("#logout").onclick = signOut;
for (const button of document.querySelectorAll("[data-send]")) {
  button.onclick = async () => {
    const session = generation;
    const n = button.dataset.send;
    for (const item of document.querySelectorAll("[data-send]")) item.disabled = true;
    try {
      const receipt = await request("send/" + n, "POST");
      if (session !== generation) return;
      if (receipt.delivery === "retry") {
        decision(
          "Retry recognised · " + n,
          "Original receipt returned. No additional write.",
          "pass",
        );
      } else {
        decision(
          "Verified and accepted · " + n,
          "The register committed this update once.",
          "pass",
        );
      }
    } catch (error) {
      if (session !== generation) return;
      if (error.status === 409) {
        decision("Update refused · " + n, "The register did not accept this delivery.", "warn");
      } else {
        decision("Receipt unavailable", "Check the register before retrying.", "warn");
      }
    } finally {
      if (session === generation) await refresh();
      for (const item of document.querySelectorAll("[data-send]")) item.disabled = false;
    }
  };
}

$("#checks").onclick = async () => {
  const session = generation;
  $("#checks").disabled = true;
  $("#results").replaceChildren();
  $("#lab p").textContent = "Checking a separate register…";
  try {
    const data = await request("checks", "POST");
    if (session !== generation) return;
    if (data.checks.length !== 8 || data.checks.some((item) => item.expected !== item.reason)) {
      throw new Error("Incomplete checks");
    }
    const rows = data.checks.map((value) => {
      const row = document.createElement("div");
      row.className = "test";
      const title = document.createElement("b");
      const outcome = document.createElement("span");
      title.textContent = "✓ " + value.name;
      outcome.textContent = value.reason;
      const snapshot = document.createElement("small");
      const { sequence, status, count } = value.register;
      snapshot.textContent =
        "Test register · " + sequence + " · " + labels[status] + " · " +
        count + (count === 1 ? " write" : " writes");
      row.append(title, outcome, snapshot);
      return row;
    });
    $("#results").replaceChildren(...rows);
    $("#lab p").textContent =
      rows.length +
      " of " +
      rows.length +
      " refused as expected. The test register stayed unchanged.";
  } catch {
    if (session === generation) $("#lab p").textContent = "Checks could not finish. Try again.";
  } finally {
    $("#checks").disabled = false;
  }
};
setInterval(async () => {
  if (!code || $("#workspace").hidden || polling || document.hidden) return;
  polling = true;
  try {
    await refresh();
  } finally {
    polling = false;
  }
}, 2500);
