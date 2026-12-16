"use strict";
// Interface minimale de MediTrack. Les données sont toujours insérées avec textContent,
// jamais avec innerHTML, pour éviter tout script stocké.

const state = { token: sessionStorage.getItem("token"), user: null };
const $ = (sel) => document.querySelector(sel);

function say(text, isError = false) {
  const el = $("#message");
  el.textContent = text;
  el.className = isError ? "error" : "ok";
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (state.token) headers.Authorization = "Bearer " + state.token;
  const res = await fetch(path, { ...options, headers });
  const body = res.status === 204 ? null : await res.json().catch(() => null);
  if (!res.ok) throw new Error((body && body.detail && JSON.stringify(body.detail)) || res.statusText);
  return body;
}

function fillTable(tbodySel, rows, cols) {
  const tbody = $(tbodySel);
  tbody.replaceChildren();
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const col of cols) {
      const td = document.createElement("td");
      td.textContent = row[col] ?? "";
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

function formData(form) {
  return Object.fromEntries(new FormData(form).entries());
}

async function loadSession() {
  document.querySelectorAll(".role-panel").forEach((s) => (s.hidden = true));
  if (!state.token) {
    $("#auth").hidden = false;
    $("#who").hidden = true;
    return;
  }
  try {
    state.user = await api("/api/auth/me");
  } catch {
    state.token = null;
    sessionStorage.removeItem("token");
    return loadSession();
  }
  $("#auth").hidden = true;
  $("#who").hidden = false;
  $("#who-name").textContent = state.user.full_name;
  $("#who-role").textContent = state.user.role;
  $("#common").hidden = false;
  $("#" + state.user.role).hidden = false;

  fillTable("#appointments-list", await api("/api/appointments"), ["starts_at", "patient_id", "doctor_id", "reason"]);
  fillTable("#records-list", await api("/api/records"), ["id", "patient_id", "diagnosis", "notes", "created_at"]);
  if (state.user.role === "patient") {
    const select = $("#doctor-select");
    select.replaceChildren();
    for (const d of await api("/api/doctors")) {
      const opt = document.createElement("option");
      opt.value = d.id;
      opt.textContent = d.full_name;
      select.appendChild(opt);
    }
  }
  if (state.user.role === "admin") {
    fillTable("#users-list", await api("/api/admin/users"), ["id", "full_name", "email", "role"]);
  }
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const out = await api("/api/auth/login", { method: "POST", body: JSON.stringify(formData(e.target)) });
    state.token = out.access_token;
    sessionStorage.setItem("token", state.token);
    e.target.reset();
    say("Connecté.");
    await loadSession();
  } catch (err) { say("Connexion refusée.", true); }
});

$("#register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/register", { method: "POST", body: JSON.stringify(formData(e.target)) });
    e.target.reset();
    say("Compte créé : vous pouvez vous connecter.");
  } catch (err) { say("Inscription refusée : " + err.message, true); }
});

$("#book-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const data = formData(e.target);
  data.doctor_id = Number(data.doctor_id);
  try {
    await api("/api/appointments", { method: "POST", body: JSON.stringify(data) });
    e.target.reset();
    say("Rendez-vous enregistré.");
    await loadSession();
  } catch (err) { say("Réservation refusée : " + err.message, true); }
});

$("#search-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = encodeURIComponent(formData(e.target).q || "");
  try {
    fillTable("#search-results", await api("/api/patients/search?q=" + q), ["id", "full_name", "email"]);
  } catch (err) { say("Recherche refusée : " + err.message, true); }
});

$("#record-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const data = formData(e.target);
  data.patient_id = Number(data.patient_id);
  try {
    await api("/api/records", { method: "POST", body: JSON.stringify(data) });
    e.target.reset();
    say("Dossier mis à jour.");
    await loadSession();
  } catch (err) { say("Enregistrement refusé : " + err.message, true); }
});

$("#staff-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/admin/users", { method: "POST", body: JSON.stringify(formData(e.target)) });
    e.target.reset();
    say("Compte soignant créé.");
    await loadSession();
  } catch (err) { say("Création refusée : " + err.message, true); }
});

$("#logout").addEventListener("click", () => {
  state.token = null;
  sessionStorage.removeItem("token");
  say("Déconnecté.");
  loadSession();
});

loadSession();
