// SecOps VM Forge portal: progressive enhancement only. Every page works
// without JavaScript; this adds live preview, catalog filtering and live
// pipeline updates. No innerHTML with server or user data.
"use strict";

(function () {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  // ---- New request: catalog filtering + live manifest preview -------------
  const form = document.getElementById("request-form");
  if (form) {
    const yaml = document.getElementById("preview-yaml");
    const tier = document.getElementById("preview-tier");
    const errors = document.getElementById("preview-errors");
    const hostname = document.getElementById("hostname");

    const value = (name) => form.querySelector(`[name="${name}"]:checked`)?.value ?? form.elements[name]?.value ?? "";

    function filterCatalog() {
      const role = value("role");
      const distro = value("distro");
      form.querySelectorAll(".module").forEach((label) => {
        const ok = label.dataset.roles.split(" ").includes(role) && label.dataset.distros.split(" ").includes(distro);
        const box = label.querySelector("input");
        box.disabled = !ok;
        if (!ok) box.checked = false;
        label.classList.toggle("disabled", !ok);
      });
      form.querySelectorAll(".exceptions").forEach((d) => { d.hidden = d.dataset.role !== role; });
      const prefix = form.querySelector('input[name="role"]:checked')?.dataset.prefix || "";
      hostname.placeholder = prefix + "my-workload-01";
    }

    function spec() {
      const modules = [...form.querySelectorAll('input[name="module"]:checked')].map((m) => ({ id: m.value }));
      const s = {
        hostname: hostname.value.trim(),
        distro: value("distro"),
        target: value("target"),
        computeProfile: value("computeProfile"),
        leaseDays: parseInt(value("leaseDays"), 10) || 0,
        role: value("role"),
        modules,
      };
      for (const k of ["ticketRef", "costCenter", "sshPublicKey"]) {
        const v = form.elements[k].value.trim();
        if (v) s[k] = v;
      }
      return s;
    }

    let timer, seq = 0;
    async function preview() {
      const mine = ++seq;
      let res;
      try {
        res = await fetch("/api/v1/requests/preview", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(spec()),
          credentials: "same-origin",
        });
      } catch {
        return; // offline: the server-side submit still validates
      }
      if (mine !== seq) return; // a newer preview is in flight
      const body = await res.json().catch(() => ({}));
      errors.replaceChildren();
      for (const e of body.errors || []) errors.append(el("li", "", `${e.field}: ${e.message}`));
      for (const d of body.decision?.deny || []) errors.append(el("li", "", `policy: ${d}`));
      if (body.error) errors.append(el("li", "", body.error));
      yaml.textContent = body.yaml || "Fix the issues listed above to see the resolved manifest.";
      const t = body.decision?.tier || "—";
      tier.textContent = t;
      tier.className = "tier tier-" + t;
    }

    function changed() {
      filterCatalog();
      clearTimeout(timer);
      timer = setTimeout(preview, 300);
    }
    form.addEventListener("input", changed);
    form.addEventListener("change", changed);
    filterCatalog();
    preview();
  }

  // ---- Request detail: live pipeline via Server-Sent Events -----------------
  const req = document.getElementById("request");
  if (req && req.dataset.live === "true" && "EventSource" in window) {
    const id = req.dataset.requestId;
    const log = document.getElementById("log");
    const state = document.getElementById("state");
    const gate = (f) => document.querySelector(`#gate [data-field="${f}"]`);
    const fmt = (t) => (t && !t.startsWith("0001-") ? new Date(t).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "—");

    const es = new EventSource(`/requests/${encodeURIComponent(id)}/events`);
    es.onmessage = (ev) => {
      const { status, stages } = JSON.parse(ev.data);
      state.textContent = status.state;
      state.className = "state state-" + status.state;
      for (const s of stages) {
        const li = document.querySelector(`#stepper [data-stage="${s.stage}"]`);
        if (li) li.className = s.status;
      }
      log.replaceChildren(...(status.events || []).map((e) => {
        const row = el("div");
        row.append(el("span", "mono muted", fmt(e.at)), " ", el("span", "tag", e.stage), " ", e.msg);
        return row;
      }));
      log.scrollTop = log.scrollHeight;
      gate("aid").textContent = status.aid || "waiting…";
      gate("siem").textContent = fmt(status.siemIndexedAt);
      if (status.cis) gate("cis").textContent = `${status.cis.percent.toFixed(1)}% · ${(status.cis.exceptedFails || []).length} documented exception(s)`;
      if (status.access) gate("access").textContent = status.access.detail;
    };
    // Terminal state: reload once so server-rendered actions (approve,
    // quarantine, lease) reflect the final state.
    es.addEventListener("done", () => { es.close(); setTimeout(() => location.reload(), 800); });
  }
})();
