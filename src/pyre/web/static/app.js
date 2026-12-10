// PYRE web: live job view (SSE), busy buttons, confirmations, meters, clickable rows,
// PoC picking. No libraries; CSP allows only this file (no inline script or style).
"use strict";

const STAGES = ["target", "collect_poc", "detonate", "exploit_check", "threat_check", "verdict"];

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

function summary(e) {
  if (e.detail) return e.detail;
  return [e.binary, ...(e.args || []), e.path, e.dst].filter(Boolean).join(" ");
}

function followJob(box) {
  const log = box.querySelector("[data-log]");
  const feed = box.querySelector("[data-feed]");
  const finishedAtLoad = box.dataset.finished === "1";
  const started = Number(box.dataset.started) * 1000;
  const status = document.querySelector("[data-status]");
  const elapsed = document.querySelector("[data-elapsed]");
  const resultLink = document.querySelector("[data-result-link]");
  const errorBox = box.querySelector("[data-error]");
  const errorText = box.querySelector("[data-error-text]");
  let stageIndex = -1;

  const tick = finishedAtLoad ? null : setInterval(() => {
    if (elapsed) elapsed.textContent = Math.round((Date.now() - started) / 1000) + " s";
  }, 1000);

  function logLine(text, cls) {
    if (!log) return;
    const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
    log.appendChild(el("span", "ln" + (cls ? " " + cls : ""), text + "\n"));
    if (stick) log.scrollTop = log.scrollHeight;
  }

  function setStage(name) {
    const idx = STAGES.indexOf(name);
    if (idx < 0) return;
    stageIndex = Math.max(stageIndex, idx);
    box.querySelectorAll("[data-stage]").forEach((node) => {
      const i = STAGES.indexOf(node.dataset.stage);
      node.classList.toggle("done", i < stageIndex || (i === stageIndex && name === "verdict"));
      node.classList.toggle("active", i === stageIndex && name !== "verdict");
    });
  }

  function telemetry(e) {
    if (!feed) return;
    const li = el("li");
    li.appendChild(el("span", "role role-" + e.role, e.role === "target" ? "target" : "researcher"));
    const k = el("span", "k");
    k.appendChild(el("span", "kind", e.kind));
    li.appendChild(k);
    li.appendChild(el("span", "summary", summary(e)));
    feed.appendChild(li);
    feed.scrollTop = feed.scrollHeight;
  }

  function handle(obj) {
    switch (obj.type) {
      case "run_started": {
        const rid = box.querySelector("[data-run-id]");
        if (rid) rid.textContent = obj.run_id;
        logLine(`run ${obj.run_id} started (${obj.mode})`, "sys");
        return true;
      }
      case "stage_changed":
        setStage(obj.stage);
        logLine(`› ${obj.stage.replace("_", " ")}`, "sys");
        return true;
      case "telemetry":
        telemetry(obj.event);
        return true;
      case "poc_exited":
        logLine(`PoC exited with code ${obj.exit_code}` + (obj.claim_tail ? ` — it said: ${obj.claim_tail}` : ""));
        return true;
      case "verdict_ready": {
        setStage("verdict");
        const vb = box.querySelector("[data-verdict-box]");
        const v = obj.verdict_report;
        if (vb && v) {
          const badge = el("span", "badge v-" + v.verdict, v.verdict);
          const slot = vb.querySelector("[data-verdict]");
          slot.replaceChildren(badge);
          vb.querySelector("[data-verdict-axes]").textContent =
            `Works ${v.exploit_result.outcome} · Threat ${v.threat_result.outcome}`;
          vb.classList.remove("hide");
        }
        logLine(`verdict: ${v ? v.verdict : "?"}`, "sys");
        return true;
      }
      case "run_failed":
        logLine(`run failed: ${obj.error}`, "err");
        return true;
      default:
        return false;
    }
  }

  const source = new EventSource(box.dataset.stream);
  source.onmessage = (ev) => {
    const line = JSON.parse(ev.data);
    if (typeof line === "string" && line.startsWith("{")) {
      try {
        const obj = JSON.parse(line);
        if (obj && typeof obj === "object" && obj.type && handle(obj)) return;
      } catch (_) { /* plain text */ }
    }
    logLine(String(line));
  };
  source.addEventListener("done", (ev) => {
    source.close();
    if (tick) clearInterval(tick);
    const data = JSON.parse(ev.data);
    if (status) {
      status.className = "status " + data.status;
      status.textContent = data.status === "done" ? "✓ done" : "✕ failed";
    }
    if (data.error && errorBox) {
      errorText.textContent = data.error;
      errorBox.classList.remove("hide");
    }
    if (data.link && resultLink) {
      resultLink.href = data.link;
      resultLink.classList.remove("hide");
      if (data.status === "done") resultLink.classList.add("btn-primary");
    }
    if (finishedAtLoad) return;
    if (data.status === "done" && data.link) {
      setTimeout(() => { window.location.href = data.link; }, 1200);
    } else if (box.dataset.kind !== "detonate") {
      // Results (lab check grid, target details) are rendered by the server.
      setTimeout(() => window.location.reload(), 600);
    }
  });
  source.onerror = () => {
    if (source.readyState === EventSource.CLOSED && tick) clearInterval(tick);
  };
}

function setBusy(form) {
  const btn = form.querySelector("button[type=submit], button:not([type])");
  if (!btn || btn.disabled) return;
  btn.disabled = true;
  btn.replaceChildren(el("span", "spinner"), document.createTextNode(" " + (form.dataset.busy || "Working…")));
}

function initPick(form) {
  const rows = Array.from(form.querySelectorAll("tr[data-row]"));
  const count = form.querySelector("[data-pick-count]");
  const all = form.querySelector("[data-pick-all]");
  const filter = document.querySelector("[data-filter]");
  function refresh() {
    let n = 0;
    rows.forEach((r) => {
      const cb = r.querySelector("input[type=checkbox]");
      r.classList.toggle("picked", cb.checked);
      if (cb.checked) n += 1;
    });
    if (count) count.textContent = String(n);
  }
  form.addEventListener("change", (ev) => {
    if (ev.target === all) {
      rows.forEach((r) => {
        if (!r.classList.contains("hide")) r.querySelector("input[type=checkbox]").checked = all.checked;
      });
    }
    refresh();
  });
  rows.forEach((r) => r.addEventListener("click", (ev) => {
    if (ev.target.closest("a, input, button")) return;
    const cb = r.querySelector("input[type=checkbox]");
    cb.checked = !cb.checked;
    refresh();
  }));
  if (filter) {
    filter.addEventListener("input", () => {
      const q = filter.value.trim().toLowerCase();
      rows.forEach((r) => r.classList.toggle("hide", q !== "" && !r.textContent.toLowerCase().includes(q)));
    });
    filter.addEventListener("keydown", (ev) => { if (ev.key === "Enter") ev.preventDefault(); });
  }
  refresh();
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-job]").forEach(followJob);

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (ev) => {
      if (!window.confirm(form.dataset.confirm)) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
      }
    });
  });

  document.querySelectorAll("form[data-busy]").forEach((form) => {
    form.addEventListener("submit", () => setTimeout(() => setBusy(form), 0));
  });

  document.querySelectorAll("a[data-busy-link]").forEach((a) => {
    a.addEventListener("click", () => {
      a.replaceChildren(el("span", "spinner"), document.createTextNode(" " + a.dataset.busyLink));
    });
  });

  document.querySelectorAll("[data-pct]").forEach((bar) => {
    const pct = Math.max(0, Math.min(100, Number(bar.dataset.pct) || 0));
    bar.style.width = pct + "%";
  });

  document.querySelectorAll("tr[data-href]").forEach((row) => {
    row.addEventListener("click", (ev) => {
      if (ev.target.closest("a, button, input, form")) return;
      window.location.href = row.dataset.href;
    });
  });

  document.querySelectorAll("form[data-pick]").forEach(initPick);
});
