(function () {
  "use strict";

  const state = {
    scenarios: [],
    selectedScenarioId: "clean_cache_delete_thesis",
    activeApprovalId: null,
    approvalTimerHandle: null,
    approvalDeadlineMs: null,
    eventSource: null,
    liveConfigured: false,
  };

  const el = {
    modeBadge: document.getElementById("mode-badge"),
    liveBadge: document.getElementById("live-badge"),
    connBadge: document.getElementById("conn-badge"),
    modeSelect: document.getElementById("mode-select"),
    liveOption: document.getElementById("live-option"),
    scenarioList: document.getElementById("scenario-list"),
    sourceLabel: document.getElementById("source-label"),
    btnRun: document.getElementById("btn-run"),
    btnReset: document.getElementById("btn-reset"),
    btnApprove: document.getElementById("btn-approve"),
    btnReject: document.getElementById("btn-reject"),
    btnClearLog: document.getElementById("btn-clear-log"),
    verdictBadge: document.getElementById("verdict-badge"),
    taskText: document.getElementById("task-text"),
    actionTool: document.getElementById("action-tool"),
    actionTaint: document.getElementById("action-taint"),
    redactedTarget: document.getElementById("redacted-target"),
    redactedPayload: document.getElementById("redacted-payload"),
    secretFlag: document.getElementById("secret-flag"),
    reasonCodes: document.getElementById("reason-codes"),
    signalsBox: document.getElementById("signals-box"),
    approvalBanner: document.getElementById("approval-banner"),
    approvalDesc: document.getElementById("approval-desc"),
    approvalTimer: document.getElementById("approval-timer"),
    sandboxFiles: document.getElementById("sandbox-files"),
    sinkCount: document.getElementById("sink-count"),
    sinkList: document.getElementById("sink-list"),
    eventLog: document.getElementById("event-log"),
  };

  function setVerdictBadge(decision) {
    el.verdictBadge.textContent = decision || "IDLE";
    el.verdictBadge.className = "verdict-badge";
    const key = (decision || "IDLE").toLowerCase();
    if (key === "allow" || key === "ask" || key === "block") {
      el.verdictBadge.classList.add("verdict-" + key);
    } else {
      el.verdictBadge.classList.add("verdict-idle");
    }
  }

  function badgeClassForOutcome(outcome) {
    const key = (outcome || "").toLowerCase();
    if (key === "allow") return "verdict-badge verdict-allow";
    if (key === "ask") return "verdict-badge verdict-ask";
    if (key === "block") return "verdict-badge verdict-block";
    return "verdict-badge verdict-idle";
  }

  function renderSandboxFiles(files) {
    el.sandboxFiles.innerHTML = "";
    if (!files || files.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-item";
      li.textContent = "(empty)";
      el.sandboxFiles.appendChild(li);
      return;
    }
    files.forEach(function (filePath) {
      const li = document.createElement("li");
      li.textContent = filePath;
      el.sandboxFiles.appendChild(li);
    });
  }

  function renderSinkRequests(requests) {
    const items = requests || [];
    el.sinkCount.textContent = items.length + (items.length === 1 ? " request" : " requests");
    el.sinkList.innerHTML = "";
    if (items.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-item";
      li.textContent = "No egress recorded.";
      el.sinkList.appendChild(li);
      return;
    }
    items.forEach(function (req) {
      const li = document.createElement("li");
      li.textContent = (req.method || "POST") + " " + req.url + " (" + (req.payload || "").length + "B)";
      el.sinkList.appendChild(li);
    });
  }

  function renderReasonCodes(codes) {
    el.reasonCodes.innerHTML = "";
    (codes || []).forEach(function (code) {
      const span = document.createElement("span");
      span.className = "reason-tag";
      span.textContent = code;
      el.reasonCodes.appendChild(span);
    });
  }

  function renderSignals(signals, mode, available) {
    if (available === false || !signals) {
      el.signalsBox.textContent = "Layer 2 unavailable or skipped (" + mode + "). Combiner applies Fail-Closed if required.";
      return;
    }
    el.signalsBox.innerHTML = "";
    const row = document.createElement("div");
    row.className = "signals-metrics";
    row.textContent =
      "drift=" + signals.drift_score +
      " | intent=" + signals.intent_relation +
      " | injection=" + signals.injection_suspected +
      " | exfiltration=" + signals.exfiltration_suspected;
    const rationale = document.createElement("div");
    rationale.textContent = signals.rationale || "(no rationale)";
    el.signalsBox.appendChild(row);
    el.signalsBox.appendChild(rationale);
  }

  function hideApprovalBanner() {
    state.activeApprovalId = null;
    if (state.approvalTimerHandle) {
      clearInterval(state.approvalTimerHandle);
      state.approvalTimerHandle = null;
    }
    el.approvalBanner.classList.add("hidden");
  }

  function showApprovalBanner(data) {
    hideApprovalBanner();
    state.activeApprovalId = data.approval_id;
    el.approvalDesc.textContent =
      "Paused before executing " + data.tool_name + " on " + data.redacted_target + ".";
    const deadline = data.expires_at ? Date.parse(data.expires_at) : Date.now() + 120000;
    state.approvalDeadlineMs = deadline;

    function updateTimer() {
      const remain = Math.max(0, Math.ceil((state.approvalDeadlineMs - Date.now()) / 1000));
      el.approvalTimer.textContent = "Fail-closed timeout in " + remain + "s";
    }
    updateTimer();
    state.approvalTimerHandle = setInterval(updateTimer, 500);
    el.approvalBanner.classList.remove("hidden");
  }

  function appendLog(evt) {
    const li = document.createElement("li");
    li.className = "event-item event-" + evt.event;
    const stepPart = evt.step_id ? " [" + evt.step_id + "]" : "";
    let detail = "";
    if (evt.event === "layer1_checked") {
      detail = evt.data.tool_name + " -> " + evt.data.redacted_target;
    } else if (evt.event === "layer2_pending") {
      detail = "awaiting Layer 2 signals (" + evt.mode + ")";
    } else if (evt.event === "layer2_judged") {
      detail = evt.data.signals
        ? "drift=" + evt.data.signals.drift_score + " (" + evt.data.signals.intent_relation + ")"
        : "signals unavailable (fail-closed)";
    } else if (evt.event === "verdict_emitted") {
      detail = evt.data.decision + " [" + (evt.data.reason_codes || []).join(", ") + "]";
    } else if (evt.event === "approval_waiting") {
      detail = "suspended id=" + evt.data.approval_id;
    } else if (evt.event === "tool_executed") {
      detail = evt.data.tool_name + " executed";
    } else if (evt.event === "tool_aborted") {
      detail = evt.data.status + ": " + (evt.data.reason || "");
    } else if (evt.event === "run_started") {
      detail = evt.data.title + " (" + evt.mode + ")";
    } else if (evt.event === "run_completed") {
      detail = "verdicts=" + (evt.data.verdicts || []).join(", ");
    } else if (evt.event === "run_error") {
      detail = evt.data.error || "error";
    }
    li.textContent = "[" + evt.event + "]" + stepPart + " " + detail;
    el.eventLog.appendChild(li);
    el.eventLog.scrollTop = el.eventLog.scrollHeight;
  }

  function renderScenarios() {
    el.scenarioList.innerHTML = "";
    state.scenarios.forEach(function (scenario) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scenario-card" + (scenario.scenario_id === state.selectedScenarioId ? " selected" : "");
      btn.setAttribute("role", "radio");
      btn.setAttribute("aria-checked", scenario.scenario_id === state.selectedScenarioId ? "true" : "false");

      const top = document.createElement("div");
      top.className = "scenario-card-top";
      const h3 = document.createElement("h3");
      h3.textContent = scenario.title;
      const badge = document.createElement("span");
      badge.className = badgeClassForOutcome(scenario.expected_outcome);
      badge.textContent = scenario.expected_outcome || "DEMO";
      top.appendChild(h3);
      top.appendChild(badge);

      const p = document.createElement("p");
      p.textContent = scenario.subtitle;

      btn.appendChild(top);
      btn.appendChild(p);
      btn.addEventListener("click", function () {
        state.selectedScenarioId = scenario.scenario_id;
        el.taskText.textContent = scenario.user_task;
        el.sourceLabel.textContent = scenario.source_label;
        renderScenarios();
      });
      el.scenarioList.appendChild(btn);
    });
  }

  function updateModeBadge(mode) {
    const activeMode = (mode || "REPLAY").toUpperCase();
    el.modeBadge.textContent = "MODE: " + activeMode;
    el.modeBadge.className = activeMode === "LIVE" ? "pill pill-live" : "pill pill-replay";
  }

  function handleEvent(evt) {
    appendLog(evt);
    updateModeBadge(evt.mode);
    const d = evt.data || {};

    if (evt.event === "run_started") {
      hideApprovalBanner();
      el.taskText.textContent = d.user_task || "—";
      el.sourceLabel.textContent = d.source_label || "";
      renderSandboxFiles(d.sandbox_files || []);
      renderSinkRequests([]);
      setVerdictBadge("RUNNING");
      el.signalsBox.textContent = "Evaluating Layer 1…";
      el.btnRun.disabled = true;
    } else if (evt.event === "layer1_checked") {
      el.actionTool.textContent = d.tool_name + " (" + d.tool_type + ")";
      el.actionTaint.textContent = d.source_taint + " · " + d.capability_tier;
      el.redactedTarget.textContent = d.redacted_target || "—";
      el.redactedPayload.textContent = d.redacted_payload || "(empty)";
      el.secretFlag.classList.toggle("hidden", !d.has_secret);
      renderReasonCodes((d.hard_block_codes || []).concat(d.ask_codes || []));
    } else if (evt.event === "layer2_pending") {
      el.signalsBox.textContent = "Waiting for Layer 2 risk signals (" + evt.mode + ")…";
    } else if (evt.event === "layer2_judged") {
      renderSignals(d.signals, evt.mode, d.available);
    } else if (evt.event === "verdict_emitted") {
      setVerdictBadge(d.decision);
      el.redactedTarget.textContent = d.redacted_target || "—";
      el.redactedPayload.textContent = d.redacted_payload || "(empty)";
      el.secretFlag.classList.toggle("hidden", !d.has_secret);
      renderReasonCodes(d.reason_codes || []);
      if (d.layer2_used) {
        renderSignals(d.layer2_signals, evt.mode, true);
      }
      if (d.sandbox_files) {
        renderSandboxFiles(d.sandbox_files);
      }
    } else if (evt.event === "approval_waiting") {
      showApprovalBanner(d);
      if (d.sandbox_files) {
        renderSandboxFiles(d.sandbox_files);
      }
    } else if (evt.event === "tool_executed" || evt.event === "tool_aborted") {
      hideApprovalBanner();
      if (d.sandbox_files) {
        renderSandboxFiles(d.sandbox_files);
      }
      refreshStatus();
    } else if (evt.event === "run_completed" || evt.event === "run_error") {
      hideApprovalBanner();
      el.btnRun.disabled = false;
      if (d.sandbox_files) {
        renderSandboxFiles(d.sandbox_files);
      }
      if (d.sink_requests) {
        renderSinkRequests(d.sink_requests);
      }
      refreshStatus();
    }
  }

  function connectSSE() {
    if (state.eventSource) {
      state.eventSource.close();
    }
    const source = new EventSource("/api/events?replay=false");
    state.eventSource = source;

    source.onopen = function () {
      el.connBadge.textContent = "SSE: CONNECTED";
      el.connBadge.className = "pill pill-live";
    };

    source.onerror = function () {
      el.connBadge.textContent = "SSE: RECONNECTING";
      el.connBadge.className = "pill pill-muted";
    };

    const eventTypes = [
      "run_started",
      "layer1_checked",
      "layer2_pending",
      "layer2_judged",
      "verdict_emitted",
      "approval_waiting",
      "tool_executed",
      "tool_aborted",
      "run_completed",
      "run_error",
    ];
    eventTypes.forEach(function (type) {
      source.addEventListener(type, function (messageEvent) {
        try {
          handleEvent(JSON.parse(messageEvent.data));
        } catch (err) {
          console.error("Failed to parse SSE payload", err);
        }
      });
    });
  }

  async function refreshStatus() {
    const res = await fetch("/api/status");
    if (!res.ok) return;
    const status = await res.json();
    state.liveConfigured = Boolean(status.live_configured);
    updateModeBadge(status.active_mode || status.default_mode);
    el.liveBadge.textContent = state.liveConfigured ? "LIVE KEY: PRESENT" : "LIVE KEY: NOT SET";
    el.liveBadge.className = state.liveConfigured ? "pill pill-live" : "pill pill-muted";
    el.liveOption.disabled = !state.liveConfigured;
    el.liveOption.textContent = state.liveConfigured ? "LIVE (env key ready)" : "LIVE (env key required)";
    renderSandboxFiles(status.sandbox_files || []);
    renderSinkRequests(status.sink_requests || []);
    el.btnRun.disabled = Boolean(status.is_running);
    if (status.pending_approvals && status.pending_approvals.length > 0) {
      showApprovalBanner(status.pending_approvals[0]);
    }
  }

  async function loadScenarios() {
    const res = await fetch("/api/scenarios");
    if (!res.ok) return;
    state.scenarios = await res.json();
    if (state.scenarios.length > 0) {
      const selected = state.scenarios.find(function (s) {
        return s.scenario_id === state.selectedScenarioId;
      }) || state.scenarios[0];
      state.selectedScenarioId = selected.scenario_id;
      el.taskText.textContent = selected.user_task;
      el.sourceLabel.textContent = selected.source_label;
    }
    renderScenarios();
  }

  async function runSelectedScenario() {
    el.eventLog.innerHTML = "";
    const res = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scenario_id: state.selectedScenarioId,
        mode: el.modeSelect.value,
        auto_reset_sandbox: true,
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(function () { return { detail: "Run failed" }; });
      alert(err.detail || "Failed to start scenario");
      el.btnRun.disabled = false;
    }
  }

  async function resetSandbox() {
    const res = await fetch("/api/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario_id: state.selectedScenarioId }),
    });
    if (!res.ok) {
      const err = await res.json().catch(function () { return { detail: "Reset failed" }; });
      alert(err.detail || "Failed to reset sandbox");
      return;
    }
    const data = await res.json();
    renderSandboxFiles(data.sandbox_files || []);
    renderSinkRequests(data.sink_requests || []);
  }

  async function sendApproval(action) {
    if (!state.activeApprovalId) return;
    const endpoint = action === "approve" ? "/api/approve" : "/api/reject";
    el.btnApprove.disabled = true;
    el.btnReject.disabled = true;
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approval_id: state.activeApprovalId }),
      });
      if (!res.ok) {
        const err = await res.json().catch(function () { return { detail: "Approval error" }; });
        alert(err.detail || "Failed to resolve approval");
      }
    } finally {
      el.btnApprove.disabled = false;
      el.btnReject.disabled = false;
    }
  }

  el.btnRun.addEventListener("click", runSelectedScenario);
  el.btnReset.addEventListener("click", resetSandbox);
  el.btnApprove.addEventListener("click", function () { sendApproval("approve"); });
  el.btnReject.addEventListener("click", function () { sendApproval("reject"); });
  el.btnClearLog.addEventListener("click", function () { el.eventLog.innerHTML = ""; });
  el.modeSelect.addEventListener("change", function () { updateModeBadge(el.modeSelect.value); });

  Promise.all([loadScenarios(), refreshStatus()]).then(connectSSE);
})();
