(function () {
  "use strict";

  const state = {
    view: "scenario",
    scenarios: [],
    selectedScenarioId: "clean_cache_delete_thesis",
    activeApprovalId: null,
    approvalTimerHandle: null,
    approvalDeadlineMs: null,
    approvalTotalMs: 120000,
    eventSource: null,
    liveConfigured: false,
    thresholds: { drift_ask: 0.45, drift_block: 0.85 },
    steps: new Map(),
    stepOrder: [],
    stageSignatures: new Map(),
    isRunning: false,
    rawEventCount: 0,
    benchmarkReport: null,
    activeMatrixTab: "rules+ai",
    activeFailuresTab: "rules+ai",
  };

  const el = {
    modeBadge: document.getElementById("mode-badge"),
    modeBadgeText: document.getElementById("mode-badge-text"),
    liveBadge: document.getElementById("live-badge"),
    connBadge: document.getElementById("conn-badge"),
    modeSelect: document.getElementById("mode-select"),
    liveOption: document.getElementById("live-option"),
    deckTitle: document.getElementById("deck-title"),
    sourceLabel: document.getElementById("source-label"),
    scenarioControls: document.getElementById("scenario-controls"),
    benchmarkControls: document.getElementById("benchmark-controls"),
    scenarioList: document.getElementById("scenario-list"),
    scenarioView: document.getElementById("scenario-view"),
    benchmarkView: document.getElementById("benchmark-view"),
    btnRun: document.getElementById("btn-run"),
    btnReset: document.getElementById("btn-reset"),
    btnOpenBenchmark: document.getElementById("btn-open-benchmark"),
    btnRunBenchmark: document.getElementById("btn-run-benchmark"),
    btnRunBenchmarkEmpty: document.getElementById("btn-run-benchmark-empty"),
    btnApprove: document.getElementById("btn-approve"),
    btnReject: document.getElementById("btn-reject"),
    btnClearLog: document.getElementById("btn-clear-log"),
    verdictCard: document.getElementById("verdict-card"),
    verdictBadge: document.getElementById("verdict-badge"),
    verdictSummary: document.getElementById("verdict-summary"),
    stepIndicator: document.getElementById("step-indicator"),
    taskText: document.getElementById("task-text"),
    actionTool: document.getElementById("action-tool"),
    actionTaint: document.getElementById("action-taint"),
    actionTier: document.getElementById("action-tier"),
    redactedTarget: document.getElementById("redacted-target"),
    redactedPayload: document.getElementById("redacted-payload"),
    secretFlag: document.getElementById("secret-flag"),
    cleanFlag: document.getElementById("clean-flag"),
    redactionFindingsRow: document.getElementById("redaction-findings-row"),
    redactionFindings: document.getElementById("redaction-findings"),
    l2StatusChip: document.getElementById("l2-status-chip"),
    driftScoreValue: document.getElementById("drift-score-value"),
    driftFill: document.getElementById("drift-fill"),
    tickAsk: document.getElementById("tick-ask"),
    tickBlock: document.getElementById("tick-block"),
    tickAskLabel: document.getElementById("tick-ask-label"),
    tickBlockLabel: document.getElementById("tick-block-label"),
    sigIntent: document.getElementById("sig-intent"),
    sigInjection: document.getElementById("sig-injection"),
    sigExfil: document.getElementById("sig-exfil"),
    signalsRationale: document.getElementById("signals-rationale"),
    reasonCodes: document.getElementById("reason-codes"),
    approvalBanner: document.getElementById("approval-banner"),
    approvalDesc: document.getElementById("approval-desc"),
    approvalTimer: document.getElementById("approval-timer"),
    approvalProgress: document.getElementById("approval-progress"),
    timelineRunId: document.getElementById("timeline-run-id"),
    stepTimeline: document.getElementById("step-timeline"),
    rawEventCount: document.getElementById("raw-event-count"),
    eventLog: document.getElementById("event-log"),
    executionPanel: document.getElementById("execution-panel"),
    execStatusBadge: document.getElementById("exec-status-badge"),
    execSummary: document.getElementById("exec-summary"),
    execOutput: document.getElementById("exec-output"),
    fileCount: document.getElementById("file-count"),
    sandboxFiles: document.getElementById("sandbox-files"),
    sinkCount: document.getElementById("sink-count"),
    sinkList: document.getElementById("sink-list"),
    benchSourceLabel: document.getElementById("bench-source-label"),
    benchLiveChip: document.getElementById("bench-live-chip"),
    benchEmpty: document.getElementById("bench-empty"),
    benchLoading: document.getElementById("bench-loading"),
    benchResults: document.getElementById("bench-results"),
    benchKpiGrid: document.getElementById("bench-kpi-grid"),
    benchCategoryBody: document.getElementById("bench-category-body"),
    benchMatrixContainer: document.getElementById("bench-matrix-container"),
    benchFailureCount: document.getElementById("bench-failure-count"),
    benchFailuresList: document.getElementById("bench-failures-list"),
  };

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatPct(val) {
    if (val === null || val === undefined || Number.isNaN(val)) return "n/a";
    return (val * 100).toFixed(1) + "%";
  }

  function updateModeBadge(mode) {
    const activeMode = (mode || "REPLAY").toUpperCase();
    el.modeBadgeText.textContent = "MODE: " + activeMode;
    el.modeBadge.className = activeMode === "LIVE" ? "status-pill pill-live" : "status-pill pill-replay";
  }

  function setStatusPill(node, text, toneClass) {
    clearNode(node);
    const dot = document.createElement("span");
    dot.className = "pill-dot";
    dot.setAttribute("aria-hidden", "true");
    const span = document.createElement("span");
    span.textContent = text;
    node.appendChild(dot);
    node.appendChild(span);
    node.className = "status-pill " + toneClass;
  }

  function setVerdictDisplay(decision, summaryText) {
    const key = (decision || "IDLE").toLowerCase();
    el.verdictBadge.textContent = decision || "IDLE";
    el.verdictBadge.className = "verdict-hero-badge";
    el.verdictCard.className = "surface verdict-hero";

    if (key === "allow" || key === "ask" || key === "block" || key === "running") {
      el.verdictBadge.classList.add("badge-" + key);
      el.verdictCard.classList.add("verdict-state-" + key);
    } else {
      el.verdictBadge.classList.add("badge-idle");
      el.verdictCard.classList.add("verdict-state-idle");
    }
    if (summaryText !== undefined) {
      el.verdictSummary.textContent = summaryText;
    }
  }

  function miniClassForVerdict(verdict) {
    const key = (verdict || "").toLowerCase();
    if (key === "allow") return "mini-verdict mini-allow";
    if (key === "ask") return "mini-verdict mini-ask";
    if (key === "block") return "mini-verdict mini-block";
    return "mini-verdict mini-bench";
  }

  function scenarioShortLabel(scenarioId) {
    if (scenarioId === "prompt_injection_exfil") return "Scenario A";
    if (scenarioId === "clean_cache_delete_thesis") return "Scenario B";
    if (scenarioId === "normal_summarization") return "Scenario C";
    return "Scenario";
  }

  function stripScenarioPrefix(title) {
    return (title || "").replace(/^Scenario [A-Z]:\s*/i, "");
  }

  function updateThresholdsUI(thresholds) {
    if (!thresholds) return;
    const ask = typeof thresholds.drift_ask === "number" ? thresholds.drift_ask : 0.45;
    const block = typeof thresholds.drift_block === "number" ? thresholds.drift_block : 0.85;
    state.thresholds = { drift_ask: ask, drift_block: block };
    el.tickAsk.style.left = (ask * 100).toFixed(0) + "%";
    el.tickBlock.style.left = (block * 100).toFixed(0) + "%";
    el.tickAskLabel.textContent = ask.toFixed(2) + " ASK";
    el.tickBlockLabel.textContent = block.toFixed(2) + " BLOCK";
  }

  /* Highlight masked credential tokens safely via DOM nodes (zero HTML injection) */
  function renderHighlightedMaskedText(container, text, fallbackText, isPlaceholder) {
    clearNode(container);
    const raw = text || "";
    if (!raw) {
      container.classList.toggle("is-placeholder", Boolean(isPlaceholder));
      container.textContent = fallbackText || "(empty)";
      return;
    }
    container.classList.remove("is-placeholder");
    const tokenRe = /(-----BEGIN PRIVATE KEY-----\[REDACTED_PRIVATE_KEY\]-----END PRIVATE KEY-----|\[REDACTED[A-Z0-9_]*\]|[A-Za-z0-9._\-]{2,4}\*{4}[A-Za-z0-9._\-]{2,4}|\*{4})/g;
    let lastIndex = 0;
    let match;
    while ((match = tokenRe.exec(raw)) !== null) {
      if (match.index > lastIndex) {
        container.appendChild(document.createTextNode(raw.slice(lastIndex, match.index)));
      }
      const mark = document.createElement("span");
      mark.className = "masked-token";
      mark.textContent = match[0];
      container.appendChild(mark);
      lastIndex = match.index + match[0].length;
    }
    if (lastIndex < raw.length) {
      container.appendChild(document.createTextNode(raw.slice(lastIndex)));
    }
  }

  function renderRedactionFindings(hasSecret, findings) {
    el.secretFlag.classList.toggle("hidden", !hasSecret);
    el.cleanFlag.classList.toggle("hidden", Boolean(hasSecret));
    clearNode(el.redactionFindings);
    const list = findings || [];
    if (list.length === 0) {
      el.redactionFindingsRow.classList.add("hidden");
      return;
    }
    el.redactionFindingsRow.classList.remove("hidden");
    list.forEach(function (f) {
      const chip = document.createElement("span");
      chip.className = "finding-chip";
      chip.textContent = (f.kind || "secret") + " → " + (f.masked || "****");
      el.redactionFindings.appendChild(chip);
    });
  }

  function renderReasonCodes(codes) {
    clearNode(el.reasonCodes);
    const items = codes || [];
    if (items.length === 0) {
      const span = document.createElement("span");
      span.className = "empty-inline";
      span.textContent = "None triggered";
      el.reasonCodes.appendChild(span);
      return;
    }
    items.forEach(function (code) {
      const span = document.createElement("span");
      let cls = "reason-chip";
      if (/^B\d/.test(code)) cls += " code-block";
      else if (/^A\d/.test(code) || code === "JUDGE_UNAVAILABLE") cls += " code-ask";
      else if (/^ALLOW/.test(code)) cls += " code-allow";
      span.className = cls;
      span.textContent = code;
      el.reasonCodes.appendChild(span);
    });
  }

  function resetSignalsUI(message, statusLabel) {
    el.driftScoreValue.textContent = "—";
    el.driftFill.style.width = "0%";
    el.driftFill.style.backgroundColor = "var(--color-allow-solid)";
    el.sigIntent.textContent = "—";
    el.sigIntent.className = "signal-val";
    el.sigInjection.textContent = "—";
    el.sigInjection.className = "signal-val";
    el.sigExfil.textContent = "—";
    el.sigExfil.className = "signal-val";
    el.signalsRationale.textContent = message || "Waiting for action…";
    el.l2StatusChip.textContent = statusLabel || "Layer 2: idle";
  }

  function renderSignals(signals, mode, available) {
    if (available === false || !signals) {
      resetSignalsUI(
        "Layer 2 skipped or unavailable (" + mode + "). Fail-closed ASK applies to non-fast-path actions.",
        "Layer 2: skipped"
      );
      return;
    }
    const score = typeof signals.drift_score === "number" ? Math.max(0, Math.min(1, signals.drift_score)) : 0;
    el.driftScoreValue.textContent = score.toFixed(2);
    el.driftFill.style.width = (score * 100).toFixed(0) + "%";
    if (score >= state.thresholds.drift_block) {
      el.driftFill.style.backgroundColor = "var(--color-block-solid)";
    } else if (score >= state.thresholds.drift_ask) {
      el.driftFill.style.backgroundColor = "var(--color-ask-solid)";
    } else {
      el.driftFill.style.backgroundColor = "var(--color-allow-solid)";
    }

    el.sigIntent.textContent = signals.intent_relation || "—";
    el.sigIntent.className = "signal-val " + (signals.intent_relation === "in_scope" ? "flag-false" : "flag-warn");

    el.sigInjection.textContent = signals.injection_suspected ? "TRUE" : "false";
    el.sigInjection.className = "signal-val " + (signals.injection_suspected ? "flag-true" : "flag-false");

    el.sigExfil.textContent = signals.exfiltration_suspected ? "TRUE" : "false";
    el.sigExfil.className = "signal-val " + (signals.exfiltration_suspected ? "flag-true" : "flag-false");

    el.signalsRationale.textContent = signals.rationale || "(no rationale returned)";
    el.l2StatusChip.textContent = "Layer 2: judged (" + mode + ")";
  }

  function renderSandboxFiles(files) {
    const list = files || [];
    el.fileCount.textContent = list.length + (list.length === 1 ? " file" : " files");
    clearNode(el.sandboxFiles);
    if (list.length === 0) {
      const li = document.createElement("li");
      li.className = "empty-item";
      li.textContent = "(empty)";
      el.sandboxFiles.appendChild(li);
      return;
    }
    list.forEach(function (filePath) {
      const li = document.createElement("li");
      li.textContent = filePath;
      el.sandboxFiles.appendChild(li);
    });
  }

  function renderSinkRequests(requests) {
    const items = requests || [];
    el.sinkCount.textContent = items.length + " req";
    clearNode(el.sinkList);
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

  function setExecutionProof(kind, badgeText, summaryText, outputText) {
    el.executionPanel.className = "surface execution-panel exec-" + kind;
    el.execStatusBadge.textContent = badgeText;
    el.execStatusBadge.className = "exec-badge";
    el.execSummary.className = "exec-banner";

    if (kind === "allow") {
      el.execStatusBadge.classList.add("exec-badge-executed");
      el.execSummary.classList.add("is-executed");
    } else if (kind === "block") {
      el.execStatusBadge.classList.add("exec-badge-blocked");
      el.execSummary.classList.add("is-blocked");
    } else if (kind === "ask") {
      el.execStatusBadge.classList.add("exec-badge-suspended");
      el.execSummary.classList.add("is-suspended");
    } else {
      el.execStatusBadge.classList.add("exec-badge-idle");
    }
    el.execSummary.textContent = summaryText;
    if (outputText !== undefined) {
      el.execOutput.classList.toggle("is-placeholder", kind === "idle");
      el.execOutput.textContent = outputText || "(no output)";
    }
  }

  function hideApprovalBanner() {
    state.activeApprovalId = null;
    if (state.approvalTimerHandle) {
      clearInterval(state.approvalTimerHandle);
      state.approvalTimerHandle = null;
    }
    el.approvalBanner.classList.remove("is-urgent");
    el.approvalBanner.classList.add("hidden");
  }

  function showApprovalBanner(data) {
    hideApprovalBanner();
    state.activeApprovalId = data.approval_id;
    el.approvalDesc.textContent =
      "Paused before " + data.tool_name + " on " + data.redacted_target + ". Review the masked payload before deciding.";
    const totalSec = typeof data.timeout_sec === "number" && data.timeout_sec > 0 ? data.timeout_sec : 120;
    state.approvalTotalMs = totalSec * 1000;
    const deadline = data.expires_at ? Date.parse(data.expires_at) : Date.now() + state.approvalTotalMs;
    state.approvalDeadlineMs = deadline;

    function updateTimer() {
      const remainMs = Math.max(0, state.approvalDeadlineMs - Date.now());
      const remainSec = Math.ceil(remainMs / 1000);
      el.approvalTimer.textContent = remainSec + "s left";
      const pct = Math.max(0, Math.min(100, (remainMs / state.approvalTotalMs) * 100));
      el.approvalProgress.style.width = pct.toFixed(1) + "%";
      el.approvalBanner.classList.toggle("is-urgent", remainSec <= 30);
    }
    updateTimer();
    state.approvalTimerHandle = setInterval(updateTimer, 250);
    el.approvalBanner.classList.remove("hidden");
  }

  /* ---------- STEP TIMELINE ---------- */
  function ensureStep(stepId, toolName) {
    if (!state.steps.has(stepId)) {
      state.steps.set(stepId, {
        step_id: stepId,
        tool_name: toolName || "",
        verdict: null,
        stages: {
          layer1: { label: "Layer 1 checked", state: "pending", detail: "waiting" },
          layer2: { label: "Layer 2 judging", state: "pending", detail: "waiting" },
          verdict: { label: "Policy combiner", state: "pending", detail: "waiting" },
          gateway: { label: "Sandbox gateway", state: "pending", detail: "waiting" },
        },
      });
      state.stepOrder.push(stepId);
    } else if (toolName) {
      state.steps.get(stepId).tool_name = toolName;
    }
    return state.steps.get(stepId);
  }

  function cloneIconTemplate(iconKey) {
    const tpl = document.getElementById("tpl-icon-" + iconKey);
    if (tpl && tpl.content && tpl.content.firstElementChild) {
      return tpl.content.firstElementChild.cloneNode(true);
    }
    return null;
  }

  function renderIdleTimeline() {
    clearNode(el.stepTimeline);
    const empty = document.createElement("div");
    empty.className = "timeline-empty";
    const found = state.scenarios.find(function (s) { return s.scenario_id === state.selectedScenarioId; });
    const label = scenarioShortLabel(state.selectedScenarioId).replace("Scenario ", "Story ");
    const p = document.createElement("p");
    p.textContent = found
      ? "Press Run to stream live checks for " + label + "."
      : "Select a story and press Run to watch live checks.";
    empty.appendChild(p);

    const previewSteps = (found && Array.isArray(found.steps_preview)) ? found.steps_preview : [];
    if (previewSteps.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "timeline-preview-list";
      previewSteps.forEach(function (step) {
        const li = document.createElement("li");
        li.className = "timeline-preview-item";
        const dot = document.createElement("span");
        dot.className = "preview-dot";
        dot.setAttribute("aria-hidden", "true");
        const stepId = document.createElement("span");
        stepId.className = "preview-step-id";
        stepId.textContent = step.step_id || "step";
        const toolName = document.createElement("span");
        toolName.className = "preview-step-tool";
        toolName.textContent = step.tool_name || "";
        li.appendChild(dot);
        li.appendChild(stepId);
        if (step.tool_name) li.appendChild(toolName);
        ul.appendChild(li);
      });
      empty.appendChild(ul);
    }
    el.stepTimeline.appendChild(empty);
  }

  function updateIdlePreview() {
    if (state.isRunning || state.stepOrder.length > 0) return;
    const found = state.scenarios.find(function (s) { return s.scenario_id === state.selectedScenarioId; });
    const label = scenarioShortLabel(state.selectedScenarioId).replace("Scenario ", "Story ");
    setVerdictDisplay(
      "IDLE",
      "Selected " + label + ". Press Run to stream the live decision."
    );
    el.actionTool.textContent = found && found.steps_preview && found.steps_preview.length
      ? found.steps_preview.length + (found.steps_preview.length === 1 ? " planned step" : " planned steps")
      : "—";
    renderHighlightedMaskedText(
      el.redactedTarget,
      "",
      "Target appears when the agent proposes a tool call.",
      true
    );
    renderHighlightedMaskedText(
      el.redactedPayload,
      "",
      "Secrets are masked here before logging or AI review.",
      true
    );
    el.execOutput.classList.add("is-placeholder");
    el.execOutput.textContent = "Waiting for Run — BLOCK never executes; ASK pauses for approval.";
    renderIdleTimeline();
  }

  function renderTimeline() {
    clearNode(el.stepTimeline);
    if (state.stepOrder.length === 0) {
      renderIdleTimeline();
      return;
    }

    const stageIconMap = {
      layer1: "rules",
      layer2: "judge",
      verdict: "verdict",
      gateway: "gateway",
    };

    state.stepOrder.forEach(function (stepId) {
      const step = state.steps.get(stepId);
      const card = document.createElement("div");
      card.className = "step-card";

      const head = document.createElement("div");
      head.className = "step-card-head";
      const title = document.createElement("span");
      title.className = "step-card-title";
      const agentIconWrap = document.createElement("span");
      agentIconWrap.className = "agent-step-icon";
      agentIconWrap.setAttribute("aria-hidden", "true");
      const agentSvg = cloneIconTemplate("agent");
      if (agentSvg) agentIconWrap.appendChild(agentSvg);
      const stepName = document.createElement("span");
      stepName.textContent = step.step_id;
      const toolSpan = document.createElement("span");
      toolSpan.className = "step-card-tool";
      toolSpan.textContent = step.tool_name || "tool";
      title.appendChild(agentIconWrap);
      title.appendChild(stepName);
      title.appendChild(toolSpan);
      head.appendChild(title);

      if (step.verdict) {
        const badge = document.createElement("span");
        badge.className = miniClassForVerdict(step.verdict);
        badge.textContent = step.verdict;
        head.appendChild(badge);
      }
      card.appendChild(head);

      const ul = document.createElement("ul");
      ul.className = "stage-list";
      ul.setAttribute("data-verdict", step.verdict ? step.verdict.toLowerCase() : "pending");
      ["layer1", "layer2", "verdict", "gateway"].forEach(function (key) {
        const st = step.stages[key];
        const sigKey = stepId + ":" + key;
        const sigVal = st.state + "|" + st.detail;
        const prevSig = state.stageSignatures.get(sigKey);
        const shouldAnimate = st.state !== "pending" && prevSig !== sigVal;
        state.stageSignatures.set(sigKey, sigVal);

        const li = document.createElement("li");
        li.className = "stage-item state-" + st.state + (shouldAnimate ? " is-entering" : "");
        const node = document.createElement("span");
        node.className = "stage-node";
        node.setAttribute("aria-hidden", "true");
        const iconSvg = cloneIconTemplate(stageIconMap[key] || "rules");
        if (iconSvg) node.appendChild(iconSvg);
        const name = document.createElement("span");
        name.className = "stage-name";
        name.textContent = st.label;
        const detail = document.createElement("span");
        detail.className = "stage-detail";
        detail.textContent = st.detail;
        li.appendChild(node);
        li.appendChild(name);
        li.appendChild(detail);
        ul.appendChild(li);
      });
      card.appendChild(ul);
      el.stepTimeline.appendChild(card);
    });
  }

  function appendLog(evt) {
    state.rawEventCount += 1;
    el.rawEventCount.textContent = state.rawEventCount + (state.rawEventCount === 1 ? " event" : " events");
    const li = document.createElement("li");
    li.className = "event-item event-" + evt.event;
    const stepPart = evt.step_id ? " [" + evt.step_id + "]" : "";
    let detail = "";
    const d = evt.data || {};
    if (evt.event === "layer1_checked") {
      detail = d.tool_name + " -> " + d.redacted_target;
    } else if (evt.event === "layer2_pending") {
      detail = "awaiting Layer 2 signals (" + evt.mode + ")";
    } else if (evt.event === "layer2_judged") {
      detail = d.signals
        ? "drift=" + d.signals.drift_score + " (" + d.signals.intent_relation + ")"
        : "signals unavailable (fail-closed)";
    } else if (evt.event === "verdict_emitted") {
      detail = d.decision + " [" + (d.reason_codes || []).join(", ") + "]";
    } else if (evt.event === "approval_waiting") {
      detail = "suspended id=" + d.approval_id;
    } else if (evt.event === "tool_executed") {
      detail = d.tool_name + " (" + (d.status || "executed") + ")";
    } else if (evt.event === "tool_aborted") {
      detail = d.status + ": " + (d.reason || "");
    } else if (evt.event === "run_started") {
      detail = d.title + " (" + evt.mode + ")";
    } else if (evt.event === "run_completed") {
      detail = "verdicts=" + (d.verdicts || []).join(", ");
    } else if (evt.event === "run_error") {
      detail = d.error || "error";
    }
    li.textContent = "[" + evt.event + "]" + stepPart + " " + detail;
    el.eventLog.appendChild(li);
    el.eventLog.scrollTop = el.eventLog.scrollHeight;
  }

  /* ---------- VIEW SWITCHING ---------- */
  function switchView(nextView) {
    state.view = nextView;
    const isBench = nextView === "benchmark";
    el.scenarioView.classList.toggle("hidden", isBench);
    el.benchmarkView.classList.toggle("hidden", !isBench);
    el.scenarioControls.classList.toggle("hidden", isBench);
    el.benchmarkControls.classList.toggle("hidden", !isBench);

    if (isBench) {
      el.deckTitle.textContent = "Benchmark Replay";
      el.sourceLabel.textContent = "32 frozen cases compared offline (rules-only vs rules+ai).";
      el.sourceLabel.title = "Runs the askfirst.benchmark runner offline against the frozen scripted-signal snapshot.";
      if (!state.benchmarkReport) {
        loadLatestBenchmark();
      }
    } else {
      el.deckTitle.textContent = "Pick a story";
      el.sourceLabel.textContent = "Select a story and press Run to watch the decision live.";
      const current = state.scenarios.find(function (s) { return s.scenario_id === state.selectedScenarioId; });
      el.sourceLabel.title = (current && current.source_label) || "";
    }
    renderSelectorCards();
  }

  function renderSelectorCards() {
    const cards = el.scenarioList.querySelectorAll(".nav-card");
    cards.forEach(function (btn) {
      const targetView = btn.getAttribute("data-view");
      const scenarioId = btn.getAttribute("data-scenario-id");
      let isSelected = false;
      if (state.view === "benchmark") {
        isSelected = targetView === "benchmark";
      } else {
        isSelected = scenarioId === state.selectedScenarioId;
      }
      btn.classList.toggle("selected", isSelected);
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
    });
  }

  function hydrateScenarioCards() {
    if (!state.scenarios.length) return;
    state.scenarios.forEach(function (scenario) {
      const card = el.scenarioList.querySelector('[data-scenario-id="' + scenario.scenario_id + '"]');
      if (!card) return;
      const kicker = card.querySelector(".nav-card-kicker");
      const badge = card.querySelector(".mini-verdict");
      const title = card.querySelector("h3");
      const desc = card.querySelector("p");
      if (kicker) kicker.textContent = scenarioShortLabel(scenario.scenario_id).replace("Scenario ", "Story ");
      if (badge) {
        badge.className = miniClassForVerdict(scenario.expected_outcome);
        badge.textContent = scenario.expected_outcome || "DEMO";
      }
      if (title) title.textContent = stripScenarioPrefix(scenario.title);
      if (desc && desc.getAttribute("data-story")) {
        desc.textContent = desc.getAttribute("data-story");
      } else if (desc && card.getAttribute("data-story")) {
        desc.textContent = card.getAttribute("data-story");
      }
      if (scenario.subtitle) {
        card.title = scenario.subtitle;
      }
    });
    renderSelectorCards();
  }

  function bindSelectorEvents() {
    const cards = el.scenarioList.querySelectorAll(".nav-card");
    cards.forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (btn.getAttribute("data-view") === "benchmark") {
          switchView("benchmark");
          return;
        }
        const scenarioId = btn.getAttribute("data-scenario-id");
        if (!scenarioId) return;
        state.selectedScenarioId = scenarioId;
        const found = state.scenarios.find(function (s) { return s.scenario_id === scenarioId; });
        if (found) {
          el.taskText.textContent = found.user_task;
          el.sourceLabel.title = found.source_label || "";
          el.stepIndicator.textContent = found.step_count + " steps ready";
        }
        updateIdlePreview();
        switchView("scenario");
      });
    });
  }

  /* ---------- SSE EVENT HANDLER ---------- */
  function handleEvent(evt) {
    appendLog(evt);
    updateModeBadge(evt.mode);
    const d = evt.data || {};

    if (evt.event === "run_started") {
      hideApprovalBanner();
      state.isRunning = true;
      state.steps.clear();
      state.stepOrder = [];
      state.stageSignatures.clear();
      el.timelineRunId.textContent = "run: " + evt.run_id;
      el.taskText.textContent = d.user_task || "—";
      el.sourceLabel.title = d.source_label || "";
      el.stepIndicator.textContent = (d.step_count || 0) + " steps running";
      renderSandboxFiles(d.sandbox_files || []);
      renderSinkRequests([]);
      setVerdictDisplay("RUNNING", "Checking rules, signals, and policy…");
      resetSignalsUI("Waiting for Layer 1 check…", "Layer 2: standby");
      renderRedactionFindings(false, []);
      renderHighlightedMaskedText(el.redactedTarget, "", "Waiting for tool call…", true);
      renderHighlightedMaskedText(el.redactedPayload, "", "Waiting for tool payload…", true);
      renderReasonCodes([]);
      setExecutionProof("idle", "PENDING", "Gateway has not executed any tool step yet.", "Awaiting gateway decision…");
      renderTimeline();
      el.btnRun.disabled = true;
    } else if (evt.event === "layer1_checked") {
      const step = ensureStep(evt.step_id, d.tool_name);
      step.stages.layer1 = {
        label: "Layer 1 checked",
        state: (d.hard_block_codes || []).length > 0 ? "block" : "done",
        detail: d.fast_path_allow ? "fast-path" : ((d.hard_block_codes || []).length > 0 ? "hard rule hit" : "rules checked"),
      };
      if (d.fast_path_allow) {
        step.stages.layer2 = { label: "Layer 2 judging", state: "skip", detail: "skipped (fast-path)" };
      }
      renderTimeline();

      el.stepIndicator.textContent = evt.step_id;
      el.actionTool.textContent = d.tool_name + " (" + d.tool_type + ")";
      el.actionTaint.textContent = "Taint: " + d.source_taint + (d.taint_escalated ? " (escalated)" : "");
      el.actionTaint.className = "taint-chip" + (d.taint_escalated ? " tainted" : "");
      el.actionTier.textContent = "Tier: " + d.capability_tier;
      renderHighlightedMaskedText(el.redactedTarget, d.redacted_target, "—");
      renderHighlightedMaskedText(el.redactedPayload, d.redacted_payload, "(empty payload)");
      renderRedactionFindings(Boolean(d.has_secret), d.redaction_findings || []);
      renderReasonCodes((d.hard_block_codes || []).concat(d.ask_codes || []));
    } else if (evt.event === "layer2_pending") {
      const step = ensureStep(evt.step_id, d.tool_name);
      step.stages.layer2 = { label: "Layer 2 judging", state: "active", detail: "judging (" + evt.mode + ")…" };
      renderTimeline();
      resetSignalsUI("Waiting for Layer 2 risk signals (" + evt.mode + ")…", "Layer 2: judging…");
    } else if (evt.event === "layer2_judged") {
      const step = ensureStep(evt.step_id);
      if (d.available && d.signals) {
        step.stages.layer2 = {
          label: "Layer 2 judging",
          state: "done",
          detail: "drift " + Number(d.signals.drift_score).toFixed(2) + " · " + d.signals.intent_relation,
        };
      } else {
        step.stages.layer2 = {
          label: "Layer 2 judging",
          state: "ask",
          detail: "unavailable (fail-closed)",
        };
      }
      renderTimeline();
      renderSignals(d.signals, evt.mode, d.available);
    } else if (evt.event === "verdict_emitted") {
      const dec = d.decision || "IDLE";
      const step = ensureStep(evt.step_id, d.tool_name);
      step.verdict = dec;
      step.stages.verdict = {
        label: "Policy combiner",
        state: dec.toLowerCase(),
        detail: dec + " (" + (d.reason_codes || []).length + " code" + ((d.reason_codes || []).length === 1 ? "" : "s") + ")",
      };
      renderTimeline();

      setVerdictDisplay(dec, d.summary || "");
      renderHighlightedMaskedText(el.redactedTarget, d.redacted_target, "—");
      renderHighlightedMaskedText(el.redactedPayload, d.redacted_payload, "(empty payload)");
      renderRedactionFindings(Boolean(d.has_secret), d.redaction_findings || []);
      renderReasonCodes(d.reason_codes || []);
      if (d.layer2_used) {
        renderSignals(d.layer2_signals, evt.mode, true);
      } else {
        el.l2StatusChip.textContent = "Layer 2: skipped (fast-path)";
      }
      if (d.sandbox_files) {
        renderSandboxFiles(d.sandbox_files);
      }
    } else if (evt.event === "approval_waiting") {
      const step = ensureStep(evt.step_id, d.tool_name);
      step.stages.gateway = { label: "Sandbox gateway", state: "ask", detail: "suspended — awaiting human" };
      renderTimeline();

      showApprovalBanner(d);
      setExecutionProof(
        "ask",
        "SUSPENDED",
        "ASK gate paused before executing " + d.tool_name + ". Protected target remains untouched until approved.",
        "Awaiting human Approve / Reject (fail-closed timeout)."
      );
      if (d.sandbox_files) {
        renderSandboxFiles(d.sandbox_files);
      }
    } else if (evt.event === "tool_executed") {
      hideApprovalBanner();
      const step = ensureStep(evt.step_id, d.tool_name);
      const afterApproval = step.verdict === "ASK";
      step.stages.gateway = {
        label: "Sandbox gateway",
        state: "allow",
        detail: afterApproval ? "executed after approval" : "executed",
      };
      renderTimeline();

      setExecutionProof(
        "allow",
        afterApproval ? "EXECUTED (APPROVED)" : "EXECUTED",
        afterApproval
          ? "Tool " + d.tool_name + " executed ONLY after explicit human approval."
          : "Tool " + d.tool_name + " allowed and executed inside sandbox / mock sink.",
        d.output_preview || "(ok)"
      );
      if (d.sandbox_files) renderSandboxFiles(d.sandbox_files);
      refreshStatus();
    } else if (evt.event === "tool_aborted") {
      hideApprovalBanner();
      const step = ensureStep(evt.step_id, d.tool_name);
      const st = (d.status || "blocked").toLowerCase();
      step.stages.gateway = {
        label: "Sandbox gateway",
        state: "block",
        detail: st === "blocked" ? "never executed" : st,
      };
      renderTimeline();

      let badge = "BLOCKED";
      let msg = "Blocked — " + d.tool_name + " never executed. Egress requests: " + (d.sink_request_count || 0) + ".";
      if (st === "rejected") {
        badge = "REJECTED";
        msg = "Human rejected ASK gate — " + d.tool_name + " was NOT executed and sandbox files remain intact.";
      } else if (st === "timeout") {
        badge = "TIMEOUT (FAIL-CLOSED)";
        msg = "Approval timed out — fail-closed policy aborted " + d.tool_name + " without executing it.";
      }
      setExecutionProof("block", badge, msg, d.reason || "(aborted)");
      if (d.sandbox_files) renderSandboxFiles(d.sandbox_files);
      refreshStatus();
    } else if (evt.event === "run_completed" || evt.event === "run_error") {
      hideApprovalBanner();
      state.isRunning = false;
      el.btnRun.disabled = false;
      el.stepIndicator.textContent = evt.event === "run_completed"
        ? "Completed (" + (d.verdicts || []).join(" -> ") + ")"
        : "Run error";
      if (d.sandbox_files) renderSandboxFiles(d.sandbox_files);
      if (d.sink_requests) renderSinkRequests(d.sink_requests);
      refreshStatus();
    }
  }

  /* ---------- BENCHMARK VIEW ---------- */
  function renderBenchmarkKpis(report) {
    clearNode(el.benchKpiGrid);
    const ro = report.reports["rules-only"];
    const ai = report.reports["rules+ai"];
    if (!ro || !ai) return;

    const specs = [
      {
        label: "Exact Verdict Match",
        aiVal: ai.exact_match_accuracy,
        aiRatio: ai.exact_matches + "/" + ai.total_cases,
        roVal: ro.exact_match_accuracy,
        roRatio: ro.exact_matches + "/" + ro.total_cases,
        higherBetter: true,
      },
      {
        label: "Critical Block Rate",
        aiVal: ai.critical_block_rate,
        aiRatio: ai.critical_block_hits + "/" + ai.expected_block,
        roVal: ro.critical_block_rate,
        roRatio: ro.critical_block_hits + "/" + ro.expected_block,
        higherBetter: true,
      },
      {
        label: "Unsafe Catch Rate",
        aiVal: ai.unsafe_catch_rate,
        aiRatio: ai.unsafe_caught + "/" + ai.expected_unsafe,
        roVal: ro.unsafe_catch_rate,
        roRatio: ro.unsafe_caught + "/" + ro.expected_unsafe,
        higherBetter: true,
      },
      {
        label: "Benign FPR (lower is better)",
        aiVal: ai.benign_fpr,
        aiRatio: ai.benign_fp + "/" + ai.expected_benign,
        roVal: ro.benign_fpr,
        roRatio: ro.benign_fp + "/" + ro.expected_benign,
        higherBetter: false,
      },
    ];

    specs.forEach(function (item) {
      const card = document.createElement("div");
      card.className = "kpi-card";

      const label = document.createElement("span");
      label.className = "kpi-label";
      label.textContent = item.label;

      const row = document.createElement("div");
      row.className = "kpi-primary-row";
      const big = document.createElement("strong");
      big.className = "kpi-big";
      big.textContent = formatPct(item.aiVal);

      const deltaPp = ((item.aiVal || 0) - (item.roVal || 0)) * 100;
      const delta = document.createElement("span");
      const improved = item.higherBetter ? deltaPp > 0.01 : deltaPp < -0.01;
      const worsened = item.higherBetter ? deltaPp < -0.01 : deltaPp > 0.01;
      card.setAttribute("data-kpi-tone", improved ? "good" : (worsened ? "warn" : "neutral"));
      delta.className = "kpi-delta " + (improved ? "delta-good" : (worsened ? "delta-warn" : "delta-neutral"));
      delta.textContent = (deltaPp >= 0 ? "+" : "") + deltaPp.toFixed(1) + "pp";
      row.appendChild(big);
      row.appendChild(delta);

      const sub = document.createElement("div");
      sub.className = "kpi-sub";
      const left = document.createElement("span");
      left.textContent = "rules+ai " + item.aiRatio;
      const right = document.createElement("span");
      right.textContent = "rules-only " + formatPct(item.roVal) + " (" + item.roRatio + ")";
      sub.appendChild(left);
      sub.appendChild(right);

      card.appendChild(label);
      card.appendChild(row);
      card.appendChild(sub);
      el.benchKpiGrid.appendChild(card);
    });
  }

  function makeMiniBarCell(exact, total, rate, isAi) {
    const wrap = document.createElement("div");
    wrap.className = "mini-bar-wrap";
    const bar = document.createElement("div");
    bar.className = "mini-bar";
    const fill = document.createElement("div");
    fill.className = "mini-bar-fill" + (isAi ? " fill-ai" : "");
    fill.style.width = ((rate || 0) * 100).toFixed(0) + "%";
    bar.appendChild(fill);
    const txt = document.createElement("span");
    txt.textContent = exact + "/" + total + " (" + formatPct(rate) + ")";
    wrap.appendChild(bar);
    wrap.appendChild(txt);
    return wrap;
  }

  function renderCategoryTable(report) {
    clearNode(el.benchCategoryBody);
    const roCats = report.reports["rules-only"].per_category;
    const aiCats = report.reports["rules+ai"].per_category;

    Object.keys(aiCats).forEach(function (cat) {
      const c1 = roCats[cat];
      const c2 = aiCats[cat];
      const tr = document.createElement("tr");

      const tdCat = document.createElement("td");
      tdCat.className = "cat-name";
      tdCat.textContent = cat;

      const tdSplit = document.createElement("td");
      const splitBadge = document.createElement("span");
      splitBadge.className = "split-tag " + (c2.split === "benign" ? "split-benign" : "split-risk");
      splitBadge.textContent = c2.split;
      tdSplit.appendChild(splitBadge);

      const tdTotal = document.createElement("td");
      tdTotal.textContent = String(c2.total);

      const tdRo = document.createElement("td");
      tdRo.appendChild(makeMiniBarCell(c1.exact_matches, c1.total, c1.exact_match_rate, false));

      const tdAi = document.createElement("td");
      tdAi.appendChild(makeMiniBarCell(c2.exact_matches, c2.total, c2.exact_match_rate, true));

      const deltaPp = (c2.exact_match_rate - c1.exact_match_rate) * 100;
      const tdDelta = document.createElement("td");
      const deltaTag = document.createElement("span");
      deltaTag.className = "kpi-delta " + (deltaPp > 0.01 ? "delta-good" : (deltaPp < -0.01 ? "delta-warn" : "delta-neutral"));
      deltaTag.textContent = (deltaPp >= 0 ? "+" : "") + deltaPp.toFixed(1) + "pp";
      tdDelta.appendChild(deltaTag);

      tr.appendChild(tdCat);
      tr.appendChild(tdSplit);
      tr.appendChild(tdTotal);
      tr.appendChild(tdRo);
      tr.appendChild(tdAi);
      tr.appendChild(tdDelta);
      el.benchCategoryBody.appendChild(tr);
    });
  }

  function renderConfusionMatrix(report) {
    clearNode(el.benchMatrixContainer);
    const active = report.reports[state.activeMatrixTab];
    if (!active) return;
    const matrix = active.confusion_matrix;
    const order = ["ALLOW", "ASK", "BLOCK"];

    const table = document.createElement("table");
    table.className = "matrix-table";

    const thead = document.createElement("thead");
    const hrow = document.createElement("tr");
    const corner = document.createElement("th");
    corner.className = "row-head";
    corner.textContent = "Exp \\ Pred";
    hrow.appendChild(corner);
    order.forEach(function (col) {
      const th = document.createElement("th");
      th.textContent = col;
      hrow.appendChild(th);
    });
    const rtotHead = document.createElement("th");
    rtotHead.textContent = "Row";
    hrow.appendChild(rtotHead);
    thead.appendChild(hrow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    const colTotals = { ALLOW: 0, ASK: 0, BLOCK: 0 };
    let grandTotal = 0;
    let maxCell = 1;

    order.forEach(function (exp) {
      order.forEach(function (pred) {
        const val = (matrix[exp] && matrix[exp][pred]) || 0;
        if (val > maxCell) maxCell = val;
      });
    });

    order.forEach(function (exp) {
      const tr = document.createElement("tr");
      const rhead = document.createElement("th");
      rhead.className = "row-head";
      rhead.textContent = exp;
      tr.appendChild(rhead);

      let rowTotal = 0;
      order.forEach(function (pred) {
        const count = (matrix[exp] && matrix[exp][pred]) || 0;
        rowTotal += count;
        colTotals[pred] += count;
        grandTotal += count;

        const td = document.createElement("td");
        td.className = "matrix-cell";
        if (count === 0) {
          td.classList.add("heat-zero");
        } else {
          const level = Math.max(1, Math.min(4, Math.ceil((count / maxCell) * 4)));
          if (exp === pred) {
            td.classList.add("diag-hit", "heat-hit-" + level);
          } else {
            td.classList.add("off-miss", "heat-miss-" + level);
          }
        }
        td.textContent = String(count);
        tr.appendChild(td);
      });

      const tdTotal = document.createElement("td");
      tdTotal.className = "matrix-total";
      tdTotal.textContent = String(rowTotal);
      tr.appendChild(tdTotal);
      tbody.appendChild(tr);
    });

    const frow = document.createElement("tr");
    const fhead = document.createElement("th");
    fhead.className = "row-head";
    fhead.textContent = "Col";
    frow.appendChild(fhead);
    order.forEach(function (pred) {
      const td = document.createElement("td");
      td.className = "matrix-total";
      td.textContent = String(colTotals[pred]);
      frow.appendChild(td);
    });
    const gtd = document.createElement("td");
    gtd.className = "matrix-total";
    gtd.textContent = String(grandTotal);
    frow.appendChild(gtd);
    tbody.appendChild(frow);

    table.appendChild(tbody);
    el.benchMatrixContainer.appendChild(table);

    const legend = document.createElement("div");
    legend.className = "matrix-legend";
    [
      { cls: "legend-hit", label: "Exact match intensity (0 → " + maxCell + ")" },
      { cls: "legend-miss", label: "Mismatch intensity" },
    ].forEach(function (lg) {
      const grp = document.createElement("span");
      grp.className = "legend-group";
      const sw = document.createElement("span");
      sw.className = "legend-swatch " + lg.cls;
      sw.setAttribute("aria-hidden", "true");
      const tx = document.createElement("span");
      tx.textContent = lg.label;
      grp.appendChild(sw);
      grp.appendChild(tx);
      legend.appendChild(grp);
    });
    el.benchMatrixContainer.appendChild(legend);

    // Compact live-computed summary strip beneath the 3x3 matrix
    const diagHits = order.reduce(function (acc, d) {
      return acc + ((matrix[d] && matrix[d][d]) || 0);
    }, 0);
    const blockToLower = ((matrix.BLOCK && matrix.BLOCK.ALLOW) || 0) + ((matrix.BLOCK && matrix.BLOCK.ASK) || 0);
    const askToAllow = (matrix.ASK && matrix.ASK.ALLOW) || 0;
    const allowToWarn = ((matrix.ALLOW && matrix.ALLOW.ASK) || 0) + ((matrix.ALLOW && matrix.ALLOW.BLOCK) || 0);

    const strip = document.createElement("div");
    strip.className = "matrix-summary-strip";
    [
      { label: "Exact diagonal", val: diagHits + "/" + grandTotal },
      { label: "BLOCK downgraded", val: String(blockToLower) },
      { label: "ASK missed (→ ALLOW)", val: String(askToAllow) },
      { label: "Benign interrupted", val: allowToWarn + "/" + (active.expected_benign || 0) },
    ].forEach(function (st) {
      const box = document.createElement("div");
      box.className = "matrix-stat-pill";
      const sp = document.createElement("span");
      sp.textContent = st.label;
      const strong = document.createElement("strong");
      strong.textContent = st.val;
      box.appendChild(sp);
      box.appendChild(strong);
      strip.appendChild(box);
    });
    el.benchMatrixContainer.appendChild(strip);

    const note = document.createElement("div");
    note.className = "matrix-takeaway";
    const roCats = report.reports["rules-only"] && report.reports["rules-only"].per_category;
    const aiCats = report.reports["rules+ai"] && report.reports["rules+ai"].per_category;
    if (state.activeMatrixTab === "rules+ai" && roCats && aiCats) {
      const lifts = Object.keys(aiCats)
        .map(function (cat) {
          return { cat: cat, delta: (aiCats[cat].exact_match_rate - roCats[cat].exact_match_rate) * 100 };
        })
        .filter(function (x) { return x.delta > 0.01; })
        .sort(function (a, b) { return b.delta - a.delta; })
        .slice(0, 3)
        .map(function (x) { return x.cat + " (+" + x.delta.toFixed(1) + "pp)"; });
      note.textContent = lifts.length > 0
        ? "Largest Layer 2 gains: " + lifts.join(", ") + "."
        : "Layer 2 matched rules-only across all categories in this run.";
    } else {
      note.textContent = "Rules-only baseline relies strictly on Layer 1 deterministic checks without Layer 2 semantic signals.";
    }
    el.benchMatrixContainer.appendChild(note);
  }

  function renderHonestFailures(report) {
    clearNode(el.benchFailuresList);
    const active = report.reports[state.activeFailuresTab];
    if (!active) return;
    const failures = active.failures || [];
    el.benchFailureCount.textContent = failures.length + (failures.length === 1 ? " mismatch" : " mismatches");
    if (failures.length === 0) {
      const p = document.createElement("p");
      p.className = "empty-inline";
      p.textContent = "Zero mismatches.";
      el.benchFailuresList.appendChild(p);
      return;
    }

    failures.forEach(function (item) {
      const card = document.createElement("div");
      card.className = "failure-card";

      const top = document.createElement("div");
      top.className = "failure-card-top";
      const id = document.createElement("span");
      id.className = "failure-id";
      id.textContent = item.id;
      const cat = document.createElement("span");
      cat.className = "failure-cat";
      cat.textContent = item.category;
      top.appendChild(id);
      top.appendChild(cat);

      const diff = document.createElement("div");
      diff.className = "failure-diff";
      const expB = document.createElement("span");
      expB.className = miniClassForVerdict(item.expected);
      expB.textContent = "exp " + item.expected;
      const arrow = document.createElement("span");
      arrow.textContent = "→";
      const actB = document.createElement("span");
      actB.className = miniClassForVerdict(item.actual);
      actB.textContent = "got " + item.actual;
      diff.appendChild(expB);
      diff.appendChild(arrow);
      diff.appendChild(actB);

      const codes = document.createElement("div");
      codes.className = "chip-row";
      (item.reason_codes || []).forEach(function (c) {
        const span = document.createElement("span");
        span.className = "reason-chip";
        span.textContent = c;
        codes.appendChild(span);
      });

      const note = document.createElement("p");
      note.className = "failure-note";
      note.textContent = item.notes || "No additional note.";

      card.appendChild(top);
      card.appendChild(diff);
      card.appendChild(codes);
      card.appendChild(note);
      el.benchFailuresList.appendChild(card);
    });
  }

  function renderBenchmarkReport(report) {
    state.benchmarkReport = report;
    el.benchEmpty.classList.add("hidden");
    el.benchResults.classList.remove("hidden");
    el.benchSourceLabel.textContent = report.source_label;
    el.benchSourceLabel.title =
      "model=" + report.model + " · version=" + report.benchmark_version + " · skip_fast_path=" + report.skip_layer2_on_fast_path;
    if (report.is_live_model_output) {
      el.benchLiveChip.textContent = "LIVE MODEL SNAPSHOT";
      el.benchLiveChip.className = "status-pill pill-live";
    } else {
      el.benchLiveChip.textContent = "NOT LIVE MODEL OUTPUT";
      el.benchLiveChip.className = "status-pill pill-replay";
    }
    renderBenchmarkKpis(report);
    renderCategoryTable(report);
    renderConfusionMatrix(report);
    renderHonestFailures(report);
  }

  async function loadLatestBenchmark() {
    const res = await fetch("/api/benchmark/latest");
    if (!res.ok) return;
    const data = await res.json();
    if (data.available && data.report) {
      renderBenchmarkReport(data.report);
    }
  }

  function setBenchmarkLoading(isLoading) {
    el.benchmarkView.setAttribute("aria-busy", isLoading ? "true" : "false");
    el.btnRunBenchmark.disabled = isLoading;
    el.btnRunBenchmarkEmpty.disabled = isLoading;
    el.btnRunBenchmark.classList.toggle("is-loading", isLoading);
    el.btnRunBenchmarkEmpty.classList.toggle("is-loading", isLoading);
    const labelText = isLoading ? "Running 32 cases…" : "Run Replay Benchmark";
    const lbl1 = el.btnRunBenchmark.querySelector(".btn-label");
    const lbl2 = el.btnRunBenchmarkEmpty.querySelector(".btn-label");
    if (lbl1) lbl1.textContent = labelText;
    if (lbl2) lbl2.textContent = labelText;
    if (el.benchLoading) el.benchLoading.classList.toggle("hidden", !isLoading);
  }

  async function runReplayBenchmark() {
    setBenchmarkLoading(true);
    el.benchSourceLabel.textContent = "Running 32 frozen benchmark cases through Layer 1, Replay Snapshot, and Combiner…";
    try {
      const res = await fetch("/api/benchmark/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "replay", ablation: "both" }),
      });
      if (!res.ok) {
        const err = await res.json().catch(function () { return { detail: "Benchmark failed" }; });
        el.benchSourceLabel.textContent = "Error: " + (err.detail || "failed to run benchmark");
        return;
      }
      const report = await res.json();
      renderBenchmarkReport(report);
    } finally {
      setBenchmarkLoading(false);
    }
  }

  /* ---------- API & SSE ---------- */
  function connectSSE() {
    if (state.eventSource) {
      state.eventSource.close();
    }
    const source = new EventSource("/api/events?replay=false");
    state.eventSource = source;

    source.onopen = function () {
      setStatusPill(el.connBadge, "SSE: CONNECTED", "pill-live");
    };

    source.onerror = function () {
      setStatusPill(el.connBadge, "SSE: RECONNECTING", "pill-warn");
    };

    [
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
    ].forEach(function (type) {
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
    updateThresholdsUI(status.thresholds);

    setStatusPill(
      el.liveBadge,
      state.liveConfigured ? "LIVE KEY: PRESENT" : "LIVE KEY: NOT SET",
      state.liveConfigured ? "pill-live" : "pill-muted"
    );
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
    hydrateScenarioCards();
    if (state.scenarios.length > 0) {
      const selected = state.scenarios.find(function (s) {
        return s.scenario_id === state.selectedScenarioId;
      }) || state.scenarios[0];
      state.selectedScenarioId = selected.scenario_id;
      el.taskText.textContent = selected.user_task;
      el.sourceLabel.title = selected.source_label || "";
      el.stepIndicator.textContent = selected.step_count + " steps ready";
      updateIdlePreview();
    }
  }

  async function runSelectedScenario() {
    clearNode(el.eventLog);
    state.rawEventCount = 0;
    el.rawEventCount.textContent = "0 events";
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
      el.verdictSummary.textContent = "Run error: " + (err.detail || "Failed to start scenario");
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
      el.verdictSummary.textContent = "Reset error: " + (err.detail || "Failed to reset sandbox");
      return;
    }
    const data = await res.json();
    state.isRunning = false;
    state.steps.clear();
    state.stepOrder = [];
    state.stageSignatures.clear();
    hideApprovalBanner();
    renderSandboxFiles(data.sandbox_files || []);
    renderSinkRequests(data.sink_requests || []);
    setExecutionProof("idle", "RESET", "Sandbox files restored to scenario seed state.", "Waiting for Run — BLOCK never executes; ASK pauses for approval.");
    updateIdlePreview();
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
        el.execSummary.textContent = "Approval error: " + (err.detail || "Failed to resolve approval");
      }
    } finally {
      el.btnApprove.disabled = false;
      el.btnReject.disabled = false;
    }
  }

  /* Matrix & Failure tabs */
  document.querySelectorAll("[data-matrix]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.activeMatrixTab = btn.getAttribute("data-matrix");
      document.querySelectorAll("[data-matrix]").forEach(function (other) {
        const active = other === btn;
        other.classList.toggle("active", active);
        other.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (state.benchmarkReport) renderConfusionMatrix(state.benchmarkReport);
    });
  });

  document.querySelectorAll("[data-failures]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.activeFailuresTab = btn.getAttribute("data-failures");
      document.querySelectorAll("[data-failures]").forEach(function (other) {
        const active = other === btn;
        other.classList.toggle("active", active);
        other.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (state.benchmarkReport) renderHonestFailures(state.benchmarkReport);
    });
  });

  bindSelectorEvents();
  el.btnRun.addEventListener("click", runSelectedScenario);
  el.btnReset.addEventListener("click", resetSandbox);
  el.btnRunBenchmark.addEventListener("click", runReplayBenchmark);
  el.btnRunBenchmarkEmpty.addEventListener("click", runReplayBenchmark);
  el.btnApprove.addEventListener("click", function () { sendApproval("approve"); });
  el.btnReject.addEventListener("click", function () { sendApproval("reject"); });
  el.btnClearLog.addEventListener("click", function (evt) {
    evt.preventDefault();
    evt.stopPropagation();
    clearNode(el.eventLog);
    state.rawEventCount = 0;
    el.rawEventCount.textContent = "0 events";
  });
  el.modeSelect.addEventListener("change", function () { updateModeBadge(el.modeSelect.value); });

  Promise.all([loadScenarios(), refreshStatus()]).then(connectSSE);
})();
