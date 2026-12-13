/* live_monitor.js — start/stop controls and auto-polling for the live monitoring page */
(function () {
  "use strict";

  var startBtn     = document.getElementById("start-btn");
  var stopBtn      = document.getElementById("stop-btn");
  var ifaceSelect  = document.getElementById("iface-select");
  var msgBox       = document.getElementById("monitor-message");
  var statusBadge  = document.getElementById("monitor-status-badge");
  var statusText   = document.getElementById("monitor-status-text");
  var flowTbody    = document.getElementById("flow-tbody");
  var flowsEmpty   = document.getElementById("flows-empty");
  var flowCount    = document.getElementById("flow-count");
  var statPackets  = document.getElementById("stat-packets");
  var statFlows    = document.getElementById("stat-flows");
  var statAttacks  = document.getElementById("stat-attacks");
  var statRecent   = document.getElementById("stat-recent");

  var pollInterval = null;
  var POLL_MS      = 3000;   /* poll every 3 seconds while running */
  var MAX_ROWS     = 100;    /* keep at most this many rows in the table */

  /* ── Utility ───────────────────────────────────────────────── */
  function showMessage(text, isError) {
    if (!msgBox) return;
    msgBox.textContent = text;
    msgBox.className   = "notice " + (isError ? "notice-error" : "notice-success");
    msgBox.style.display = "";
    clearTimeout(msgBox._timer);
    msgBox._timer = setTimeout(function () { msgBox.style.display = "none"; }, 6000);
  }

  function setMonitorState(running) {
    if (startBtn) startBtn.disabled = running;
    if (stopBtn)  stopBtn.disabled  = !running;
    if (statusBadge) {
      statusBadge.className = "model-badge " + (running ? "is-ready" : "is-error");
    }
    if (statusText) {
      statusText.textContent = running ? "MONITORING ACTIVE" : "MONITOR IDLE";
    }
  }

  function setText(el, val) {
    if (el) el.textContent = (val === null || val === undefined) ? "—" : val;
  }

  /* ── Build a table row from a flow dict ─────────────────────── */
  function buildRow(f) {
    var tr = document.createElement("tr");
    if (f.predicted_label === "Attack") tr.className = "row-attack";

    var confidence = (f.confidence !== null && f.confidence !== undefined)
      ? (f.confidence * 100).toFixed(1) + "%"
      : "—";

    var predClass  = f.predicted_label === "Attack" ? "prediction-attack" : "prediction-normal";
    var proto      = (f.protocol || "").toLowerCase();

    tr.innerHTML =
      "<td>" + (f.timestamp || "").replace("T", " ").slice(0, 19) + "</td>" +
      "<td>" + (f.src_ip || "—") + ":" + (f.src_port || "—") + "</td>" +
      "<td>" + (f.dst_ip || "—") + ":" + (f.dst_port || "—") + "</td>" +
      "<td><span class='proto-pill " + proto + "'>" + (f.protocol || "—") + "</span></td>" +
      "<td>" + (f.packet_count || 0) + "</td>" +
      "<td><span class='prediction " + predClass + "'>" + f.predicted_label + "</span></td>" +
      "<td>" + confidence + "</td>" +
      "<td><button class='btn-explain'" +
        " data-flow-id='" + f.id + "'" +
        " data-src='" + (f.src_ip || "") + ":" + (f.src_port || "") + "'" +
        " data-dst='" + (f.dst_ip || "") + ":" + (f.dst_port || "") + "'" +
        " data-proto='" + (f.protocol || "") + "'" +
        " data-pkts='" + (f.packet_count || 0) + "'" +
        " data-label='" + f.predicted_label + "'" +
        " data-conf='" + (f.confidence || 0) + "'" +
        " title='Explain this flow'>🔍 Explain</button></td>";
    return tr;
  }

  /* ── Render / update the flow table ─────────────────────────── */
  function renderFlows(flows, summary, monStats) {
    /* Stats cards */
    if (monStats) {
      setText(statPackets, (monStats.packets_captured || 0).toLocaleString());
      setText(statFlows,   (monStats.flows_classified || 0).toLocaleString());
      setText(statAttacks, (monStats.attacks_detected || 0).toLocaleString());
    }
    if (summary) {
      setText(statRecent, (summary.total || 0).toLocaleString());
    }
    if (flowCount) {
      flowCount.textContent = (flows ? flows.length : 0) + " flows";
    }

    if (!flows || flows.length === 0) return;

    /* Lazily build the table structure if only the empty-state div exists */
    if (flowsEmpty) {
      flowsEmpty.style.display = "none";
    }

    if (!flowTbody) {
      /* Build table from scratch inside the .table-wrap */
      var wrap = document.getElementById("live-flow-table");
      if (!wrap) return;
      wrap.innerHTML =
        "<table>" +
        "<thead><tr>" +
        "<th>Time</th><th>Source</th><th>Destination</th>" +
        "<th>Proto</th><th>Pkts</th><th>Prediction</th><th>Confidence</th>" +
        "</tr></thead>" +
        "<tbody id='flow-tbody'></tbody></table>";
      flowTbody = document.getElementById("flow-tbody");
    }

    /* Prepend newest rows, capping the total */
    var frag = document.createDocumentFragment();
    flows.forEach(function (f) { frag.appendChild(buildRow(f)); });

    flowTbody.insertBefore(frag, flowTbody.firstChild);

    /* Trim excess rows */
    while (flowTbody.rows.length > MAX_ROWS) {
      flowTbody.deleteRow(flowTbody.rows.length - 1);
    }

    /* Attach explain listeners to any newly added buttons */
    if (window.NexusExplain) {
      window.NexusExplain.attach(flowTbody);
    }
  }

  /* ── Polling ─────────────────────────────────────────────────── */
  var lastFlowId = 0;

  function poll() {
    fetch("/api/live/flows?limit=20")
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data) return;

        /* Only add truly new rows */
        var newFlows = (data.flows || []).filter(function (f) { return f.id > lastFlowId; });
        if (newFlows.length > 0) {
          lastFlowId = newFlows[0].id;   /* newest id is first in the list */
          renderFlows(newFlows, data.summary, data.monitor_stats);
        } else {
          /* Still update stat cards even when no new flows */
          renderFlows([], data.summary, data.monitor_stats);
        }

        /* Sync running state in case the monitor died externally */
        if (typeof data.monitor_running === "boolean") {
          setMonitorState(data.monitor_running);
          if (!data.monitor_running) {
            clearInterval(pollInterval);
            pollInterval = null;
          }
        }
      })
      .catch(function () {});
  }

  function startPolling() {
    if (pollInterval) return;
    poll();   /* immediate first tick */
    pollInterval = setInterval(poll, POLL_MS);
  }

  function stopPolling() {
    if (pollInterval) {
      clearInterval(pollInterval);
      pollInterval = null;
    }
  }

  /* ── Start button ────────────────────────────────────────────── */
  if (startBtn) {
    startBtn.addEventListener("click", function () {
      var iface = ifaceSelect ? ifaceSelect.value : "";
      startBtn.disabled = true;

      var body = new URLSearchParams();
      if (iface) body.set("interface", iface);

      fetch("/live-monitoring/start", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data.ok) {
            setMonitorState(true);
            showMessage(data.message || "Monitoring started.", false);
            startPolling();
          } else {
            setMonitorState(false);
            showMessage(data.error || "Failed to start monitor.", true);
          }
        })
        .catch(function (err) {
          setMonitorState(false);
          showMessage("Request failed: " + err, true);
        });
    });
  }

  /* ── Stop button ─────────────────────────────────────────────── */
  if (stopBtn) {
    stopBtn.addEventListener("click", function () {
      stopBtn.disabled = true;

      fetch("/live-monitoring/stop", { method: "POST" })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          setMonitorState(false);
          stopPolling();
          showMessage(data.message || "Monitoring stopped.", false);
        })
        .catch(function (err) {
          showMessage("Stop request failed: " + err, true);
          stopBtn.disabled = false;
        });
    });
  }

  /* ── Auto-start polling if monitor was already running on page load ── */
  (function () {
    var badge = document.getElementById("monitor-status-badge");
    if (badge && badge.classList.contains("is-ready")) {
      startPolling();
    }
  })();
})();

/* ═══════════════════════════════════════════════════════════
   THREAT EXPLANATION MODAL
   ═══════════════════════════════════════════════════════════ */
(function () {
  "use strict";

  /* ── DOM refs ─────────────────────────────────────────── */
  var overlay        = document.getElementById("explain-modal");
  var closeBtn       = document.getElementById("modal-close");
  var headerBar      = document.getElementById("modal-header-bar");
  var riskBadge      = document.getElementById("modal-risk-badge");
  var titleEl        = document.getElementById("modal-title");
  var subtitleEl     = document.getElementById("modal-subtitle");
  var loadingEl      = document.getElementById("modal-loading");
  var errorEl        = document.getElementById("modal-error");
  var contentEl      = document.getElementById("modal-content");

  /* flow strip */
  var msSrc          = document.getElementById("ms-src");
  var msDst          = document.getElementById("ms-dst");
  var msProto        = document.getElementById("ms-proto");
  var msService      = document.getElementById("ms-service");
  var msPackets      = document.getElementById("ms-packets");
  var msDuration     = document.getElementById("ms-duration");
  var msConfidence   = document.getElementById("ms-confidence");

  /* panel lists */
  var whyList        = document.getElementById("modal-why");
  var evidenceList   = document.getElementById("modal-evidence");
  var impactList     = document.getElementById("modal-impact");
  var actionsList    = document.getElementById("modal-actions");
  var indicatorsWrap = document.getElementById("modal-indicators-wrap");
  var indicatorsTags = document.getElementById("modal-indicators");

  if (!overlay) return;   /* modal not on this page */

  /* ── Risk level → CSS class map ───────────────────────── */
  var RISK_CLASSES = {
    critical: "risk-critical",
    high:     "risk-high",
    medium:   "risk-medium",
    low:      "risk-low",
    none:     "risk-none",
  };

  /* ── Open / close helpers ─────────────────────────────── */
  function openModal() {
    overlay.style.display = "flex";
    document.body.style.overflow = "hidden";
  }

  function closeModal() {
    overlay.style.display = "none";
    document.body.style.overflow = "";
  }

  /* Close on overlay click (outside box) */
  overlay.addEventListener("click", function (e) {
    if (e.target === overlay) closeModal();
  });

  /* Close on ESC */
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeModal();
  });

  if (closeBtn) closeBtn.addEventListener("click", closeModal);

  /* ── Show states ──────────────────────────────────────── */
  function showLoading() {
    loadingEl.style.display = "flex";
    errorEl.style.display   = "none";
    contentEl.style.display = "none";
  }

  function showError(msg) {
    loadingEl.style.display = "none";
    errorEl.style.display   = "block";
    errorEl.textContent     = "Error: " + msg;
    contentEl.style.display = "none";
  }

  function showContent() {
    loadingEl.style.display = "none";
    errorEl.style.display   = "none";
    contentEl.style.display = "block";
  }

  /* ── Render explanation data into the modal ───────────── */
  function renderExplanation(data, btn) {
    /* ── Header ── */
    var riskLevel = data.risk_level || "none";
    var riskClass = RISK_CLASSES[riskLevel] || "risk-none";

    /* remove all previous risk classes */
    Object.values(RISK_CLASSES).forEach(function (c) {
      riskBadge.classList.remove(c);
    });
    riskBadge.classList.add(riskClass);
    riskBadge.textContent = data.severity_label || "Normal";

    titleEl.textContent = data.predicted === "Attack"
      ? (data.category && data.category !== "Unknown"
          ? data.category + " Attack Detected"
          : "Suspicious Traffic Detected")
      : "Normal Traffic";

    subtitleEl.textContent = data.description || "";

    /* ── Header bar accent colour ── */
    var accentMap = {
      critical: "#f87171", high: "#fb923c",
      medium: "#fbbf24",   low: "#4ade80", none: "#2dd4bf"
    };
    headerBar.style.borderBottomColor = accentMap[riskLevel] || "#252d3d";

    /* ── Flow summary strip ── */
    var fs = data.flow_summary || {};
    if (msSrc)        msSrc.textContent      = fs.src_ip    || (btn && btn.dataset.src)   || "—";
    if (msDst)        msDst.textContent      = fs.dst_ip    || (btn && btn.dataset.dst)   || "—";
    if (msProto)      msProto.textContent    = fs.protocol  || (btn && btn.dataset.proto) || "—";
    if (msService)    msService.textContent  = fs.service   || "—";
    if (msPackets)    msPackets.textContent  = fs.packets   || (btn && btn.dataset.pkts)  || "—";
    if (msDuration)   msDuration.textContent = fs.duration  || "—";
    if (msConfidence) {
      var confRaw = data.confidence_pct || (btn ? (parseFloat(btn.dataset.conf || 0) * 100).toFixed(1) + "%" : "—");
      msConfidence.textContent = confRaw;
    }

    /* ── Why flagged ── */
    fillList(whyList, data.why_flagged || [], "li");

    /* ── Evidence ── */
    fillList(evidenceList, data.evidence || [], "li");

    /* ── Impact ── */
    fillList(impactList, data.impact || [], "li");

    /* ── Actions ── */
    fillList(actionsList, data.actions || [], "li");

    /* ── Indicators (optional) ── */
    var indicators = data.indicators || [];
    if (indicators.length > 0 && indicatorsWrap && indicatorsTags) {
      indicatorsWrap.style.display = "block";
      indicatorsTags.innerHTML = "";
      indicators.forEach(function (ind) {
        var tag = document.createElement("span");
        tag.className = "modal-indicator-tag";
        tag.textContent = ind;
        indicatorsTags.appendChild(tag);
      });
    } else if (indicatorsWrap) {
      indicatorsWrap.style.display = "none";
    }

    showContent();
  }

  /* ── Utility: fill a <ul>/<ol> with text items ─────────── */
  function fillList(listEl, items, tag) {
    if (!listEl) return;
    listEl.innerHTML = "";
    if (!items || items.length === 0) {
      var empty = document.createElement(tag);
      empty.textContent = "No data available.";
      empty.style.color = "#4e5d78";
      listEl.appendChild(empty);
      return;
    }
    items.forEach(function (text) {
      var el = document.createElement(tag);
      el.textContent = String(text);
      listEl.appendChild(el);
    });
  }

  /* ── Fetch explanation from API ───────────────────────── */
  function fetchExplanation(flowId, btn) {
    openModal();
    showLoading();

    /* Populate strip immediately from button data-attributes */
    if (btn) {
      if (msSrc)      msSrc.textContent      = btn.dataset.src   || "—";
      if (msDst)      msDst.textContent      = btn.dataset.dst   || "—";
      if (msProto)    msProto.textContent    = btn.dataset.proto || "—";
      if (msPackets)  msPackets.textContent  = btn.dataset.pkts  || "—";
      if (msService)  msService.textContent  = "—";
      if (msDuration) msDuration.textContent = "—";
      if (msConfidence) {
        var conf = parseFloat(btn.dataset.conf || 0);
        msConfidence.textContent = (conf * 100).toFixed(1) + "%";
      }

      /* Set header badge immediately from prediction label */
      var label = btn.dataset.label || "Normal";
      var quickRisk = label === "Attack" ? "risk-high" : "risk-none";
      Object.values(RISK_CLASSES).forEach(function (c) { riskBadge.classList.remove(c); });
      riskBadge.classList.add(quickRisk);
      riskBadge.textContent = label;
      titleEl.textContent   = label === "Attack" ? "Analyzing threat…" : "Normal Traffic";
      subtitleEl.textContent = "Fetching detailed analysis…";
    }

    fetch("/api/live/explain/" + flowId)
      .then(function (r) {
        if (!r.ok) return r.json().then(function (e) { throw new Error(e.error || "Server error " + r.status); });
        return r.json();
      })
      .then(function (data) {
        renderExplanation(data, btn);
      })
      .catch(function (err) {
        showError(err.message || String(err));
      });
  }

  /* ── Delegate clicks on the flow table ───────────────── */
  function attachExplainListeners(root) {
    (root || document).querySelectorAll(".btn-explain").forEach(function (btn) {
      if (btn._explainBound) return;
      btn._explainBound = true;
      btn.addEventListener("click", function (e) {
        e.stopPropagation();
        var flowId = btn.dataset.flowId;
        if (!flowId) return;
        fetchExplanation(flowId, btn);
      });
    });
  }

  /* Attach to any rows already on the page */
  attachExplainListeners(document);

  /* Re-attach when live_monitor.js adds new rows dynamically.
     We expose a hook that renderFlows() will call after inserting rows. */
  window.NexusExplain = { attach: attachExplainListeners };

})();
