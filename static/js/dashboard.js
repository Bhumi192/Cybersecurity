/* dashboard.js — shared utilities for the NEXUS Security dashboard */
(function () {
  "use strict";

  /* ── Sidebar toggle ─────────────────────────────────────────── */
  const sidebar = document.getElementById("sidebar");
  const toggleBtn = document.getElementById("sidebarToggle");

  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", function () {
      const expanded = sidebar.classList.toggle("sidebar-open");
      toggleBtn.setAttribute("aria-expanded", String(expanded));
    });

    /* Close sidebar when a nav link is clicked on mobile */
    sidebar.querySelectorAll(".nav-item").forEach(function (link) {
      link.addEventListener("click", function () {
        if (window.innerWidth < 900) {
          sidebar.classList.remove("sidebar-open");
          toggleBtn.setAttribute("aria-expanded", "false");
        }
      });
    });

    /* Close sidebar on outside click */
    document.addEventListener("click", function (e) {
      if (
        window.innerWidth < 900 &&
        sidebar.classList.contains("sidebar-open") &&
        !sidebar.contains(e.target) &&
        e.target !== toggleBtn
      ) {
        sidebar.classList.remove("sidebar-open");
        toggleBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  /* ── Auto-dismiss notices after 8 s ────────────────────────── */
  document.querySelectorAll(".notice-success").forEach(function (el) {
    setTimeout(function () {
      el.style.transition = "opacity 0.5s";
      el.style.opacity = "0";
      setTimeout(function () { el.remove(); }, 500);
    }, 8000);
  });

  /* ── Confirm destructive forms ──────────────────────────────── */
  document.querySelectorAll("[data-confirm]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      if (!window.confirm(btn.dataset.confirm)) {
        e.preventDefault();
      }
    });
  });

  /* ── Relative timestamps ────────────────────────────────────── */
  function relativeTime(isoString) {
    var date = new Date(isoString.replace(" ", "T") + (isoString.includes("T") ? "" : "Z"));
    var diff = Math.floor((Date.now() - date.getTime()) / 1000);
    if (isNaN(diff)) return isoString;
    if (diff < 60) return diff + "s ago";
    if (diff < 3600) return Math.floor(diff / 60) + "m ago";
    if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
    return Math.floor(diff / 86400) + "d ago";
  }

  document.querySelectorAll(".rel-time").forEach(function (el) {
    var raw = el.dataset.ts || el.textContent;
    el.textContent = relativeTime(raw);
    el.title = raw;
  });

  /* ── API stats polling for dashboard badges ─────────────────── */
  function updateBadges() {
    fetch("/api/stats")
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data) return;
        var openAlerts = (data.alert_counts || {}).open || 0;
        document.querySelectorAll(".badge-open-alerts").forEach(function (el) {
          el.textContent = openAlerts;
          el.style.display = openAlerts > 0 ? "" : "none";
        });
      })
      .catch(function () {});
  }

  /* Poll every 30 s only on pages that have the badge */
  if (document.querySelector(".badge-open-alerts")) {
    updateBadges();
    setInterval(updateBadges, 30000);
  }

  /* ── Expose helpers globally for other scripts ──────────────── */
  window.NexusDash = {
    relativeTime: relativeTime,
  };
})();
