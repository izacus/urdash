(function () {
  "use strict";
  const Core = window.UrDashCore;
  if (!Core) return;

  const root = document.documentElement;

  function applyTheme(mode) {
    const safe = Core.normalizeTheme(mode);
    root.setAttribute("data-theme", safe);
    root.style.colorScheme = safe === "light" ? "only light" : (safe === "dark" ? "dark" : "light dark");
    const meta = document.getElementById("urdash-color-scheme");
    if (meta) {
      meta.setAttribute("content", safe === "light" ? "only light" : (safe === "dark" ? "dark" : "light dark"));
    }
    localStorage.setItem("urdash-theme", safe);
    const label = document.getElementById("theme-label");
    if (label) label.textContent = Core.formatThemeLabel(safe);
  }

  window.cycleTheme = function () {
    const cur = root.getAttribute("data-theme") || "auto";
    applyTheme(Core.nextTheme(cur));
  };

  window.toggleSidebar = function () {
    const shell = document.getElementById("app-shell");
    const btn = document.getElementById("sidebar-toggle-btn");
    if (!shell) return;
    if (window.matchMedia("(max-width: 900px)").matches) {
      const open = shell.classList.toggle("sidebar-mobile-open");
      if (btn) btn.setAttribute("aria-expanded", String(open));
    } else {
      const collapsed = shell.classList.toggle("sidebar-collapsed");
      localStorage.setItem("urdash-sidebar", collapsed ? "collapsed" : "open");
      if (btn) btn.setAttribute("aria-expanded", String(!collapsed));
    }
  };

  window.closeMobileSidebar = function () {
    const shell = document.getElementById("app-shell");
    const btn = document.getElementById("sidebar-toggle-btn");
    if (shell) shell.classList.remove("sidebar-mobile-open");
    if (btn) btn.setAttribute("aria-expanded", "false");
  };

  let toastTimer = null;
  window.showToast = function (msg) {
    const el = document.getElementById("urdash-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  };

  // Global indeterminate progress bar & double-tap submit guard
  const submitGuard = Core.createSubmitGuard();
  let progressDepth = 0;

  function startProgress() {
    progressDepth++;
    const bar = document.getElementById("urdash-progress-bar");
    if (bar) {
      bar.classList.add("active");
      bar.setAttribute("aria-hidden", "false");
    }
  }

  function stopProgress(force) {
    progressDepth = force ? 0 : Math.max(0, progressDepth - 1);
    if (progressDepth === 0) {
      const bar = document.getElementById("urdash-progress-bar");
      if (bar) {
        bar.classList.remove("active");
        bar.setAttribute("aria-hidden", "true");
      }
    }
  }

  function setButtonLoading(btn, explicitLabel) {
    if (!btn || btn.classList.contains("is-loading")) return;
    if (!btn.hasAttribute("data-orig-text")) {
      btn.setAttribute("data-orig-text", btn.textContent || "");
    }
    const label = Core.getLoadingLabel(btn.getAttribute("data-orig-text"), explicitLabel || btn.getAttribute("data-loading-text"));
    btn.classList.add("is-loading");
    btn.setAttribute("aria-busy", "true");
    btn.textContent = label;
  }

  function clearAllLoadingStates() {
    submitGuard.reset();
    stopProgress(true);
    document.querySelectorAll(".btn.is-loading").forEach((btn) => {
      btn.classList.remove("is-loading");
      btn.removeAttribute("aria-busy");
      if (btn.hasAttribute("data-orig-text")) {
        btn.textContent = btn.getAttribute("data-orig-text");
      }
      if (btn.hasAttribute("data-locked-by-submit")) {
        btn.disabled = false;
        btn.removeAttribute("data-locked-by-submit");
      }
    });
    document.querySelectorAll("[data-submit-locked]").forEach((el) => {
      el.disabled = false;
      el.removeAttribute("data-submit-locked");
    });
    document.querySelectorAll("[data-submitter-clone]").forEach((el) => el.remove());
  }

  window.addEventListener("pageshow", () => {
    clearAllLoadingStates();
  });

  // Command palette (Ctrl+K) — static nav + live fleet clients loaded from /api/search-index
  const baseCommands = [
    { label: "Dashboard", hint: "Fleet overview", url: "/" },
    { label: "Clients Hub", hint: "All backup clients", url: "/clients" },
    { label: "Add New Client", hint: "Installers & discovery", url: "/clients/add" },
    { label: "Activities & Jobs", hint: "Live & recent", url: "/activities" },
    { label: "Logs & Diagnostics", hint: "Run inspector", url: "/logs" },
    { label: "Storage Telemetry", hint: "Trends & allocation", url: "/storage" },
    { label: "Settings & Policies", hint: "Server & groups", url: "/settings" },
  ];
  let commands = baseCommands.slice();
  let clientsLoaded = false;

  async function ensureSearchClients() {
    if (clientsLoaded) return;
    clientsLoaded = true;
    try {
      const res = await fetch("/api/search-index", { headers: { "X-Requested-With": "XMLHttpRequest" } });
      if (!res.ok) return;
      const items = await res.json();
      if (Array.isArray(items) && items.length > 0) {
        commands = [
          baseCommands[0],
          baseCommands[1],
          baseCommands[2],
          ...items,
          ...baseCommands.slice(3),
        ];
        const input = document.getElementById("cmd-input");
        renderCmd(input ? input.value : "");
      }
    } catch (_) {
      // Keep base navigation commands on error
    }
  }

  let cmdMatches = commands.slice();
  let cmdIndex = 0;
  let lastFocused = null;

  function renderCmd(filter) {
    const list = document.getElementById("cmd-results");
    if (!list) return;
    cmdMatches = Core.filterCommands(commands, filter);
    if (cmdIndex >= cmdMatches.length) cmdIndex = 0;

    list.replaceChildren();
    if (cmdMatches.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.style.padding = "14px";
      empty.style.textAlign = "center";
      empty.textContent = "No matching views or clients";
      list.appendChild(empty);
      return;
    }

    cmdMatches.forEach((c, i) => {
      const a = document.createElement("a");
      a.className = "cmd-item" + (i === cmdIndex ? " selected" : "");
      a.href = c.url;
      a.setAttribute("role", "option");
      a.setAttribute("aria-selected", String(i === cmdIndex));

      const left = document.createElement("span");
      left.textContent = c.label;

      const right = document.createElement("span");
      right.className = "muted mono";
      right.style.fontSize = "11.5px";
      right.textContent = c.hint;

      a.append(left, right);
      list.appendChild(a);
    });
  }

  window.openCmd = function () {
    const bd = document.getElementById("cmd-backdrop");
    const input = document.getElementById("cmd-input");
    if (!bd || !input) return;
    lastFocused = document.activeElement;
    bd.classList.add("open");
    input.value = "";
    cmdIndex = 0;
    renderCmd("");
    ensureSearchClients();
    setTimeout(() => input.focus(), 10);
  };

  window.closeCmd = function () {
    const bd = document.getElementById("cmd-backdrop");
    if (bd) bd.classList.remove("open");
    if (lastFocused && typeof lastFocused.focus === "function") {
      lastFocused.focus();
      lastFocused = null;
    }
  };

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmd();
    } else if (e.key === "Escape") {
      closeCmd();
      closeMobileSidebar();
    }
  });

  const DISMISSED_ALERTS_KEY = "urdash-dismissed-alerts";

  function readDismissedAlerts() {
    try {
      return Core.parseDismissedAlerts(localStorage.getItem(DISMISSED_ALERTS_KEY) || "");
    } catch (_) {
      return [];
    }
  }

  function writeDismissedAlerts(list) {
    try {
      if (!list || list.length === 0) {
        localStorage.removeItem(DISMISSED_ALERTS_KEY);
      } else {
        localStorage.setItem(DISMISSED_ALERTS_KEY, JSON.stringify(list));
      }
    } catch (_) {}
  }

  function syncHealthAlerts(scope) {
    const rootEl = scope || document;
    const containers = rootEl.querySelectorAll("[data-health-alerts-container]");
    if (!containers.length) return;
    const dismissed = readDismissedAlerts();
    containers.forEach((container) => {
      const items = Array.from(container.querySelectorAll("[data-health-alert]"));
      const messages = items.map((el) => el.getAttribute("data-health-alert") || "");
      const { visible, dismissedCount } = Core.filterVisibleAlerts(messages, dismissed);
      const visibleSet = new Set(visible);
      items.forEach((el) => {
        const msg = (el.getAttribute("data-health-alert") || "").trim();
        el.style.display = visibleSet.has(msg) ? "flex" : "none";
      });
      const card = container.querySelector("[data-health-alerts-card]");
      if (card) {
        card.style.display = visible.length > 0 ? "flex" : "none";
      }
      const bar = container.querySelector("[data-dismissed-alerts-bar]");
      const countEl = container.querySelector("[data-dismissed-alerts-count]");
      if (bar && countEl) {
        if (dismissedCount > 0) {
          countEl.textContent = `${dismissedCount} dismissed server ${dismissedCount === 1 ? "alert" : "alerts"}`;
          bar.style.display = "flex";
        } else {
          bar.style.display = "none";
        }
      }
    });
  }

  function localizeDates(scope) {
    const rootEl = scope || document;
    const navLocale = (typeof navigator !== "undefined" && navigator.language) || "";
    let resolvedLocale = "";
    let timeZone = "";
    try {
      const ro = new Intl.DateTimeFormat().resolvedOptions();
      resolvedLocale = ro.locale || "";
      timeZone = ro.timeZone || "";
    } catch (_) {}
    const displayLocale = Core.resolveDisplayLocale(navLocale, resolvedLocale, timeZone);
    rootEl.querySelectorAll("[data-ts]").forEach((el) => {
      const raw = el.getAttribute("data-ts");
      if (!raw) return;
      const formatted = Core.formatLocaleDateTime(raw, displayLocale);
      if (formatted && formatted !== raw) {
        el.textContent = formatted;
      }
    });
  }

  let logFetchController = null;
  let logFetchSeq = 0;

  async function loadLogInspector(logId, level) {
    const paths = Core.buildLogInspectorPaths(logId, level);
    const target = document.getElementById("log-inspector");
    if (!paths || !target) return;

    if (logFetchController) logFetchController.abort();
    logFetchController = typeof AbortController !== "undefined" ? new AbortController() : null;
    const seq = ++logFetchSeq;

    target.classList.add("is-busy");
    target.setAttribute("aria-busy", "true");
    startProgress();

    try {
      const fetchOpts = { headers: { "X-Requested-With": "XMLHttpRequest" } };
      if (logFetchController) fetchOpts.signal = logFetchController.signal;
      const res = await fetch(paths.apiUrl, fetchOpts);
      if (seq !== logFetchSeq) return;
      if (!res.ok) {
        showToast("Failed to load log details");
        return;
      }
      const html = await res.text();
      if (seq !== logFetchSeq) return;
      const doc = new DOMParser().parseFromString(html, "text/html");
      const fresh = doc.getElementById("log-inspector");
      if (!fresh) return;
      target.replaceWith(fresh);
      localizeDates(fresh);

      document.querySelectorAll("tr[data-log-row]").forEach((tr) => {
        const rowId = tr.getAttribute("data-log-row") || "";
        const isSel = rowId === String(logId);
        tr.classList.toggle("row-selected", isSel);
        const btn = tr.querySelector("a[data-log-row-btn]");
        const rowPaths = Core.buildLogInspectorPaths(rowId, paths.level);
        if (btn && rowPaths) {
          btn.classList.toggle("btn-primary", isSel);
          btn.textContent = isSel ? "Viewing" : "Inspect";
          btn.setAttribute("href", rowPaths.pageUrl);
        }
      });

      if (window.history && window.history.replaceState) {
        const curPage = new URLSearchParams(window.location.search).get("page");
        const nextUrl = curPage && /^\d+$/.test(curPage) ? `${paths.pageUrl}&page=${curPage}` : paths.pageUrl;
        window.history.replaceState(null, "", nextUrl);
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      window.location.href = paths.pageUrl;
    } finally {
      if (seq === logFetchSeq) {
        const cur = document.getElementById("log-inspector");
        if (cur) {
          cur.classList.remove("is-busy");
          cur.removeAttribute("aria-busy");
        }
      }
      stopProgress();
    }
  }

  // Confirmation dialog + double-submit guard + loading feedback for ALL forms
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;

    const msg = form.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
      return;
    }

    const formKey = "form:" + (form.id || form.getAttribute("action") || "unnamed");
    if (!submitGuard.tryBegin(formKey)) {
      e.preventDefault();
      return;
    }

    const submitter = e.submitter || form.querySelector('button[type="submit"], button:not([type]), input[type="submit"]');
    if (submitter && submitter.name) {
      // Preserve clicked submit button's name/value (e.g. backup_type=incr_file) before disabling
      const hidden = document.createElement("input");
      hidden.type = "hidden";
      hidden.name = submitter.name;
      hidden.value = submitter.value || "";
      hidden.setAttribute("data-submitter-clone", "true");
      form.appendChild(hidden);
    }

    startProgress();
    if (submitter) {
      setButtonLoading(submitter);
    }

    // Lock all submit buttons bound to this form (both inside and external via form="id")
    const formButtons = Array.from(form.querySelectorAll('button[type="submit"], button:not([type]), input[type="submit"]'));
    if (form.id) {
      document.querySelectorAll(`button[form="${CSS.escape(form.id)}"]`).forEach((b) => {
        if (!formButtons.includes(b)) formButtons.push(b);
      });
    }
    setTimeout(() => {
      formButtons.forEach((b) => {
        if (!b.disabled) {
          b.disabled = true;
          b.setAttribute("data-locked-by-submit", "true");
        }
      });
    }, 0);
  });

  document.addEventListener("click", (e) => {
    const confirmBtn = e.target.closest("button[data-confirm]");
    if (confirmBtn && !confirmBtn.disabled) {
      const msg = confirmBtn.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        e.preventDefault();
        e.stopImmediatePropagation();
        return;
      }
    }

    const resetAllBtn = e.target.closest("[data-reset-all-overrides]");
    if (resetAllBtn && !resetAllBtn.disabled) {
      const targetId = resetAllBtn.getAttribute("data-reset-all-overrides");
      const container = targetId ? document.getElementById(targetId) : document;
      if (container) {
        let count = 0;
        container.querySelectorAll('.setting-row[data-overridden="true"]').forEach((row) => {
          const toggle = row.querySelector("[data-override-toggle]");
          if (toggle) {
            toggle.click();
            count++;
          }
        });
        showToast(count > 0 ? `Reset ${count} override(s) — click Save to apply` : "All fields are already inherited");
      }
      return;
    }

    const copyEl = e.target.closest("[data-copy]");
    if (copyEl) {
      const text = copyEl.getAttribute("data-copy") || "";
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(
          () => showToast("Copied to clipboard"),
          () => showToast("Could not copy to clipboard")
        );
      } else {
        try {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          const ok = document.execCommand("copy");
          document.body.removeChild(ta);
          showToast(ok ? "Copied to clipboard" : "Could not copy to clipboard");
        } catch (_) {
          showToast("Could not copy to clipboard");
        }
      }
      return;
    }

    const dismissAlertBtn = e.target.closest("[data-dismiss-health-alert]");
    if (dismissAlertBtn) {
      const msg = dismissAlertBtn.getAttribute("data-dismiss-health-alert") || "";
      const next = Core.dismissAlert(readDismissedAlerts(), msg);
      writeDismissedAlerts(next);
      syncHealthAlerts(document);
      showToast("Server alert dismissed");
      return;
    }

    const restoreAlertsBtn = e.target.closest("[data-restore-health-alerts]");
    if (restoreAlertsBtn) {
      writeDismissedAlerts([]);
      syncHealthAlerts(document);
      return;
    }

    const toastEl = e.target.closest("[data-toast]");
    if (toastEl && !toastEl.disabled) {
      showToast(toastEl.getAttribute("data-toast") || "");
      return;
    }

    const overrideBtn = e.target.closest("[data-override-toggle]");
    if (overrideBtn) {
      const row = overrideBtn.closest(".setting-row");
      if (!row) return;
      const cur = row.getAttribute("data-overridden") === "true";
      const scopeName = row.getAttribute("data-scope-name") || "this scope";
      const inheritedLabel = row.getAttribute("data-inherited-label") || "Inherited from Server";
      const inheritedValue = row.getAttribute("data-inherited-value") || "";
      const next = Core.computeOverrideToggle(cur, scopeName, inheritedLabel, inheritedValue);

      row.setAttribute("data-overridden", String(next.overridden));
      row.setAttribute("data-dirty", "true");
      overrideBtn.textContent = next.buttonText;
      overrideBtn.setAttribute("aria-pressed", String(next.overridden));

      const badge = row.querySelector("[data-override-badge]");
      if (badge) {
        badge.textContent = next.badgeText;
        badge.className = `badge badge-${next.badgeKind}`;
      }

      const useInput = row.querySelector("[data-use-input]");
      if (useInput) {
        // UrBackup server_settings.h: 2 = c_use_value (override), 1 = c_use_group (inherited/reset)
        useInput.disabled = false;
        useInput.value = next.overridden ? "2" : "1";
      }

      const boolFallback = row.querySelector("[data-bool-fallback]");
      if (boolFallback) {
        boolFallback.disabled = next.disabled;
      }

      const control = row.querySelector('input:not([type="hidden"]), textarea, select');
      if (control) {
        control.disabled = next.disabled;
        if (next.restoreValue !== null) {
          if (control.type === "checkbox") {
            control.checked = next.restoreValue === "true" || next.restoreValue === "1";
          } else {
            control.value = next.restoreValue;
          }
        } else if (!next.disabled && !control.hasAttribute("data-dir-list-source")) {
          control.focus();
        }
        if (control.hasAttribute("data-dir-list-source") && control.id) {
          window.urdashRenderDirEditor && window.urdashRenderDirEditor(control.id);
        }
      }
      showToast(next.overridden ? `Unlocked override on ${scopeName}` : `Reset to ${inheritedLabel}`);
      return;
    }

    const levelBtn = e.target.closest("a[data-log-level]");
    if (levelBtn && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      loadLogInspector(levelBtn.getAttribute("data-log-id"), levelBtn.getAttribute("data-log-level"));
      return;
    }

    const logRowBtn = e.target.closest("a[data-log-row-btn]");
    if (logRowBtn && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      const curLevel = document.getElementById("log-inspector")?.getAttribute("data-active-level") || "all";
      loadLogInspector(logRowBtn.getAttribute("data-log-row-btn"), curLevel);
      return;
    }

    const logRow = e.target.closest("tr[data-log-row]");
    if (logRow) {
      const hasInteractive = Boolean(e.target.closest("a, button, input, select, label"));
      const sel = window.getSelection ? window.getSelection().toString() : "";
      if (!hasInteractive && !sel) {
        const curLevel = document.getElementById("log-inspector")?.getAttribute("data-active-level") || "all";
        loadLogInspector(logRow.getAttribute("data-log-row"), curLevel);
      }
      return;
    }

    const navLink = e.target.closest("a[href]");
    if (navLink && !navLink.hasAttribute("data-log-level") && !navLink.hasAttribute("data-log-row-btn")) {
      const href = navLink.getAttribute("href") || "";
      const decision = Core.shouldInterceptNavLink({
        href,
        modifiedClick: e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || e.button !== 0,
        newTab: navLink.getAttribute("target") === "_blank",
        isHashOnly: href.startsWith("#"),
        hasDownloadAttr: navLink.hasAttribute("download"),
      });
      if (decision.isDownload) {
        const dlKey = "dl:" + href;
        if (!submitGuard.tryBegin(dlKey)) {
          e.preventDefault();
          return;
        }
        startProgress();
        if (navLink.classList.contains("btn")) {
          setButtonLoading(navLink, "Preparing…");
        }
        showToast("Preparing download…");
        setTimeout(() => {
          submitGuard.finish(dlKey);
          stopProgress();
          if (navLink.classList.contains("is-loading")) {
            navLink.classList.remove("is-loading");
            navLink.removeAttribute("aria-busy");
            if (navLink.hasAttribute("data-orig-text")) {
              navLink.textContent = navLink.getAttribute("data-orig-text");
            }
          }
        }, 3000);
        return;
      }
      if (decision.startProgress) {
        startProgress();
      }
      return;
    }

    const row = e.target.closest("tr[data-href]");
    if (row) {
      const href = row.getAttribute("data-href") || "";
      const ok = Core.shouldNavigateRowClick({
        hasInteractiveAncestor: Boolean(e.target.closest("a, button, input, select, label")),
        selectedText: window.getSelection ? window.getSelection().toString() : "",
        href,
      });
      if (ok) {
        if (e.ctrlKey || e.metaKey) {
          window.open(href, "_blank", "noopener");
        } else if (submitGuard.tryBegin("nav:" + href)) {
          startProgress();
          window.location.href = href;
        }
      }
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    applyTheme(localStorage.getItem("urdash-theme") || "auto");
    localizeDates(document);
    syncHealthAlerts(document);

    if (localStorage.getItem("urdash-sidebar") === "collapsed") {
      const shell = document.getElementById("app-shell");
      if (shell) shell.classList.add("sidebar-collapsed");
    }

    const input = document.getElementById("cmd-input");
    if (input) {
      input.addEventListener("input", () => {
        cmdIndex = 0;
        renderCmd(input.value);
      });
      input.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          cmdIndex = Core.stepCommandIndex(cmdIndex, 1, cmdMatches.length);
          renderCmd(input.value);
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          cmdIndex = Core.stepCommandIndex(cmdIndex, -1, cmdMatches.length);
          renderCmd(input.value);
        } else if (e.key === "Enter") {
          e.preventDefault();
          const chosen = cmdMatches[cmdIndex];
          if (chosen && Core.isSafeInternalUrl(chosen.url)) {
            window.location.href = chosen.url;
          }
        }
      });
    }

    document.querySelectorAll("[data-filter-table]").forEach((el) => {
      el.addEventListener("input", () => {
        const ids = (el.getAttribute("data-filter-table") || "").split(",").map((s) => s.trim());
        ids.forEach((id) => {
          const table = document.getElementById(id);
          if (!table) return;
          const tbody = table.querySelector("tbody");
          if (!tbody) return;
          const rows = Array.from(
            tbody.querySelectorAll("tr:not(.filter-empty-row):not(.table-group-row)")
          );
          const matches = Core.matchTableRows(
            rows.map((r) => `${r.textContent || ""} ${r.getAttribute("data-group-name") || ""}`),
            el.value
          );
          let visible = 0;
          const visibleGroups = new Set();
          rows.forEach((row, idx) => {
            row.style.display = matches[idx] ? "" : "none";
            if (matches[idx]) {
              visible++;
              const grp = row.getAttribute("data-group-name");
              if (grp) visibleGroups.add(grp);
            }
          });
          tbody.querySelectorAll("tr.table-group-row").forEach((gr) => {
            const grpName = gr.getAttribute("data-group-section") || "";
            gr.style.display = visibleGroups.has(grpName) ? "" : "none";
          });
          let emptyRow = tbody.querySelector(".filter-empty-row");
          if (visible === 0 && rows.length > 0) {
            if (!emptyRow) {
              emptyRow = document.createElement("tr");
              emptyRow.className = "filter-empty-row";
              const td = document.createElement("td");
              td.colSpan = 20;
              td.className = "muted";
              td.style.textAlign = "center";
              td.style.padding = "18px";
              td.textContent = "No matching records found.";
              emptyRow.appendChild(td);
              tbody.appendChild(emptyRow);
            }
            emptyRow.style.display = "";
          } else if (emptyRow) {
            emptyRow.style.display = "none";
          }
        });
      });
    });

    document.querySelectorAll("[data-filter-settings]").forEach((el) => {
      el.addEventListener("input", () => {
        const container = document.getElementById(el.getAttribute("data-filter-settings") || "");
        if (!container) return;
        const rows = Array.from(container.querySelectorAll(".setting-row"));
        const matches = Core.matchTableRows(rows.map((r) => r.textContent || ""), el.value);
        let visible = 0;
        rows.forEach((row, idx) => {
          row.style.display = matches[idx] ? "" : "none";
          if (matches[idx]) visible++;
        });
        container.querySelectorAll(".setting-section").forEach((sec) => {
          const anyVisible = Array.from(sec.querySelectorAll(".setting-row")).some(
            (r) => r.style.display !== "none"
          );
          sec.style.display = anyVisible ? "" : "none";
        });
        const empty = container.querySelector(".settings-empty");
        if (empty) empty.style.display = visible === 0 ? "block" : "none";
      });
    });

    document.querySelectorAll("[data-filter-list]").forEach((el) => {
      el.addEventListener("input", () => {
        const container = document.getElementById(el.getAttribute("data-filter-list") || "");
        if (!container) return;
        const items = Array.from(container.querySelectorAll(".scope-list-item"));
        const matches = Core.matchTableRows(items.map((i) => i.textContent || ""), el.value);
        let visible = 0;
        items.forEach((item, idx) => {
          item.style.display = matches[idx] ? "" : "none";
          if (matches[idx]) visible++;
        });
        const empty = container.querySelector(".list-empty");
        if (empty) empty.style.display = visible === 0 ? "block" : "none";
      });
    });

    document.querySelectorAll("[data-snapshot-switcher]").forEach((sel) => {
      sel.addEventListener("change", () => {
        const cid = sel.getAttribute("data-client-id");
        const path = sel.getAttribute("data-current-path") || "";
        const url = Core.buildSnapshotSwitchUrl(cid, sel.value, path);
        if (url && Core.isSafeInternalUrl(url) && submitGuard.tryBegin("snap:" + url)) {
          sel.disabled = true;
          sel.setAttribute("data-submit-locked", "true");
          startProgress();
          showToast("Loading snapshot…");
          window.location.href = url;
        }
      });
    });

    // Multi-select clients bulk backup toolbar on /clients
    const selectAllClients = document.getElementById("select-all-clients");
    const bulkCountEl = document.getElementById("bulk-selected-count");
    if (selectAllClients && bulkCountEl) {
      const updateBulkToolbar = () => {
        const allBoxes = Array.from(document.querySelectorAll("[data-client-checkbox]"));
        const visibleBoxes = allBoxes.filter((cb) => {
          const tr = cb.closest("tr");
          return !tr || tr.style.display !== "none";
        });
        const checkedCount = allBoxes.filter((cb) => cb.checked).length;
        const visibleChecked = visibleBoxes.filter((cb) => cb.checked).length;
        const summary = Core.summarizeBulkSelection(checkedCount, visibleBoxes.length);

        bulkCountEl.textContent = summary.label;
        bulkCountEl.className = summary.hasSelection ? "badge badge-accent mono" : "badge badge-neutral mono";
        selectAllClients.checked = visibleBoxes.length > 0 && visibleChecked === visibleBoxes.length;
        selectAllClients.indeterminate = visibleChecked > 0 && visibleChecked < visibleBoxes.length;

        document.querySelectorAll("[data-bulk-action]").forEach((btn) => {
          btn.disabled = !summary.hasSelection;
        });
      };

      selectAllClients.addEventListener("change", () => {
        const checked = selectAllClients.checked;
        document.querySelectorAll("[data-client-checkbox]").forEach((cb) => {
          const tr = cb.closest("tr");
          if (!tr || tr.style.display !== "none") {
            cb.checked = checked;
          }
        });
        updateBulkToolbar();
      });

      document.querySelectorAll("[data-client-checkbox]").forEach((cb) => {
        cb.addEventListener("change", updateBulkToolbar);
      });

      const filterInput = document.querySelector('[data-filter-table="clients-table"]');
      if (filterInput) {
        filterInput.addEventListener("input", updateBulkToolbar);
      }

      updateBulkToolbar();
    }

    // Adaptive live auto-refresh polling for Dashboard & Activities
    // (1s while any active job is running, 3s when idle; pauses in background tabs)
    const liveRegion = document.querySelector("[data-live-poll]");
    if (liveRegion && liveRegion.id) {
      const pollUrl = liveRegion.getAttribute("data-live-poll") || "";
      const idleIntervalRaw = liveRegion.getAttribute("data-live-interval");
      const regionId = liveRegion.id;
      let inFlight = false;
      let pollTimer = null;

      if (Core.isSafeInternalUrl(pollUrl)) {
        const nextDelay = () => {
          const el = document.getElementById(regionId);
          const hasActive = el ? el.getAttribute("data-live-active") === "true" : false;
          return Core.computePollDelayMs(hasActive, idleIntervalRaw);
        };

        const scheduleNext = () => {
          clearTimeout(pollTimer);
          pollTimer = setTimeout(tick, nextDelay());
        };

        const tick = async () => {
          const modalOpen = Boolean(document.getElementById("cmd-backdrop")?.classList.contains("open"));
          const currentEl = document.getElementById(regionId);
          const focusInside = Boolean(currentEl && document.activeElement && currentEl.contains(document.activeElement));
          if (inFlight || focusInside || !Core.shouldPollNow(document.visibilityState, modalOpen)) {
            scheduleNext();
            return;
          }
          inFlight = true;
          try {
            const res = await fetch(pollUrl, {
              headers: { "X-Requested-With": "XMLHttpRequest" },
              cache: "no-store",
            });
            if (res.redirected && res.url.includes("/login")) {
              window.location.href = "/login";
              return;
            }
            if (!res.ok) return;
            const html = await res.text();
            const doc = new DOMParser().parseFromString(html, "text/html");
            const fresh = doc.getElementById(regionId);
            const current = document.getElementById(regionId);
            if (fresh && current) {
              syncHealthAlerts(fresh);
              current.replaceWith(fresh);
              localizeDates(fresh);
              // Re-apply any active table search filters after live swap
              document.querySelectorAll("[data-filter-table]").forEach((inp) => {
                if (inp.value) inp.dispatchEvent(new Event("input"));
              });
            }
          } catch (_) {
            // Silently skip transient network blips; next interval retries
          } finally {
            inFlight = false;
            scheduleNext();
          }
        };

        scheduleNext();
        document.addEventListener("visibilitychange", () => {
          if (document.visibilityState === "visible") {
            clearTimeout(pollTimer);
            tick();
          }
        });
      }
    }

    // Activity Detail: wire up Changed Files filter pills + search, and async diff loader
    function wireActivityDiffPanel(panel) {
      if (!panel) return;
      const table = panel.querySelector("#activity-diff-table");
      if (!table) return;
      const tbody = table.querySelector("tbody");
      if (!tbody) return;
      const searchInput = panel.querySelector("[data-diff-search]");
      const filterBtns = Array.from(panel.querySelectorAll("[data-diff-filter]"));
      let activeKind = "all";

      const applyDiffFilter = () => {
        const query = (searchInput ? searchInput.value : "").trim().toLowerCase();
        const rows = Array.from(tbody.querySelectorAll("tr.diff-row"));
        let visible = 0;
        rows.forEach((row) => {
          const kind = row.getAttribute("data-diff-kind") || "";
          const kindOk = activeKind === "all" || kind === activeKind;
          const textOk = !query || (row.textContent || "").toLowerCase().includes(query);
          const show = kindOk && textOk;
          row.style.display = show ? "" : "none";
          if (show) visible++;
        });
        let emptyRow = tbody.querySelector(".diff-empty-row");
        if (visible === 0 && rows.length > 0) {
          if (!emptyRow) {
            emptyRow = document.createElement("tr");
            emptyRow.className = "diff-empty-row";
            const td = document.createElement("td");
            td.colSpan = 5;
            td.className = "muted";
            td.style.textAlign = "center";
            td.style.padding = "18px";
            td.textContent = "No changed files match the current filter.";
            emptyRow.appendChild(td);
            tbody.appendChild(emptyRow);
          }
          emptyRow.style.display = "";
        } else if (emptyRow) {
          emptyRow.style.display = "none";
        }
      };

      filterBtns.forEach((btn) => {
        btn.addEventListener("click", () => {
          activeKind = btn.getAttribute("data-diff-filter") || "all";
          filterBtns.forEach((b) => b.classList.toggle("btn-primary", b === btn));
          applyDiffFilter();
        });
      });

      if (searchInput) {
        searchInput.addEventListener("input", applyDiffFilter);
      }
    }

    function fetchActivityDiff(url) {
      if (!url || !Core.isSafeInternalUrl(url)) return;
      startProgress();
      fetch(url, {
        headers: { "X-Requested-With": "XMLHttpRequest" },
        cache: "no-store",
      })
        .then((res) => {
          if (res.status === 401 || (res.redirected && res.url.includes("/login"))) {
            window.location.href = "/login";
            return null;
          }
          if (!res.ok) throw new Error("Diff fetch failed");
          return res.text();
        })
        .then((html) => {
          if (!html) return;
          const doc = new DOMParser().parseFromString(html, "text/html");
          const fresh = doc.getElementById("activity-diff-panel");
          const cur = document.getElementById("activity-diff-panel");
          if (fresh && cur) {
            cur.replaceWith(fresh);
            localizeDates(fresh);
            wireActivityDiffPanel(fresh);
          }
        })
        .catch(() => {
          const cur = document.getElementById("activity-diff-panel");
          if (cur) {
            cur.classList.remove("is-busy");
            cur.removeAttribute("aria-busy");
            const body = cur.querySelector(".card-pad");
            if (body) {
              body.textContent = "Could not load changed files from UrBackup Server.";
            }
          }
        })
        .finally(() => {
          stopProgress();
        });
    }

    const diffPanel = document.getElementById("activity-diff-panel");
    if (diffPanel) {
      wireActivityDiffPanel(diffPanel);
      const diffUrl = diffPanel.getAttribute("data-activity-diff-url");
      if (diffUrl) {
        fetchActivityDiff(diffUrl);
      }
    }

    document.addEventListener("click", (e) => {
      const deepBtn = e.target.closest("[data-activity-diff-deep]");
      if (!deepBtn || deepBtn.disabled) return;
      const url = deepBtn.getAttribute("data-activity-diff-deep");
      const panel = document.getElementById("activity-diff-panel");
      if (panel && url && Core.isSafeInternalUrl(url)) {
        deepBtn.disabled = true;
        setButtonLoading(deepBtn, "Scanning deeper…");
        panel.classList.add("is-busy");
        panel.setAttribute("aria-busy", "true");
        fetchActivityDiff(url);
      }
    });
    // Structured Path / Name / Optional editor for `default_dirs`
    function renderDirEditor(sourceId) {
      const textarea = document.getElementById(sourceId);
      const host = document.querySelector(`[data-dir-editor-for="${sourceId}"]`);
      if (!textarea || !host) return;
      const disabled = textarea.disabled;
      const entries = Core.parseDefaultDirs(textarea.value);
      textarea.hidden = true;

      const syncToTextarea = (rowsData) => {
        textarea.value = Core.serializeDefaultDirs(rowsData);
        markSettingRowDirty(textarea);
      };

      const draw = (rowsData) => {
        host.textContent = "";
        const head = document.createElement("div");
        head.className = "dir-editor-head";
        head.innerHTML = "<span>Name</span><span>Path</span><span>Optional</span><span></span>";
        host.appendChild(head);

        if (rowsData.length === 0) {
          const empty = document.createElement("div");
          empty.className = "muted";
          empty.style.fontSize = "12.5px";
          empty.style.padding = "6px 2px";
          empty.textContent = "No directories configured.";
          host.appendChild(empty);
        }

        rowsData.forEach((entry, idx) => {
          const r = document.createElement("div");
          r.className = "dir-editor-row";

          const nameIn = document.createElement("input");
          nameIn.type = "text";
          nameIn.className = "input";
          nameIn.placeholder = "Display name (optional)";
          nameIn.value = entry.name;
          nameIn.disabled = disabled;
          nameIn.setAttribute("aria-label", "Backup directory name");
          nameIn.addEventListener("input", () => {
            entry.name = nameIn.value;
            syncToTextarea(rowsData);
          });

          const pathIn = document.createElement("input");
          pathIn.type = "text";
          pathIn.className = "input mono";
          pathIn.placeholder = "/etc or C:\\Users";
          pathIn.value = entry.path;
          pathIn.disabled = disabled;
          pathIn.setAttribute("aria-label", "Backup directory path");
          pathIn.addEventListener("input", () => {
            entry.path = pathIn.value;
            syncToTextarea(rowsData);
          });

          const optLabel = document.createElement("label");
          optLabel.className = "dir-editor-opt";
          const optCb = document.createElement("input");
          optCb.type = "checkbox";
          optCb.checked = Boolean(entry.optional);
          optCb.disabled = disabled;
          optCb.addEventListener("change", () => {
            entry.optional = optCb.checked;
            syncToTextarea(rowsData);
          });
          optLabel.appendChild(optCb);
          const optTxt = document.createElement("span");
          optTxt.textContent = "Optional";
          optLabel.appendChild(optTxt);
          if (entry.extraFlags && entry.extraFlags.length > 0) {
            const flagBadge = document.createElement("span");
            flagBadge.className = "badge badge-neutral";
            flagBadge.title = "Additional UrBackup flags preserved on save";
            flagBadge.textContent = entry.extraFlags.join(",");
            optLabel.appendChild(flagBadge);
          }

          const rmBtn = document.createElement("button");
          rmBtn.type = "button";
          rmBtn.className = "btn btn-sm btn-danger";
          rmBtn.textContent = "×";
          rmBtn.title = "Remove directory";
          rmBtn.setAttribute("aria-label", `Remove directory ${entry.path || idx + 1}`);
          rmBtn.disabled = disabled;
          rmBtn.addEventListener("click", () => {
            rowsData.splice(idx, 1);
            syncToTextarea(rowsData);
            draw(rowsData);
          });

          r.appendChild(nameIn);
          r.appendChild(pathIn);
          r.appendChild(optLabel);
          r.appendChild(rmBtn);
          host.appendChild(r);
        });

        const addBtn = document.createElement("button");
        addBtn.type = "button";
        addBtn.className = "btn btn-sm";
        addBtn.style.marginTop = "6px";
        addBtn.textContent = "+ Add directory";
        addBtn.disabled = disabled;
        addBtn.addEventListener("click", () => {
          rowsData.push({ path: "", name: "", optional: false, extraFlags: [] });
          draw(rowsData);
          const pathInputs = host.querySelectorAll('.dir-editor-row input.mono');
          if (pathInputs.length > 0) pathInputs[pathInputs.length - 1].focus();
        });
        host.appendChild(addBtn);
      };

      draw(entries);
    }
    window.urdashRenderDirEditor = renderDirEditor;

    document.querySelectorAll("[data-dir-editor-for]").forEach((el) => {
      renderDirEditor(el.getAttribute("data-dir-editor-for"));
    });

    // Track dirty state on settings rows so only modified/toggled fields are submitted
    function markSettingRowDirty(el) {
      const row = el && el.closest ? el.closest(".setting-row") : null;
      if (!row) return;
      row.setAttribute("data-dirty", "true");
      const useInput = row.querySelector("[data-use-input]");
      if (useInput) {
        useInput.disabled = false;
      }
    }
    document.addEventListener("input", (e) => markSettingRowDirty(e.target));
    document.addEventListener("change", (e) => markSettingRowDirty(e.target));
    document.addEventListener("submit", (e) => {
      const form = e.target;
      if (!form || !form.matches || !form.matches("form[data-settings-dirty-form]")) return;
      // Never submit the helper inputs inside .dir-editor (canonical value lives in textarea)
      form.querySelectorAll(".dir-editor input, .dir-editor button").forEach((ctrl) => {
        ctrl.disabled = true;
      });
      form.querySelectorAll('.setting-row:not([data-dirty="true"])').forEach((row) => {
        row.querySelectorAll("input, textarea, select").forEach((ctrl) => {
          ctrl.disabled = true;
        });
      });
    }, true);
  });
})();
