(function () {
  const validThemes = ["auto", "dark", "light"];
  const root = document.documentElement;

  function applyTheme(mode) {
    const safe = validThemes.includes(mode) ? mode : "auto";
    root.setAttribute("data-theme", safe);
    localStorage.setItem("urui-theme", safe);
    const label = document.getElementById("theme-label");
    if (label) label.textContent = safe[0].toUpperCase() + safe.slice(1);
  }

  window.cycleTheme = function () {
    const cur = root.getAttribute("data-theme") || "auto";
    const next = validThemes[(validThemes.indexOf(cur) + 1) % validThemes.length];
    applyTheme(next);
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
      localStorage.setItem("urui-sidebar", collapsed ? "collapsed" : "open");
      if (btn) btn.setAttribute("aria-expanded", String(!collapsed));
    }
  };

  window.closeMobileSidebar = function () {
    const shell = document.getElementById("app-shell");
    const btn = document.getElementById("sidebar-toggle-btn");
    if (shell) shell.classList.remove("sidebar-mobile-open");
    if (btn) btn.setAttribute("aria-expanded", "false");
  };

  // Safe Toast helper
  let toastTimer = null;
  window.showToast = function (msg) {
    const el = document.getElementById("urui-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  };

  // Command palette (Ctrl+K) — zero innerHTML, full keyboard navigation
  const commands = [
    { label: "Dashboard", hint: "Fleet overview", url: "/" },
    { label: "Clients Hub", hint: "All backup clients", url: "/clients" },
    { label: "Add New Client", hint: "Installers & discovery", url: "/clients/add" },
    { label: "Client: Charon", hint: "Windows", url: "/clients/1" },
    { label: "Client: DietPi", hint: "Linux servers", url: "/clients/3" },
    { label: "Client: Naiad", hint: "Linux servers", url: "/clients/4" },
    { label: "Client: Tartarus", hint: "Windows · Offline", url: "/clients/2" },
    { label: "Activities & Jobs", hint: "Live & recent", url: "/activities" },
    { label: "Logs & Diagnostics", hint: "Run inspector", url: "/logs" },
    { label: "Storage Telemetry", hint: "Trends & allocation", url: "/storage" },
    { label: "Settings & Policies", hint: "Server & groups", url: "/settings" },
  ];

  let cmdMatches = commands.slice();
  let cmdIndex = 0;
  let lastFocused = null;

  function renderCmd(filter) {
    const list = document.getElementById("cmd-results");
    if (!list) return;
    const q = (filter || "").trim().toLowerCase();
    cmdMatches = commands.filter(
      (c) => !q || c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
    );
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
      if (!c.url.startsWith("/")) return;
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

  async function loadLogInspector(logId, level) {
    if (!logId) return;
    const target = document.getElementById("log-inspector");
    if (!target) return;
    const safeLevel = level || "all";
    const url = `/logs/inspector?log=${encodeURIComponent(logId)}&level=${encodeURIComponent(safeLevel)}`;
    try {
      const res = await fetch(url, { headers: { "X-Requested-With": "XMLHttpRequest" } });
      if (!res.ok) return;
      const html = await res.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const fresh = doc.getElementById("log-inspector");
      if (!fresh) return;
      target.replaceWith(fresh);

      // Update selected row highlight and Inspect/Viewing button states
      document.querySelectorAll("tr[data-log-row]").forEach((tr) => {
        const isSel = tr.getAttribute("data-log-row") === String(logId);
        tr.classList.toggle("row-selected", isSel);
        const btn = tr.querySelector("a[data-log-row-btn]");
        if (btn) {
          btn.classList.toggle("btn-primary", isSel);
          btn.textContent = isSel ? "Viewing" : "Inspect";
          btn.setAttribute("href", `/logs?log=${encodeURIComponent(tr.getAttribute("data-log-row") || "")}&level=${encodeURIComponent(safeLevel)}`);
        }
      });

      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", `/logs?log=${encodeURIComponent(logId)}&level=${encodeURIComponent(safeLevel)}`);
      }
    } catch (_) {
      window.location.href = `/logs?log=${encodeURIComponent(logId)}&level=${encodeURIComponent(safeLevel)}`;
    }
  }

  // Delegated click handler for safe [data-toast] and [data-copy]
  document.addEventListener("click", (e) => {
    const copyEl = e.target.closest("[data-copy]");
    if (copyEl) {
      const text = copyEl.getAttribute("data-copy") || "";
      if (navigator.clipboard) {
        navigator.clipboard.writeText(text).catch(() => {});
      }
      showToast("Copied to clipboard");
      return;
    }
    const toastEl = e.target.closest("[data-toast]");
    if (toastEl && !toastEl.disabled) {
      showToast(toastEl.getAttribute("data-toast") || "");
      return;
    }

    // In-place Log Inspector swap on /logs (row click, Inspect button, or severity filter)
    const levelBtn = e.target.closest("a[data-log-level]");
    if (levelBtn && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      const logId = levelBtn.getAttribute("data-log-id");
      const level = levelBtn.getAttribute("data-log-level") || "all";
      loadLogInspector(logId, level);
      return;
    }

    const logRowBtn = e.target.closest("a[data-log-row-btn]");
    if (logRowBtn && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      const logId = logRowBtn.getAttribute("data-log-row-btn");
      const curLevel = document.getElementById("log-inspector")?.getAttribute("data-active-level") || "all";
      loadLogInspector(logId, curLevel);
      return;
    }

    const logRow = e.target.closest("tr[data-log-row]");
    if (logRow && !e.target.closest("a, button, input, select, label")) {
      if (window.getSelection && window.getSelection().toString()) return;
      const logId = logRow.getAttribute("data-log-row");
      const curLevel = document.getElementById("log-inspector")?.getAttribute("data-active-level") || "all";
      loadLogInspector(logId, curLevel);
      return;
    }

    const row = e.target.closest("tr[data-href]");
    if (row && !e.target.closest("a, button, input, select, label")) {
      if (window.getSelection && window.getSelection().toString()) return;
      const href = row.getAttribute("data-href") || "";
      if (href.startsWith("/")) {
        if (e.ctrlKey || e.metaKey) {
          window.open(href, "_blank", "noopener");
        } else {
          window.location.href = href;
        }
      }
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    const savedTheme = localStorage.getItem("urui-theme") || "auto";
    applyTheme(savedTheme);

    if (localStorage.getItem("urui-sidebar") === "collapsed") {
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
          if (cmdMatches.length > 0) {
            cmdIndex = (cmdIndex + 1) % cmdMatches.length;
            renderCmd(input.value);
          }
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          if (cmdMatches.length > 0) {
            cmdIndex = (cmdIndex - 1 + cmdMatches.length) % cmdMatches.length;
            renderCmd(input.value);
          }
        } else if (e.key === "Enter") {
          e.preventDefault();
          const chosen = cmdMatches[cmdIndex];
          if (chosen && chosen.url.startsWith("/")) {
            window.location.href = chosen.url;
          }
        }
      });
    }

    // Table filtering with empty-state row support (supports comma-separated table IDs)
    document.querySelectorAll("[data-filter-table]").forEach((el) => {
      el.addEventListener("input", () => {
        const ids = (el.getAttribute("data-filter-table") || "").split(",").map((s) => s.trim());
        const q = el.value.trim().toLowerCase();
        ids.forEach((id) => {
          const table = document.getElementById(id);
          if (!table) return;
          const tbody = table.querySelector("tbody");
          if (!tbody) return;
          const rows = Array.from(tbody.querySelectorAll("tr:not(.filter-empty-row)"));
          let visible = 0;
          rows.forEach((row) => {
            const match = !q || row.textContent.toLowerCase().includes(q);
            row.style.display = match ? "" : "none";
            if (match) visible++;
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

    // Live installer URL generator on /clients/add
    const newClientInput = document.getElementById("new-client-name");
    if (newClientInput) {
      const updateInstallers = () => {
        const raw = newClientInput.value.trim() || "workstation-01";
        const safe = encodeURIComponent(raw);
        const host = newClientInput.getAttribute("data-server-host") || "backup.virag.si";
        const winUrl = `https://${host}/x?a=download_client&clientname=${safe}&os=windows&lang=en`;
        const linUrl = `https://${host}/x?a=download_client&clientname=${safe}&os=linux&lang=en`;
        const linCmd = `TF=$(mktemp) && wget "${linUrl}" -O "$TF" && sudo sh "$TF"; rm -f "$TF"`;

        const winEl = document.getElementById("win-installer-url");
        const linEl = document.getElementById("lin-installer-cmd");
        const winCopy = document.getElementById("win-copy-btn");
        const linCopy = document.getElementById("lin-copy-btn");
        if (winEl) winEl.textContent = winUrl;
        if (linEl) linEl.textContent = linCmd;
        if (winCopy) winCopy.setAttribute("data-copy", winUrl);
        if (linCopy) linCopy.setAttribute("data-copy", linCmd);
      };
      newClientInput.addEventListener("input", updateInstallers);
      updateInstallers();
    }
  });
})();
