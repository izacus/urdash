(function () {
  // Theme switcher: auto -> dark -> light
  const order = ["auto", "dark", "light"];
  const root = document.documentElement;

  function applyTheme(mode) {
    root.setAttribute("data-theme", mode);
    localStorage.setItem("urui-theme", mode);
    const label = document.getElementById("theme-label");
    if (label) label.textContent = mode[0].toUpperCase() + mode.slice(1);
  }

  window.cycleTheme = function () {
    const cur = root.getAttribute("data-theme") || "auto";
    const next = order[(order.indexOf(cur) + 1) % order.length];
    applyTheme(next);
  };

  window.toggleSidebar = function () {
    const shell = document.getElementById("app-shell");
    if (!shell) return;
    const collapsed = shell.classList.toggle("sidebar-collapsed");
    localStorage.setItem("urui-sidebar", collapsed ? "collapsed" : "open");
  };

  // Toast helper for mock actions
  let toastTimer = null;
  window.showToast = function (msg) {
    const el = document.getElementById("urui-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  };

  // Command palette (Ctrl+K)
  const commands = [
    { label: "Dashboard", hint: "Overview", url: "/" },
    { label: "Clients Hub", hint: "4 clients", url: "/clients" },
    { label: "Client: Charon", hint: "Windows · Active 11%", url: "/clients/1" },
    { label: "Client: DietPi", hint: "Linux servers · Online", url: "/clients/3" },
    { label: "Client: Naiad", hint: "Linux servers · Online", url: "/clients/4" },
    { label: "Client: Tartarus", hint: "Windows · Offline", url: "/clients/2" },
    { label: "Activities & Jobs", hint: "1 active · 9 recent", url: "/activities" },
    { label: "Logs & Live Stream", hint: "Filter & inspect", url: "/logs" },
    { label: "Storage Telemetry", hint: "149.3 GB / 1.0 TB", url: "/storage" },
    { label: "Settings & Policies", hint: "3-tier inheritance", url: "/settings" },
  ];

  function renderCmd(filter) {
    const list = document.getElementById("cmd-results");
    if (!list) return;
    const q = (filter || "").trim().toLowerCase();
    const matches = commands.filter(
      (c) => !q || c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
    );
    list.innerHTML = matches
      .map(
        (c, i) =>
          `<a class="cmd-item${i === 0 ? " selected" : ""}" href="${c.url}">
             <span>${c.label}</span>
             <span class="muted mono" style="font-size:11.5px">${c.hint}</span>
           </a>`
      )
      .join("") || `<div class="muted" style="padding:14px;text-align:center">No matching views or clients</div>`;
  }

  window.openCmd = function () {
    const bd = document.getElementById("cmd-backdrop");
    const input = document.getElementById("cmd-input");
    if (!bd || !input) return;
    bd.classList.add("open");
    input.value = "";
    renderCmd("");
    setTimeout(() => input.focus(), 10);
  };

  window.closeCmd = function () {
    const bd = document.getElementById("cmd-backdrop");
    if (bd) bd.classList.remove("open");
  };

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmd();
    } else if (e.key === "Escape") {
      closeCmd();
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
      input.addEventListener("input", () => renderCmd(input.value));
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          const first = document.querySelector("#cmd-results .cmd-item");
          if (first) window.location.href = first.getAttribute("href");
        }
      });
    }

    // Simple table filter inputs
    document.querySelectorAll("[data-filter-table]").forEach((el) => {
      el.addEventListener("input", () => {
        const target = document.getElementById(el.getAttribute("data-filter-table"));
        if (!target) return;
        const q = el.value.trim().toLowerCase();
        target.querySelectorAll("tbody tr").forEach((row) => {
          row.style.display = !q || row.textContent.toLowerCase().includes(q) ? "" : "none";
        });
      });
    });
  });
})();
