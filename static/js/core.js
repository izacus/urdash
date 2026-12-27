(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.UrDashCore = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const VALID_THEMES = ["auto", "dark", "light"];
  const VALID_LOG_LEVELS = ["all", "warn", "error"];

  function normalizeTheme(raw) {
    return VALID_THEMES.includes(raw) ? raw : "auto";
  }

  function nextTheme(current) {
    const safe = normalizeTheme(current);
    return VALID_THEMES[(VALID_THEMES.indexOf(safe) + 1) % VALID_THEMES.length];
  }

  function formatThemeLabel(mode) {
    const safe = normalizeTheme(mode);
    return safe[0].toUpperCase() + safe.slice(1);
  }

  function isSafeInternalUrl(url) {
    if (typeof url !== "string" || url.length === 0) return false;
    if (!url.startsWith("/")) return false;
    // Block protocol-relative URLs (//evil.com), backslash tricks (/\evil.com), and control chars
    if (url.startsWith("//") || url.startsWith("/\\")) return false;
    if (/[\u0000-\u001f\u007f]/.test(url)) return false;
    return true;
  }

  function filterCommands(commands, query) {
    if (!Array.isArray(commands)) return [];
    const q = String(query || "").trim().toLowerCase();
    return commands.filter((c) => {
      if (!c || !isSafeInternalUrl(c.url)) return false;
      if (!q) return true;
      const label = String(c.label || "").toLowerCase();
      const hint = String(c.hint || "").toLowerCase();
      return label.includes(q) || hint.includes(q);
    });
  }

  function stepCommandIndex(currentIndex, delta, length) {
    if (!Number.isInteger(length) || length <= 0) return 0;
    const base = Number.isInteger(currentIndex) ? currentIndex : 0;
    return ((base + delta) % length + length) % length;
  }

  function normalizeLogLevel(raw) {
    const v = String(raw || "").trim().toLowerCase();
    return VALID_LOG_LEVELS.includes(v) ? v : "all";
  }

  function buildLogInspectorPaths(logId, level) {
    const idStr = String(logId == null ? "" : logId).trim();
    if (!/^\d+$/.test(idStr)) return null;
    const safeLevel = normalizeLogLevel(level);
    const qs = `log=${encodeURIComponent(idStr)}&level=${encodeURIComponent(safeLevel)}`;
    return {
      apiUrl: `/logs/inspector?${qs}`,
      pageUrl: `/logs?${qs}`,
      level: safeLevel,
    };
  }

  function sanitizeHost(rawHost) {
    const cleaned = String(rawHost || "")
      .trim()
      .replace(/^https?:\/\//i, "")
      .split("/")[0]
      .replace(/[^A-Za-z0-9.\-:\[\]]/g, "");
    return cleaned || "backup.example.com";
  }

  function buildInstallerArtifacts(rawClientName, rawServerHost) {
    const name = String(rawClientName == null ? "" : rawClientName).trim() || "workstation-01";
    const safeName = encodeURIComponent(name);
    const host = sanitizeHost(rawServerHost);
    const winUrl = `https://${host}/x?a=download_client&clientname=${safeName}&os=windows&lang=en`;
    const linUrl = `https://${host}/x?a=download_client&clientname=${safeName}&os=linux&lang=en`;
    // Single-quote the URL in POSIX sh so $, `, ", etc. can never be expanded
    const shSafeUrl = linUrl.replace(/'/g, "'\\''");
    const linCmd = `TF=$(mktemp) && wget '${shSafeUrl}' -O "$TF" && sudo sh "$TF"; rm -f "$TF"`;
    return { name, host, winUrl, linUrl, linCmd };
  }

  function shouldNavigateRowClick(opts) {
    if (!opts) return false;
    if (opts.hasInteractiveAncestor) return false;
    if (typeof opts.selectedText === "string" && opts.selectedText.length > 0) return false;
    return isSafeInternalUrl(opts.href);
  }

  function matchTableRows(rowTexts, query) {
    const q = String(query || "").trim().toLowerCase();
    if (!Array.isArray(rowTexts)) return [];
    return rowTexts.map((t) => !q || String(t || "").toLowerCase().includes(q));
  }

  function computeOverrideToggle(isCurrentlyOverridden, scopeName, inheritedLabel, inheritedValue) {
    const safeScope = String(scopeName || "this scope").trim() || "this scope";
    const safeInheritedLabel = String(inheritedLabel || "Inherited from Server").trim() || "Inherited from Server";
    const safeInheritedValue = inheritedValue == null ? "" : String(inheritedValue);
    if (isCurrentlyOverridden) {
      return {
        overridden: false,
        disabled: true,
        badgeText: safeInheritedLabel,
        badgeKind:
          safeInheritedLabel === "Inherited from Server" || safeInheritedLabel === "Server default"
            ? "neutral"
            : "info",
        buttonText: "Override",
        restoreValue: safeInheritedValue,
      };
    }
    return {
      overridden: true,
      disabled: false,
      badgeText: `Overridden on ${safeScope}`,
      badgeKind: "warn",
      buttonText: "Reset",
      restoreValue: null,
    };
  }

  function buildSnapshotSwitchUrl(clientId, backupId, currentPath) {
    const cid = String(clientId == null ? "" : clientId).trim();
    const bid = String(backupId == null ? "" : backupId).trim();
    if (!/^\d+$/.test(cid) || !/^\d+$/.test(bid)) return null;
    const clean = String(currentPath || "")
      .split("/")
      .filter((s) => s && s !== "." && s !== ".." && !s.includes("\\"))
      .join("/");
    const base = `/clients/${cid}?tab=backups&backup=${bid}`;
    return clean ? `${base}&path=${encodeURIComponent(clean)}` : base;
  }

  function summarizeBulkSelection(checkedCount, totalVisible) {
    const count = Number.isInteger(checkedCount) && checkedCount > 0 ? checkedCount : 0;
    const total = Number.isInteger(totalVisible) && totalVisible > 0 ? totalVisible : 0;
    return {
      count,
      hasSelection: count > 0,
      allSelected: total > 0 && count === total,
      indeterminate: count > 0 && count < total,
      label: `${count} selected`,
    };
  }

  function parsePollIntervalMs(raw) {
    const n = Number.parseInt(String(raw == null ? "" : raw), 10);
    if (!Number.isFinite(n) || n < 1000) return 3000;
    return Math.min(n, 60000);
  }

  function computePollDelayMs(hasActiveJobs, idleIntervalRaw) {
    if (hasActiveJobs === true || hasActiveJobs === "true") return 1000;
    return parsePollIntervalMs(idleIntervalRaw);
  }

  function shouldPollNow(visibilityState, modalOpen) {
    return visibilityState === "visible" && !modalOpen;
  }

  function parseUrBackupDate(raw) {
    if (raw == null) return null;
    const s = String(raw).trim();
    if (!s || s === "Never" || s === "—") return null;
    if (/^\d{9,13}$/.test(s)) {
      const n = Number(s);
      const ms = s.length <= 10 ? n * 1000 : n;
      const d = new Date(ms);
      return Number.isNaN(d.getTime()) ? null : d;
    }
    // Match DD.MM.YYYY HH:MM or DD/MM/YY HH:MM (European fallback formats)
    const m = /^(\d{2})[./](\d{2})[./](\d{2,4})\s+(\d{2}):(\d{2})$/.exec(s);
    if (m) {
      const day = Number(m[1]);
      const month = Number(m[2]) - 1;
      let year = Number(m[3]);
      if (year < 100) year += 2000;
      const hour = Number(m[4]);
      const min = Number(m[5]);
      const d = new Date(Date.UTC(year, month, day, hour, min));
      return Number.isNaN(d.getTime()) ? null : d;
    }
    const iso = new Date(s);
    return Number.isNaN(iso.getTime()) ? null : iso;
  }

  function resolveDisplayLocale(navLocale, resolvedLocale, timeZone) {
    const candidate = String(resolvedLocale || navLocale || "").trim();
    const lower = candidate.toLowerCase();
    const tz = String(timeZone || "").trim();
    // Chrome/Windows installed in English defaults navigator.language to "en-US" even in Europe.
    // Only keep en-US when the user is actually in an Americas/US timezone; otherwise use European format.
    if (!candidate || lower === "en" || lower === "en-us") {
      if (/^(America|US)\//.test(tz) || tz === "Pacific/Honolulu") {
        return "en-US";
      }
      return "de-DE";
    }
    return candidate;
  }

  function formatLocaleDateTime(raw, locale, timeZone) {
    const d = parseUrBackupDate(raw);
    if (!d) return String(raw == null ? "" : raw);
    const loc = locale || "de-DE";
    try {
      const opts = {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      };
      if (timeZone) opts.timeZone = timeZone;
      return new Intl.DateTimeFormat(loc, opts).format(d);
    } catch (_) {
      const pad = (n) => String(n).padStart(2, "0");
      return `${pad(d.getUTCDate())}.${pad(d.getUTCMonth() + 1)}.${d.getUTCFullYear()} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
    }
  }

  function getLoadingLabel(buttonText, explicitLabel) {
    const custom = String(explicitLabel || "").trim();
    if (custom) return custom;
    const t = String(buttonText || "").trim().toLowerCase();
    if (!t) return "Working…";
    if (t.includes("restore")) return "Restoring…";
    if (t.includes("stop")) return "Stopping…";
    if (t.includes("delete")) return "Deleting…";
    if (t.includes("save")) return "Saving…";
    if (t.includes("recalculate")) return "Recalculating…";
    if (t.includes("register")) return "Registering…";
    if (t.includes("sign in")) return "Signing in…";
    if (t.includes("sign out")) return "Signing out…";
    if (t.startsWith("+") || t.startsWith("add ")) return "Adding…";
    if (t.includes("incr") || t.includes("full") || t.includes("backup")) return "Starting…";
    return "Working…";
  }

  function createSubmitGuard() {
    const active = new Set();
    return {
      tryBegin(key) {
        const k = String(key || "default");
        if (active.has(k)) return false;
        active.add(k);
        return true;
      },
      finish(key) {
        active.delete(String(key || "default"));
      },
      isBusy(key) {
        return active.has(String(key || "default"));
      },
      reset() {
        active.clear();
      },
    };
  }

  function shouldInterceptNavLink(opts) {
    if (!opts) return { startProgress: false, isDownload: false };
    if (opts.modifiedClick || opts.newTab || opts.isHashOnly) {
      return { startProgress: false, isDownload: false };
    }
    if (!isSafeInternalUrl(opts.href)) {
      return { startProgress: false, isDownload: false };
    }
    const isDownload = Boolean(opts.hasDownloadAttr) || opts.href.includes("/download?");
    return { startProgress: true, isDownload };
  }

  /**
   * Parses UrBackup `default_dirs` multiline (or `;`-delimited) text into structured rows:
   * `{ path, name, optional, extraFlags }`, preserving any extra UrBackup flags verbatim.
   * Format per entry: `path`, `path|name`, or `path|name/flag1,flag2` (e.g. `C:\Users|Users/optional`).
   */
  function parseDefaultDirs(raw) {
    const str = String(raw || "");
    const lines = str.split(/[;\r\n\u0085\u2028\u2029]+/);
    const out = [];
    for (const line of lines) {
      const trimmed = line.replace(/[\uFEFF\u200B-\u200D\u2060\u00AD]/g, "").trim();
      if (!trimmed) continue;
      const pipeIdx = trimmed.indexOf("|");
      if (pipeIdx === -1) {
        out.push({ path: trimmed, name: "", optional: false, extraFlags: [] });
        continue;
      }
      const path = trimmed.slice(0, pipeIdx).trim();
      if (!path) continue;
      const rest = trimmed.slice(pipeIdx + 1);
      const slashIdx = rest.indexOf("/");
      let name = rest;
      let optional = false;
      const extraFlags = [];
      if (slashIdx !== -1) {
        name = rest.slice(0, slashIdx).trim();
        const flagsPart = rest.slice(slashIdx + 1);
        for (const f of flagsPart.split(",")) {
          const flag = f.trim();
          if (!flag) continue;
          if (flag.toLowerCase() === "optional") {
            optional = true;
          } else {
            extraFlags.push(flag);
          }
        }
      } else {
        name = rest.trim();
      }
      out.push({ path, name, optional, extraFlags });
    }
    return out;
  }

  /**
   * Serializes structured `default_dirs` rows back to UrBackup's multiline format
   * (`path`, `path|name`, or `path|name/optional,...`), preserving extraFlags losslessly.
   */
  function serializeDefaultDirs(entries) {
    if (!Array.isArray(entries)) return "";
    const lines = [];
    for (const e of entries) {
      if (!e || typeof e !== "object") continue;
      const path = String(e.path || "").replace(/[;\r\n|]/g, "").trim();
      if (!path) continue;
      const name = String(e.name || "").replace(/[;\r\n|/]/g, "").trim();
      const flags = [];
      if (e.optional) flags.push("optional");
      if (Array.isArray(e.extraFlags)) {
        for (const f of e.extraFlags) {
          const clean = String(f || "").replace(/[;\r\n,|/]/g, "").trim();
          if (clean && clean.toLowerCase() !== "optional") flags.push(clean);
        }
      }
      if (flags.length > 0) {
        lines.push(`${path}|${name}/${flags.join(",")}`);
      } else if (name) {
        lines.push(`${path}|${name}`);
      } else {
        lines.push(path);
      }
    }
    return lines.join("\n");
  }

  function parseDismissedAlerts(rawJson) {
    if (typeof rawJson !== "string" || !rawJson.trim()) return [];
    try {
      const parsed = JSON.parse(rawJson);
      if (!Array.isArray(parsed)) return [];
      const seen = new Set();
      const out = [];
      for (const item of parsed) {
        if (typeof item !== "string") continue;
        const clean = item.trim();
        if (!clean || seen.has(clean)) continue;
        seen.add(clean);
        out.push(clean);
        if (out.length >= 64) break;
      }
      return out;
    } catch (_) {
      return [];
    }
  }

  function dismissAlert(list, message) {
    const clean = String(message == null ? "" : message).trim();
    const base = Array.isArray(list) ? list.filter((s) => typeof s === "string" && s.trim()) : [];
    if (!clean) return base;
    if (base.includes(clean)) return base;
    return [...base, clean].slice(-64);
  }

  function filterVisibleAlerts(alerts, dismissedList) {
    const dismissed = new Set(Array.isArray(dismissedList) ? dismissedList : []);
    const visible = [];
    let dismissedCount = 0;
    for (const a of Array.isArray(alerts) ? alerts : []) {
      const clean = String(a == null ? "" : a).trim();
      if (!clean) continue;
      if (dismissed.has(clean)) {
        dismissedCount++;
      } else {
        visible.push(clean);
      }
    }
    return { visible, dismissedCount };
  }

  return {
    VALID_THEMES,
    VALID_LOG_LEVELS,
    normalizeTheme,
    nextTheme,
    formatThemeLabel,
    isSafeInternalUrl,
    filterCommands,
    stepCommandIndex,
    normalizeLogLevel,
    buildLogInspectorPaths,
    sanitizeHost,
    buildInstallerArtifacts,
    shouldNavigateRowClick,
    matchTableRows,
    computeOverrideToggle,
    buildSnapshotSwitchUrl,
    summarizeBulkSelection,
    parsePollIntervalMs,
    computePollDelayMs,
    shouldPollNow,
    parseUrBackupDate,
    resolveDisplayLocale,
    formatLocaleDateTime,
    getLoadingLabel,
    createSubmitGuard,
    shouldInterceptNavLink,
    parseDefaultDirs,
    serializeDefaultDirs,
    parseDismissedAlerts,
    dismissAlert,
    filterVisibleAlerts,
  };
});
