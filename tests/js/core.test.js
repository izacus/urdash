const test = require("node:test");
const assert = require("node:assert/strict");
const Core = require("../../static/js/core.js");

test("normalizeTheme & nextTheme handle valid, invalid, and nullish values", () => {
  assert.equal(Core.normalizeTheme("dark"), "dark");
  assert.equal(Core.normalizeTheme("light"), "light");
  assert.equal(Core.normalizeTheme("auto"), "auto");
  assert.equal(Core.normalizeTheme("sepia"), "auto");
  assert.equal(Core.normalizeTheme(null), "auto");
  assert.equal(Core.normalizeTheme(undefined), "auto");
  assert.equal(Core.normalizeTheme("<script>"), "auto");

  assert.equal(Core.nextTheme("auto"), "dark");
  assert.equal(Core.nextTheme("dark"), "light");
  assert.equal(Core.nextTheme("light"), "auto");
  assert.equal(Core.nextTheme("corrupt"), "dark");
  assert.equal(Core.formatThemeLabel("dark"), "Dark");
  assert.equal(Core.formatThemeLabel("invalid"), "Auto");
});

test("isSafeInternalUrl blocks open redirects, javascript:, protocol-relative, and control chars", () => {
  assert.equal(Core.isSafeInternalUrl("/"), true);
  assert.equal(Core.isSafeInternalUrl("/clients/1?tab=backups"), true);

  assert.equal(Core.isSafeInternalUrl(""), false);
  assert.equal(Core.isSafeInternalUrl(null), false);
  assert.equal(Core.isSafeInternalUrl("https://evil.example/"), false);
  assert.equal(Core.isSafeInternalUrl("javascript:alert(1)"), false);
  assert.equal(Core.isSafeInternalUrl("//evil.example/phish"), false);
  assert.equal(Core.isSafeInternalUrl("/\\evil.example"), false);
  assert.equal(Core.isSafeInternalUrl("/clients/1\r\nSet-Cookie: x=1"), false);
  assert.equal(Core.isSafeInternalUrl("/clients/\x001"), false);
});

test("filterCommands filters safely and drops unsafe URLs", () => {
  const cmds = [
    { label: "Dashboard", hint: "Overview", url: "/" },
    { label: "Client: pi-home", hint: "Linux servers", url: "/clients/3" },
    { label: "Evil", hint: "Linux", url: "javascript:alert(1)" },
    { label: "Redirect", hint: "Linux", url: "//evil.com" },
  ];

  assert.equal(Core.filterCommands(cmds, "").length, 2);
  const linux = Core.filterCommands(cmds, "  LINUX  ");
  assert.equal(linux.length, 1);
  assert.equal(linux[0].url, "/clients/3");
  assert.deepEqual(Core.filterCommands(cmds, "nonexistent"), []);
  assert.deepEqual(Core.filterCommands(null, "a"), []);
});

test("stepCommandIndex wraps cleanly forward, backward, and on empty lists", () => {
  assert.equal(Core.stepCommandIndex(0, 1, 3), 1);
  assert.equal(Core.stepCommandIndex(2, 1, 3), 0);
  assert.equal(Core.stepCommandIndex(0, -1, 3), 2);
  assert.equal(Core.stepCommandIndex(0, 1, 0), 0);
  assert.equal(Core.stepCommandIndex(0, -1, 0), 0);
  assert.equal(Core.stepCommandIndex(NaN, 1, 4), 1);
});

test("buildLogInspectorPaths validates numeric IDs and normalizes levels", () => {
  assert.deepEqual(Core.buildLogInspectorPaths("101", "error"), {
    apiUrl: "/logs/inspector?log=101&level=error",
    pageUrl: "/logs?log=101&level=error",
    level: "error",
  });
  assert.deepEqual(Core.buildLogInspectorPaths(102, "BOGUS"), {
    apiUrl: "/logs/inspector?log=102&level=all",
    pageUrl: "/logs?log=102&level=all",
    level: "all",
  });
  // Reject non-numeric / injection attempts
  assert.equal(Core.buildLogInspectorPaths("101&admin=1", "all"), null);
  assert.equal(Core.buildLogInspectorPaths("../etc/passwd", "all"), null);
  assert.equal(Core.buildLogInspectorPaths("", "all"), null);
  assert.equal(Core.buildLogInspectorPaths(null, "all"), null);
});

test("buildInstallerArtifacts encodes client names and prevents shell injection", () => {
  const def = Core.buildInstallerArtifacts("   ", "backup.example.com");
  assert.equal(def.name, "workstation-01");
  assert.match(def.winUrl, /^https:\/\/backup\.example\.com\/x\?a=download_client&clientname=workstation-01&os=windows/);

  // Attempt shell injection via client name and host
  const hostile = Core.buildInstallerArtifacts("pc'$(rm -rf /)`id`", "https://backup.example.com/foo;rm -rf /");
  assert.equal(hostile.host, "backup.example.com");
  // Single quotes in POSIX sh command prevent $(...) and backtick expansion
  assert.match(hostile.linCmd, /wget 'https:\/\/backup\.example\.com\/x\?a=download_client&clientname=/);
  assert.ok(!hostile.winUrl.includes(" "));
  assert.ok(!hostile.winUrl.includes("$("));
  assert.ok(!hostile.linCmd.includes(";rm"));
});

test("shouldNavigateRowClick respects interactive children, text selection, and URL safety", () => {
  assert.equal(
    Core.shouldNavigateRowClick({ hasInteractiveAncestor: false, selectedText: "", href: "/clients/1" }),
    true
  );
  assert.equal(
    Core.shouldNavigateRowClick({ hasInteractiveAncestor: true, selectedText: "", href: "/clients/1" }),
    false
  );
  assert.equal(
    Core.shouldNavigateRowClick({ hasInteractiveAncestor: false, selectedText: "laptop-01", href: "/clients/1" }),
    false
  );
  assert.equal(
    Core.shouldNavigateRowClick({ hasInteractiveAncestor: false, selectedText: "", href: "javascript:alert(1)" }),
    false
  );
});

test("matchTableRows handles case-insensitive search, trimming, and empty queries", () => {
  const rows = ["laptop-01 Windows 79.92 GiB", "pi-home Linux servers 3.68 GiB"];
  assert.deepEqual(Core.matchTableRows(rows, ""), [true, true]);
  assert.deepEqual(Core.matchTableRows(rows, "  pi-home "), [false, true]);
  assert.deepEqual(Core.matchTableRows(rows, "missing"), [false, false]);
  assert.deepEqual(Core.matchTableRows(null, "a"), []);
});

test("computeOverrideToggle locks/unlocks fields and restores inherited value on reset", () => {
  const unlocked = Core.computeOverrideToggle(false, "laptop-01", "Inherited from Windows", "*/node_modules/*");
  assert.equal(unlocked.overridden, true);
  assert.equal(unlocked.disabled, false);
  assert.equal(unlocked.badgeText, "Overridden on laptop-01");
  assert.equal(unlocked.badgeKind, "warn");
  assert.equal(unlocked.buttonText, "Reset");
  assert.equal(unlocked.restoreValue, null);

  const resetToGroup = Core.computeOverrideToggle(true, "laptop-01", "Inherited from Windows", "*/node_modules/*");
  assert.equal(resetToGroup.overridden, false);
  assert.equal(resetToGroup.disabled, true);
  assert.equal(resetToGroup.badgeText, "Inherited from Windows");
  assert.equal(resetToGroup.badgeKind, "info");
  assert.equal(resetToGroup.buttonText, "Override");
  assert.equal(resetToGroup.restoreValue, "*/node_modules/*");

  const resetToServer = Core.computeOverrideToggle(true, "Windows", "Inherited from Server", "24 hours");
  assert.equal(resetToServer.badgeKind, "neutral");
  assert.equal(resetToServer.restoreValue, "24 hours");
});

test("buildSnapshotSwitchUrl preserves folder path and blocks traversal/invalid IDs", () => {
  assert.equal(
    Core.buildSnapshotSwitchUrl(3, 43, "pi-home_boot/func"),
    "/clients/3?tab=backups&backup=43&path=pi-home_boot%2Ffunc"
  );
  assert.equal(
    Core.buildSnapshotSwitchUrl("3", "50", ""),
    "/clients/3?tab=backups&backup=50"
  );
  assert.equal(
    Core.buildSnapshotSwitchUrl(3, 50, "../../pi-home_boot/./func"),
    "/clients/3?tab=backups&backup=50&path=pi-home_boot%2Ffunc"
  );
  assert.equal(Core.buildSnapshotSwitchUrl("bad", 50, "etc"), null);
  assert.equal(Core.buildSnapshotSwitchUrl(3, "50&evil=1", "etc"), null);
});

test("summarizeBulkSelection tracks none, partial, and all-selected states", () => {
  assert.deepEqual(Core.summarizeBulkSelection(0, 4), {
    count: 0,
    hasSelection: false,
    allSelected: false,
    indeterminate: false,
    label: "0 selected",
  });
  assert.deepEqual(Core.summarizeBulkSelection(2, 4), {
    count: 2,
    hasSelection: true,
    allSelected: false,
    indeterminate: true,
    label: "2 selected",
  });
  assert.deepEqual(Core.summarizeBulkSelection(4, 4), {
    count: 4,
    hasSelection: true,
    allSelected: true,
    indeterminate: false,
    label: "4 selected",
  });
});

test("parsePollIntervalMs, computePollDelayMs, and shouldPollNow guard live polling safely", () => {
  assert.equal(Core.parsePollIntervalMs("3000"), 3000);
  assert.equal(Core.parsePollIntervalMs("1000"), 1000);
  assert.equal(Core.parsePollIntervalMs("500"), 3000); // enforces >= 1s minimum
  assert.equal(Core.parsePollIntervalMs("999999"), 60000); // caps at 60s
  assert.equal(Core.parsePollIntervalMs(null), 3000);

  // Active jobs poll every 1s; idle uses configured interval (3s)
  assert.equal(Core.computePollDelayMs(true, "3000"), 1000);
  assert.equal(Core.computePollDelayMs("true", "3000"), 1000);
  assert.equal(Core.computePollDelayMs(false, "3000"), 3000);
  assert.equal(Core.computePollDelayMs("false", "3000"), 3000);

  assert.equal(Core.shouldPollNow("visible", false), true);
  assert.equal(Core.shouldPollNow("hidden", false), false);
  assert.equal(Core.shouldPollNow("visible", true), false);
});

test("formatLocaleDateTime formats European fallback and browser locales cleanly", () => {
  const eu = Core.formatLocaleDateTime("23.12.2026 15:19", "de-DE", "UTC");
  assert.match(eu, /23\.12\.2026.*15:19/);

  const legacy = Core.formatLocaleDateTime("22/12/26 19:29", "de-DE", "UTC");
  assert.match(legacy, /22\.12\.2026.*19:29/);

  const us = Core.formatLocaleDateTime("23.12.2026 15:19", "en-US", "UTC");
  assert.match(us, /12\/23\/2026/);

  assert.equal(Core.formatLocaleDateTime("Never", "de-DE", "UTC"), "Never");
  assert.equal(Core.formatLocaleDateTime("—", "de-DE", "UTC"), "—");

  // Unix seconds & milliseconds parsing
  const fromUnixSec = Core.formatLocaleDateTime("1700000000", "de-DE", "UTC");
  assert.match(fromUnixSec, /14\.11\.2023.*22:13/);
  const fromUnixMs = Core.formatLocaleDateTime("1700000000000", "de-DE", "UTC");
  assert.match(fromUnixMs, /14\.11\.2023.*22:13/);
  assert.equal(Core.parseUrBackupDate("not-a-date"), null);

  // resolveDisplayLocale prefers European format when en-US browser runs outside Americas
  assert.equal(Core.resolveDisplayLocale("en-US", "en-US", "Europe/Ljubljana"), "de-DE");
  assert.equal(Core.resolveDisplayLocale("en-US", "en-US", "UTC"), "de-DE");
  assert.equal(Core.resolveDisplayLocale("en-US", "en-US", "America/New_York"), "en-US");
  assert.equal(Core.resolveDisplayLocale("sl-SI", "sl-SI", "Europe/Ljubljana"), "sl-SI");
  assert.equal(Core.resolveDisplayLocale("en-GB", "en-GB", "Europe/London"), "en-GB");
});

test("getLoadingLabel maps action verbs and honors explicit labels", () => {
  assert.equal(Core.getLoadingLabel("Incr", null), "Starting…");
  assert.equal(Core.getLoadingLabel("Full File", null), "Starting…");
  assert.equal(Core.getLoadingLabel("Restore to Client", null), "Restoring…");
  assert.equal(Core.getLoadingLabel("Stop", null), "Stopping…");
  assert.equal(Core.getLoadingLabel("Delete Group", null), "Deleting…");
  assert.equal(Core.getLoadingLabel("Save Overrides", null), "Saving…");
  assert.equal(Core.getLoadingLabel("Recalculate Statistics", null), "Recalculating…");
  assert.equal(Core.getLoadingLabel("Register Client", null), "Registering…");
  assert.equal(Core.getLoadingLabel("+ New", null), "Adding…");
  assert.equal(Core.getLoadingLabel("Sign in to UrBackup", null), "Signing in…");
  assert.equal(Core.getLoadingLabel("Sign out", null), "Signing out…");
  assert.equal(Core.getLoadingLabel("Incr", "Custom…"), "Custom…");
  assert.equal(Core.getLoadingLabel("", null), "Working…");
});

test("createSubmitGuard blocks double-taps and resets cleanly", () => {
  const guard = Core.createSubmitGuard();
  assert.equal(guard.tryBegin("form:bulk"), true);
  assert.equal(guard.tryBegin("form:bulk"), false); // second tap blocked!
  assert.equal(guard.isBusy("form:bulk"), true);
  assert.equal(guard.tryBegin("form:other"), true); // independent form allowed

  guard.finish("form:bulk");
  assert.equal(guard.isBusy("form:bulk"), false);
  assert.equal(guard.tryBegin("form:bulk"), true);

  guard.reset();
  assert.equal(guard.isBusy("form:bulk"), false);
  assert.equal(guard.isBusy("form:other"), false);
});

test("shouldInterceptNavLink distinguishes internal nav, downloads, and modified clicks", () => {
  assert.deepEqual(
    Core.shouldInterceptNavLink({ href: "/clients/1", modifiedClick: false, newTab: false, isHashOnly: false }),
    { startProgress: true, isDownload: false }
  );
  assert.deepEqual(
    Core.shouldInterceptNavLink({ href: "/clients/1/download?backup=41&zip=1", modifiedClick: false, newTab: false, isHashOnly: false }),
    { startProgress: true, isDownload: true }
  );
  assert.deepEqual(
    Core.shouldInterceptNavLink({ href: "/clients/1", modifiedClick: true, newTab: false, isHashOnly: false }),
    { startProgress: false, isDownload: false }
  );
  assert.deepEqual(
    Core.shouldInterceptNavLink({ href: "https://evil.example", modifiedClick: false, newTab: false, isHashOnly: false }),
    { startProgress: false, isDownload: false }
  );
  assert.deepEqual(
    Core.shouldInterceptNavLink({ href: "#section", modifiedClick: false, newTab: false, isHashOnly: true }),
    { startProgress: false, isDownload: false }
  );
});

test("parseDefaultDirs and serializeDefaultDirs preserve Name, Path, Optional, and extra UrBackup flags", () => {
  const raw = [
    "/etc",
    "C:\\Users|Users/optional",
    "/mnt/My Drive|My Drive/optional,follow_symlinks,keep",
    "/var/lib|/optional",
    "D:\\Data|Data",
  ].join("\n");

  const parsed = Core.parseDefaultDirs(raw);
  assert.deepEqual(parsed, [
    { path: "/etc", name: "", optional: false, extraFlags: [] },
    { path: "C:\\Users", name: "Users", optional: true, extraFlags: [] },
    { path: "/mnt/My Drive", name: "My Drive", optional: true, extraFlags: ["follow_symlinks", "keep"] },
    { path: "/var/lib", name: "", optional: true, extraFlags: [] },
    { path: "D:\\Data", name: "Data", optional: false, extraFlags: [] },
  ]);

  assert.equal(Core.serializeDefaultDirs(parsed), raw);

  // Toggling optional off on row 2 preserves extraFlags losslessly
  parsed[2].optional = false;
  assert.equal(
    Core.serializeDefaultDirs([parsed[2]]),
    "/mnt/My Drive|My Drive/follow_symlinks,keep"
  );

  // Semicolon-separated input and empty rows normalize cleanly
  assert.deepEqual(Core.parseDefaultDirs("/etc; ; /home|Home/optional;"), [
    { path: "/etc", name: "", optional: false, extraFlags: [] },
    { path: "/home", name: "Home", optional: true, extraFlags: [] },
  ]);
});

test("parseDismissedAlerts, dismissAlert, and filterVisibleAlerts handle exact-match dismissal", () => {
  assert.deepEqual(Core.parseDismissedAlerts(""), []);
  assert.deepEqual(Core.parseDismissedAlerts("{not-json"), []);
  assert.deepEqual(Core.parseDismissedAlerts("123"), []);
  assert.deepEqual(
    Core.parseDismissedAlerts(JSON.stringify(["Alert A", " ", 42, "Alert A", "Alert B"])),
    ["Alert A", "Alert B"]
  );

  let dismissed = Core.dismissAlert([], "Backup storage directory check failed (max 255 bytes): File name too long (code: 36)");
  dismissed = Core.dismissAlert(dismissed, "Backup storage directory check failed (max 255 bytes): File name too long (code: 36)");
  assert.equal(dismissed.length, 1);

  // Dismissed alert is hidden, while a new/different error stays visible
  const filtered = Core.filterVisibleAlerts(
    [
      "Backup storage directory check failed (max 255 bytes): File name too long (code: 36)",
      "Backup volume full",
    ],
    dismissed
  );
  assert.deepEqual(filtered, {
    visible: ["Backup volume full"],
    dismissedCount: 1,
  });
});
