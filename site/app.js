(function () {
  "use strict";

  var SCENARIOS = {
    signed: {
      cmd: "veripkg verify terraform_1.9.8_linux_amd64.zip --min-tier signed --key C874011F0AB405110D02105534365D9472D7468F --sums SHA256SUMS --sig SHA256SUMS.sig",
      exitCode: 0,
      note: "Cryptographic authenticity: SHA256SUMS signature verified against an explicitly trusted signing key (subkey resolved to primary fingerprint).",
      lines: [
        { cls: "t-signed", text: "\u2713 VERIFIED (signed)" },
        { cls: "t-bold", text: "  terraform_1.9.8_linux_amd64.zip\n" },
        { cls: "t-dim", text: "  \u251c\u2500 reason  " },
        { cls: "", text: "matched signed sums (key C874011F0AB405110D02105534365D9472D7468F)\n" },
        { cls: "t-dim", text: "  \u251c\u2500 sha256  " },
        { cls: "t-dim", text: "9c2a4f8b6d0e1c4b7f5a90e2d1b6e4c8309a7f1e8b3c6d5a2e4f1b0c8a9d7e31\n" },
        { cls: "t-dim", text: "  \u251c\u2500 key     " },
        { cls: "t-cyan", text: "C874011F0AB405110D02105534365D9472D7468F\n" },
        { cls: "t-dim", text: "  \u2514\u2500 alg     " },
        { cls: "", text: "rsa-4096 / sha256" }
      ],
      json: {
        tier: "VERIFIED (signed)",
        ok: true,
        file: "terraform_1.9.8_linux_amd64.zip",
        actual_hash: "9c2a4f8b6d0e1c4b7f5a90e2d1b6e4c8309a7f1e8b3c6d5a2e4f1b0c8a9d7e31",
        expected_hash: "9c2a4f8b6d0e1c4b7f5a90e2d1b6e4c8309a7f1e8b3c6d5a2e4f1b0c8a9d7e31",
        key_fingerprint: "C874011F0AB405110D02105534365D9472D7468F",
        signature_algorithm: "rsa-4096",
        hash_algorithm: "sha256",
        reason: "matched signed sums (key C874011F0AB405110D02105534365D9472D7468F)"
      }
    },
    sameorigin: {
      cmd: "veripkg verify install.sh --sums https://example.com/SHA256SUMS",
      exitCode: 2,
      note: "An unsigned SHA256SUMS from the download host proves nothing against an attacker who replaced both files. veripkg refuses with exit 2.",
      lines: [
        { cls: "t-refused", text: "\u2717 UNVERIFIED" },
        { cls: "t-bold", text: "  install.sh\n" },
        { cls: "t-dim", text: "  \u251c\u2500 reason  " },
        { cls: "", text: "no trusted source given; pass --sums with --sig, or --hash\n" },
        { cls: "t-dim", text: "  \u2514\u2500 sha256  " },
        { cls: "t-dim", text: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }
      ],
      json: {
        tier: "UNVERIFIED",
        ok: false,
        file: "install.sh",
        actual_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        reason: "no trusted source given; pass --sums with --sig, or --hash"
      }
    },
    pinned: {
      cmd: "veripkg verify protonvpn-stable-release_1.0.8_all.deb --hash 0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180",
      exitCode: 0,
      note: "Pinned-hash tier explicitly states its limit: it proves integrity against your pin, not upstream signature authenticity (use --min-tier signed to reject pins).",
      lines: [
        { cls: "t-pinned", text: "\u2713 VERIFIED (pinned hash)" },
        { cls: "t-bold", text: "  protonvpn-stable-release_1.0.8_all.deb\n" },
        { cls: "t-dim", text: "  \u251c\u2500 reason  " },
        { cls: "", text: "matched pinned hash\n" },
        { cls: "t-dim", text: "  \u2514\u2500 sha256  " },
        { cls: "t-dim", text: "0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180" }
      ],
      json: {
        tier: "VERIFIED (pinned hash)",
        ok: true,
        file: "protonvpn-stable-release_1.0.8_all.deb",
        actual_hash: "0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180",
        expected_hash: "0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180",
        reason: "matched pinned hash"
      }
    },
    revoked: {
      cmd: "veripkg verify release.tar.gz --sums SHA256SUMS --sig SHA256SUMS.asc --hash 0b14e715...",
      exitCode: 2,
      note: "No silent downgrade: even when --hash matches, a revoked signing key causes immediate refusal with exit 2 and a clear revocation warning.",
      lines: [
        { cls: "t-refused", text: "\u2717 UNVERIFIED" },
        { cls: "t-bold", text: "  release.tar.gz\n" },
        { cls: "t-dim", text: "  \u251c\u2500 reason  " },
        { cls: "", text: "signing key has been REVOKED \u2014 do not trust this file\n" },
        { cls: "t-dim", text: "  \u2514\u2500 sha256  " },
        { cls: "t-dim", text: "0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180" }
      ],
      json: {
        tier: "UNVERIFIED",
        ok: false,
        file: "release.tar.gz",
        actual_hash: "0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180",
        reason: "signing key has been REVOKED \u2014 do not trust this file"
      }
    }
  };

  var currentScenario = "signed";
  var currentFormat = "terminal";

  function renderSimulator() {
    var data = SCENARIOS[currentScenario];
    if (!data) {
      return;
    }

    var cmdEl = document.getElementById("sim-cmd-text");
    var exitEl = document.getElementById("sim-exit-badge");
    var outEl = document.getElementById("sim-output");
    var noteEl = document.getElementById("sim-note");

    if (cmdEl) {
      var cmd = data.cmd;
      if (currentFormat === "json" && cmd.indexOf("--json") === -1) {
        cmd = cmd + " --json";
      }
      cmdEl.textContent = cmd;
    }

    if (exitEl) {
      exitEl.textContent = "exit " + data.exitCode;
      exitEl.className = "exit-pill " + (data.exitCode === 0 ? "exit-0" : "exit-2");
    }

    if (outEl) {
      while (outEl.firstChild) {
        outEl.removeChild(outEl.firstChild);
      }
      if (currentFormat === "json") {
        outEl.textContent = JSON.stringify(data.json, null, 2);
      } else {
        data.lines.forEach(function (part) {
          if (part.cls) {
            var span = document.createElement("span");
            span.className = part.cls;
            span.textContent = part.text;
            outEl.appendChild(span);
          } else {
            outEl.appendChild(document.createTextNode(part.text));
          }
        });
      }
    }

    if (noteEl) {
      noteEl.textContent = data.note;
    }
  }

  function initSimulator() {
    var scenarioBtns = document.querySelectorAll("[data-scenario]");
    scenarioBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        currentScenario = btn.getAttribute("data-scenario");
        scenarioBtns.forEach(function (other) {
          other.setAttribute("aria-selected", other === btn ? "true" : "false");
        });
        renderSimulator();
      });
    });

    var formatBtns = document.querySelectorAll("[data-format]");
    formatBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        currentFormat = btn.getAttribute("data-format");
        formatBtns.forEach(function (other) {
          other.setAttribute("aria-pressed", other === btn ? "true" : "false");
        });
        renderSimulator();
      });
    });

    renderSimulator();
  }

  function initInstallTabs() {
    var tabs = document.querySelectorAll("[data-install-tab]");
    var panels = document.querySelectorAll("[data-install-panel]");

    tabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        var target = tab.getAttribute("data-install-tab");
        tabs.forEach(function (t) {
          t.setAttribute("aria-selected", t === tab ? "true" : "false");
        });
        panels.forEach(function (p) {
          if (p.getAttribute("data-install-panel") === target) {
            p.removeAttribute("hidden");
          } else {
            p.setAttribute("hidden", "");
          }
        });
      });
    });
  }

  function initCopyButtons() {
    var buttons = document.querySelectorAll("[data-copy-target]");
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-copy-target");
        var codeEl = document.getElementById(targetId);
        if (!codeEl || !navigator.clipboard) {
          return;
        }
        var text = codeEl.textContent.trim();
        navigator.clipboard.writeText(text).then(function () {
          var original = btn.textContent;
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.textContent = original;
          }, 1800);
        });
      });
    });
  }

  function initThemeToggle() {
    var toggle = document.getElementById("theme-toggle");
    if (!toggle) {
      return;
    }

    function effectiveTheme() {
      var explicit = document.documentElement.getAttribute("data-theme");
      if (explicit === "dark" || explicit === "light") {
        return explicit;
      }
      if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
        return "dark";
      }
      return "light";
    }

    function syncLabel() {
      var theme = effectiveTheme();
      toggle.textContent = theme === "dark" ? "Light theme" : "Dark theme";
      toggle.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
    }

    try {
      var saved = window.localStorage.getItem("veripkg-theme");
      if (saved === "dark" || saved === "light") {
        document.documentElement.setAttribute("data-theme", saved);
      }
    } catch (_) {
      // ignore storage errors in restricted contexts
    }
    syncLabel();

    toggle.addEventListener("click", function () {
      var next = effectiveTheme() === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try {
        window.localStorage.setItem("veripkg-theme", next);
      } catch (_) {
        // ignore storage errors
      }
      syncLabel();
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initThemeToggle();
    initSimulator();
    initInstallTabs();
    initCopyButtons();
  });
})();
