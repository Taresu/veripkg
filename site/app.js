(function () {
  "use strict";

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

  // Fills every [data-veripkg-version] placeholder with the version stamped
  // into <html data-veripkg-version> at deploy time (scripts/stamp-site.sh).
  // Keeps the install snippet from hardcoding a tag that goes stale.
  //
  // The selector must exclude the <html> element itself: it carries the same
  // attribute as the source of the value, and setting textContent on it would
  // replace the whole document (no <body> left).
  function initVersionStamp() {
    var version = document.documentElement.getAttribute("data-veripkg-version");
    if (!version) {
      return;
    }
    document.querySelectorAll("[data-veripkg-version]:not(html)").forEach(function (el) {
      el.textContent = version;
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
      var label = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
      toggle.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
      toggle.setAttribute("aria-label", label);
      toggle.setAttribute("title", label);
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

  var pgState = {
    engineStatus: "idle", // idle | loading | ready | error
    loadPromise: null,
    presetsById: {},
    activePresetId: "signed-p384",
    cleanHash: "",
    uploadedBytes: null,
    format: "terminal",
    lastResponse: null,
    lastElapsedMs: 0,
    debounceTimer: null,
    dirty: false, // true once the visitor tampers with or edits the scenario
    // True once the visitor picks --min-tier themselves. The CLI only treats
    // "pinned" as explicit when the flag is passed, so the preview and the
    // verdict must know the difference.
    minTierTouched: false
  };

  // Shows a loading or error state in the verdict area. Once the engine is
  // ready, the verdict itself replaces this; there is no separate status badge.
  function setEngineState(state, message) {
    var verdict = document.getElementById("pg-verdict");
    var tierEl = document.getElementById("pg-verdict-tier");
    var reasonEl = document.getElementById("pg-verdict-reason");
    var noteEl = document.getElementById("pg-note");
    var exitEl = document.getElementById("pg-exit-badge");
    var loadBtn = document.getElementById("pg-load-btn");
    if (!verdict || !tierEl) {
      return;
    }
    verdict.className = "pg-verdict pg-verdict-" + state;
    tierEl.textContent = state === "error" ? "The verifier could not load" : "Loading the verifier…";
    if (reasonEl) { reasonEl.textContent = message || ""; }
    if (noteEl) { noteEl.textContent = ""; }
    if (exitEl) { exitEl.setAttribute("hidden", ""); }
    if (loadBtn) {
      if (state === "error") {
        loadBtn.removeAttribute("hidden");
        loadBtn.disabled = false;
      } else {
        loadBtn.setAttribute("hidden", "");
      }
    }
  }

  function loadScriptOnce(src) {
    return new Promise(function (resolve, reject) {
      if (typeof window.Go === "function") {
        resolve();
        return;
      }
      var s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.onload = function () { resolve(); };
      s.onerror = function () { reject(new Error("Failed to load " + src)); };
      document.head.appendChild(s);
    });
  }

  function loadWasmEngine() {
    if (pgState.engineStatus === "ready") {
      return Promise.resolve();
    }
    if (pgState.loadPromise) {
      return pgState.loadPromise;
    }

    pgState.engineStatus = "loading";
    setEngineState("loading", "Downloading the engine (about 2 MB).");

    pgState.loadPromise = loadScriptOnce("./wasm_exec.js")
      .then(function () {
        if (typeof window.Go !== "function") {
          throw new Error("Go WASM runtime unavailable");
        }
        var go = new window.Go();
        var readyPromise = new Promise(function (resolve) {
          window.__onVeripkgWasmReady = resolve;
        });

        var instantiatePromise;
        if (typeof WebAssembly.instantiateStreaming === "function") {
          instantiatePromise = WebAssembly.instantiateStreaming(
            fetch("./veripkg.wasm"),
            go.importObject
          ).catch(function () {
            return fetch("./veripkg.wasm")
              .then(function (res) { return res.arrayBuffer(); })
              .then(function (buf) { return WebAssembly.instantiate(buf, go.importObject); });
          });
        } else {
          instantiatePromise = fetch("./veripkg.wasm")
            .then(function (res) { return res.arrayBuffer(); })
            .then(function (buf) { return WebAssembly.instantiate(buf, go.importObject); });
        }

        return instantiatePromise.then(function (result) {
          go.run(result.instance);
          return readyPromise;
        });
      })
      .then(function () {
        var rawPresets = JSON.parse(window.veripkgWasm.presets());
        if (rawPresets && rawPresets.error) {
          throw new Error(rawPresets.error);
        }
        pgState.presetsById = {};
        rawPresets.forEach(function (p) {
          pgState.presetsById[p.id] = p;
        });
        pgState.engineStatus = "ready";
        applyPreset(pgState.activePresetId);
      })
      .catch(function (err) {
        pgState.engineStatus = "error";
        pgState.loadPromise = null;
        setEngineState("error", err && err.message ? err.message : String(err));
      });

    return pgState.loadPromise;
  }

  function applyPreset(id) {
    var preset = pgState.presetsById[id];
    if (!preset) {
      return;
    }
    pgState.activePresetId = id;
    pgState.uploadedBytes = null;
    pgState.dirty = false;

    var presetSelect = document.getElementById("pg-preset-select");
    if (presetSelect) { presetSelect.value = id; }
    var summaryEl = document.getElementById("pg-scenario-summary");
    if (summaryEl) { summaryEl.textContent = preset.summary || ""; }

    var fileNameEl = document.getElementById("pg-file-name");
    var fileTextEl = document.getElementById("pg-file-text");
    var sumsEl = document.getElementById("pg-sums-text");
    var sigEl = document.getElementById("pg-sig-text");
    var keyEl = document.getElementById("pg-key-text");
    var trustEl = document.getElementById("pg-trust-key");
    var minTierEl = document.getElementById("pg-min-tier");
    var policyEl = document.getElementById("pg-crypto-policy");
    var usePinEl = document.getElementById("pg-use-pin");
    var clearFileBtn = document.getElementById("pg-clear-file-btn");
    var fileInputEl = document.getElementById("pg-file-input");

    if (fileNameEl) { fileNameEl.value = preset.file_name || ""; }
    if (fileTextEl) {
      fileTextEl.value = preset.file_content || "";
      fileTextEl.disabled = false;
    }
    if (sumsEl) { sumsEl.value = preset.sums_text || ""; }
    if (sigEl) { sigEl.value = preset.sig_text || ""; }
    if (keyEl) { keyEl.value = preset.public_key_armored || ""; }
    if (trustEl) { trustEl.checked = !!preset.trust_key; }
    if (minTierEl) { minTierEl.value = preset.min_tier || "pinned"; }
    pgState.minTierTouched = false;
    if (policyEl) { policyEl.value = preset.crypto_policy || "standard"; }
    if (usePinEl) { usePinEl.checked = Boolean(preset.pinned_hash); }
    if (clearFileBtn) { clearFileBtn.setAttribute("hidden", ""); }
    if (fileInputEl) { fileInputEl.value = ""; }

    if (preset.pinned_hash) {
      pgState.cleanHash = preset.pinned_hash;
    } else if (preset.sums_text) {
      var firstToken = preset.sums_text.trim().split(/\s+/)[0];
      pgState.cleanHash = /^[a-f0-9]{64}$/i.test(firstToken) ? firstToken.toLowerCase() : "";
    } else {
      pgState.cleanHash = "";
    }

    runPlaygroundVerify();
    if (pgState.lastResponse && pgState.lastResponse.result && pgState.lastResponse.result.actual_hash && !pgState.cleanHash) {
      pgState.cleanHash = pgState.lastResponse.result.actual_hash;
    }
  }

  function runPlaygroundVerify() {
    if (pgState.engineStatus !== "ready" || !window.veripkgWasm) {
      return;
    }

    var fileNameEl = document.getElementById("pg-file-name");
    var fileTextEl = document.getElementById("pg-file-text");
    var sumsEl = document.getElementById("pg-sums-text");
    var sigEl = document.getElementById("pg-sig-text");
    var keyEl = document.getElementById("pg-key-text");
    var trustEl = document.getElementById("pg-trust-key");
    var minTierEl = document.getElementById("pg-min-tier");
    var policyEl = document.getElementById("pg-crypto-policy");
    var usePinEl = document.getElementById("pg-use-pin");

    var payloadBytes;
    if (pgState.uploadedBytes) {
      payloadBytes = pgState.uploadedBytes;
    } else {
      var text = fileTextEl ? fileTextEl.value : "";
      payloadBytes = new TextEncoder().encode(text);
    }

    var pinnedHash = "";
    if (usePinEl && usePinEl.checked) {
      pinnedHash = pgState.cleanHash;
      if (!pinnedHash && pgState.lastResponse && pgState.lastResponse.result) {
        pinnedHash = pgState.lastResponse.result.actual_hash || "";
      }
    }

    var req = {
      file_name: fileNameEl ? fileNameEl.value : "artifact.bin",
      sums_text: sumsEl ? sumsEl.value : "",
      sig_text: sigEl ? sigEl.value : "",
      public_key_armored: keyEl ? keyEl.value : "",
      trust_key: trustEl ? trustEl.checked : false,
      pinned_hash: pinnedHash,
      min_tier: minTierEl ? minTierEl.value : "pinned",
      min_tier_set: pgState.minTierTouched,
      crypto_policy: policyEl ? policyEl.value : "standard"
    };

    var t0 = performance.now();
    var rawResp = window.veripkgWasm.verify(JSON.stringify(req), payloadBytes);
    var elapsed = performance.now() - t0;

    pgState.lastResponse = JSON.parse(rawResp);
    pgState.lastElapsedMs = elapsed;
    renderPlaygroundOutput();
  }

  function schedulePlaygroundVerify() {
    if (pgState.debounceTimer) {
      window.clearTimeout(pgState.debounceTimer);
    }
    pgState.debounceTimer = window.setTimeout(runPlaygroundVerify, 110);
  }

  function renderKeyChip(keyInfo, trustEnabled) {
    var chip = document.getElementById("pg-key-chip");
    if (!chip) {
      return;
    }
    if (!keyInfo) {
      chip.className = "pg-key-chip";
      chip.textContent = "No public key";
      return;
    }
    var shortFpr = keyInfo.fingerprint ? keyInfo.fingerprint.slice(0, 12) + "..." : "";
    var tags = [];
    if (keyInfo.algorithm) {
      tags.push("[" + keyInfo.algorithm + "]");
    }
    if (keyInfo.post_quantum) {
      tags.push("[PQ]");
    }
    if (keyInfo.revoked) {
      tags.push("[REVOKED]");
    }
    if (keyInfo.expired) {
      tags.push("[EXPIRED]");
    }
    if (!trustEnabled) {
      tags.push("(untrusted)");
    }

    if (keyInfo.revoked || keyInfo.expired || !trustEnabled) {
      chip.className = "pg-key-chip pg-key-chip-bad";
    } else {
      chip.className = "pg-key-chip pg-key-chip-ok";
    }
    chip.textContent = shortFpr + " " + tags.join(" ");
  }

  function appendTreeRow(outEl, isLast, label, parts) {
    var prefix = isLast ? "  └─ " : "  ├─ ";
    var padded = label + "      ".slice(label.length);

    var pSpan = document.createElement("span");
    pSpan.className = "t-dim";
    pSpan.textContent = prefix + padded + "  ";
    outEl.appendChild(pSpan);

    parts.forEach(function (part) {
      if (part.cls) {
        var span = document.createElement("span");
        span.className = part.cls;
        span.textContent = part.text;
        outEl.appendChild(span);
      } else {
        outEl.appendChild(document.createTextNode(part.text));
      }
    });
    outEl.appendChild(document.createTextNode("\n"));
  }

  function renderPlaygroundOutput() {
    var resp = pgState.lastResponse;
    if (!resp) {
      return;
    }

    var trustEl = document.getElementById("pg-trust-key");
    renderKeyChip(resp.key_info, trustEl ? trustEl.checked : false);

    var cmdEl = document.getElementById("pg-cmd-text");
    if (cmdEl) {
      var cmd = resp.command || "veripkg verify";
      if (pgState.format === "json" && cmd.indexOf("--json") === -1) {
        cmd = cmd + " --json";
      }
      cmdEl.textContent = cmd;
    }

    var exitEl = document.getElementById("pg-exit-badge");
    if (exitEl) {
      exitEl.textContent = "exit " + resp.exit_code;
      if (resp.exit_code === 0) {
        exitEl.className = "exit-pill exit-0";
      } else if (resp.exit_code === 1) {
        exitEl.className = "exit-pill exit-1";
      } else {
        exitEl.className = "exit-pill exit-2";
      }
    }

    var timingEl = document.getElementById("pg-timing");
    if (timingEl) {
      timingEl.textContent = "Ran in " + pgState.lastElapsedMs.toFixed(1) + " ms in your browser.";
    }

    renderVerdict(resp);

    var outEl = document.getElementById("pg-output");
    if (outEl) {
      while (outEl.firstChild) {
        outEl.removeChild(outEl.firstChild);
      }
      var r = resp.result || {};
      if (pgState.format === "json") {
        outEl.textContent = JSON.stringify(r, null, 2);
      } else if (resp.error) {
        var errBadge = document.createElement("span");
        errBadge.className = "t-pinned";
        errBadge.textContent = "error: ";
        outEl.appendChild(errBadge);
        outEl.appendChild(document.createTextNode(resp.error));
      } else {
        var tierCls = "t-refused";
        var glyph = "\u2717 ";
        if (r.tier === "VERIFIED (signed)") {
          tierCls = "t-signed";
          glyph = "\u2713 ";
        } else if (r.tier === "VERIFIED (pinned hash)") {
          tierCls = "t-pinned";
          glyph = "\u2713 ";
        }

        var bSpan = document.createElement("span");
        bSpan.className = tierCls;
        bSpan.textContent = glyph + (r.tier || "UNVERIFIED");
        outEl.appendChild(bSpan);

        var fSpan = document.createElement("span");
        fSpan.className = "t-bold";
        fSpan.textContent = "  " + (r.file || "") + "\n";
        outEl.appendChild(fSpan);

        var rows = [];
        if (r.reason) {
          rows.push({ label: "reason", parts: [{ text: r.reason }] });
        }
        if (r.actual_hash) {
          rows.push({ label: "sha256", parts: [{ cls: "t-dim", text: r.actual_hash }] });
        }
        if (r.key_fingerprint) {
          rows.push({
            label: "key",
            parts: [{ cls: r.tier === "VERIFIED (signed)" ? "t-cyan" : "", text: r.key_fingerprint }]
          });
        }
        if (r.signature_algorithm) {
          var algParts = [{ text: r.signature_algorithm }];
          if (r.hash_algorithm) {
            algParts.push({ text: " / " + r.hash_algorithm });
          }
          if (r.post_quantum) {
            algParts.push({ cls: "t-signed", text: " [post-quantum]" });
          }
          if (r.primary_algorithm && r.primary_algorithm !== r.signature_algorithm) {
            algParts.push({ cls: "t-dim", text: " (primary: " + r.primary_algorithm + ")" });
          }
          rows.push({ label: "alg", parts: algParts });
        }
        if (r.crypto_advisory) {
          rows.push({ label: "note", parts: [{ cls: "t-pinned", text: r.crypto_advisory }] });
        }
        rows.forEach(function (rw, idx) {
          appendTreeRow(outEl, idx === rows.length - 1, rw.label, rw.parts);
        });
      }
    }

  }

  // The verdict is the headline of the Live Verifier: the tier in large type,
  // the exit code, the engine's reason, and one line of context.
  function renderVerdict(resp) {
    var verdict = document.getElementById("pg-verdict");
    var tierEl = document.getElementById("pg-verdict-tier");
    var reasonEl = document.getElementById("pg-verdict-reason");
    var noteEl = document.getElementById("pg-note");
    var exitEl = document.getElementById("pg-exit-badge");
    if (!verdict || !tierEl) {
      return;
    }
    var r = resp.result || {};
    var state = "refused";
    var label = "\u2717 " + (r.tier || "UNVERIFIED");
    if (resp.error) {
      state = "error";
      label = "Could not run the check";
    } else if (r.tier === "VERIFIED (signed)") {
      state = "signed";
      label = "\u2713 " + r.tier;
    } else if (r.tier === "VERIFIED (pinned hash)") {
      state = "pinned";
      label = "\u2713 " + r.tier;
    }
    verdict.className = "pg-verdict pg-verdict-" + state;
    tierEl.textContent = label;

    if (exitEl) {
      exitEl.textContent = "exit " + resp.exit_code;
      exitEl.removeAttribute("hidden");
    }
    if (reasonEl) {
      // Full fingerprints and hashes are in the CLI output beside it; keep the verdict short.
      reasonEl.textContent = resp.error ? resp.error : (r.reason || "")
        .replace(/\s*\(key [0-9A-F]+\)$/, "")
        .replace(/\b([0-9a-f]{12})[0-9a-f]{52}\b/gi, "$1…");
    }
    if (noteEl) {
      var preset = pgState.presetsById[pgState.activePresetId];
      if (!pgState.dirty && preset && preset.expected_note) {
        noteEl.textContent = preset.expected_note;
      } else if (resp.exit_code === 2) {
        noteEl.textContent = "veripkg refused and did not fall back to any weaker source.";
      } else if (resp.exit_code === 1) {
        noteEl.textContent = "Exit 1 means the check could not run. Treat it like a refusal.";
      } else {
        noteEl.textContent = "Still verified with your changes.";
      }
    }
  }

  function applyAttack(action) {
    if (action === "reset") {
      applyPreset(pgState.activePresetId);
      return;
    }
    pgState.dirty = true;

    var fileTextEl = document.getElementById("pg-file-text");
    var sumsEl = document.getElementById("pg-sums-text");
    var sigEl = document.getElementById("pg-sig-text");

    if (action === "tamper-file") {
      if (pgState.uploadedBytes) {
        var next = new Uint8Array(pgState.uploadedBytes.length + 1);
        next.set(pgState.uploadedBytes);
        next[next.length - 1] = 0x20;
        pgState.uploadedBytes = next;
      } else if (fileTextEl) {
        fileTextEl.value = fileTextEl.value + " ";
      }
      selectPane("artifact");
    } else if (action === "tamper-sums" && sumsEl) {
      var cur = sumsEl.value;
      if (cur.length > 0) {
        var first = cur.charAt(0) === "a" ? "b" : "a";
        sumsEl.value = first + cur.slice(1);
      } else {
        sumsEl.value = "0000000000000000000000000000000000000000000000000000000000000000  tampered\n";
      }
      selectPane("sums");
    } else if (action === "corrupt-sig" && sigEl) {
      var s = sigEl.value;
      if (s.indexOf("=") !== -1) {
        sigEl.value = s.replace(/([A-Za-z0-9+/]{4})/, "AAAA");
      } else {
        sigEl.value = "-----BEGIN PGP SIGNATURE-----\n\ncorrupted-by-attacker\n-----END PGP SIGNATURE-----\n";
      }
      selectPane("sig");
    }

    runPlaygroundVerify();
  }

  function selectPane(paneName) {
    var tabs = document.querySelectorAll("[data-pg-pane]");
    var panels = document.querySelectorAll("[data-pg-panel]");
    tabs.forEach(function (tab) {
      tab.setAttribute("aria-selected", tab.getAttribute("data-pg-pane") === paneName ? "true" : "false");
    });
    panels.forEach(function (panel) {
      if (panel.getAttribute("data-pg-panel") === paneName) {
        panel.removeAttribute("hidden");
      } else {
        panel.setAttribute("hidden", "");
      }
    });
  }

  function initPlayground() {
    var section = document.getElementById("verifier");
    if (!section) {
      return;
    }

    var loadBtn = document.getElementById("pg-load-btn");
    if (loadBtn) {
      loadBtn.addEventListener("click", function () {
        loadWasmEngine();
      });
    }

    var presetSelect = document.getElementById("pg-preset-select");
    if (presetSelect) {
      presetSelect.addEventListener("change", function () {
        pgState.activePresetId = presetSelect.value;
        if (pgState.engineStatus === "ready") {
          applyPreset(presetSelect.value);
        } else {
          loadWasmEngine();
        }
      });
    }

    document.querySelectorAll("[data-pg-pane]").forEach(function (tab) {
      tab.addEventListener("click", function () {
        selectPane(tab.getAttribute("data-pg-pane"));
      });
    });

    document.querySelectorAll("[data-pg-format]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        pgState.format = btn.getAttribute("data-pg-format");
        document.querySelectorAll("[data-pg-format]").forEach(function (other) {
          other.setAttribute("aria-pressed", other === btn ? "true" : "false");
        });
        renderPlaygroundOutput();
      });
    });

    document.querySelectorAll("[data-pg-attack]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var action = btn.getAttribute("data-pg-attack");
        if (pgState.engineStatus === "ready") {
          applyAttack(action);
        } else {
          loadWasmEngine().then(function () { applyAttack(action); });
        }
      });
    });

    ["pg-trust-key", "pg-min-tier", "pg-crypto-policy", "pg-use-pin"].forEach(function (id) {
      var el = document.getElementById(id);
      if (el) {
        el.addEventListener("change", function () {
          pgState.dirty = true;
          if (id === "pg-min-tier") {
            pgState.minTierTouched = true;
          }
          if (pgState.engineStatus === "ready") {
            runPlaygroundVerify();
          } else {
            loadWasmEngine();
          }
        });
      }
    });

    ["pg-file-name", "pg-file-text", "pg-sums-text", "pg-sig-text", "pg-key-text"].forEach(function (id) {
      var el = document.getElementById(id);
      if (el) {
        el.addEventListener("input", function () {
          pgState.dirty = true;
          if (pgState.engineStatus === "ready") {
            schedulePlaygroundVerify();
          }
        });
      }
    });

    var fileInput = document.getElementById("pg-file-input");
    var clearFileBtn = document.getElementById("pg-clear-file-btn");
    if (fileInput) {
      fileInput.addEventListener("change", function () {
        var f = fileInput.files && fileInput.files[0];
        if (!f) {
          return;
        }
        f.arrayBuffer().then(function (buf) {
          pgState.uploadedBytes = new Uint8Array(buf);
          pgState.dirty = true;
          var fileNameEl = document.getElementById("pg-file-name");
          var fileTextEl = document.getElementById("pg-file-text");
          if (fileNameEl) { fileNameEl.value = f.name; }
          if (fileTextEl) {
            fileTextEl.value = "[Local binary file loaded: " + f.name + " (" + pgState.uploadedBytes.length + " bytes)]";
            fileTextEl.disabled = true;
          }
          if (clearFileBtn) { clearFileBtn.removeAttribute("hidden"); }
          if (pgState.engineStatus === "ready") {
            runPlaygroundVerify();
          } else {
            loadWasmEngine().then(runPlaygroundVerify);
          }
        });
      });
    }

    if (clearFileBtn) {
      clearFileBtn.addEventListener("click", function () {
        pgState.uploadedBytes = null;
        if (fileInput) { fileInput.value = ""; }
        var fileTextEl = document.getElementById("pg-file-text");
        if (fileTextEl) {
          fileTextEl.disabled = false;
          var preset = pgState.presetsById[pgState.activePresetId];
          fileTextEl.value = preset ? preset.file_content : "";
        }
        clearFileBtn.setAttribute("hidden", "");
        runPlaygroundVerify();
      });
    }

    if (typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(function () {
        loadWasmEngine();
      });
    } else {
      window.setTimeout(loadWasmEngine, 0);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initVersionStamp();
    initThemeToggle();
    initInstallTabs();
    initCopyButtons();
    initPlayground();
  });
})();
