(() => {
  "use strict";

  const LAYER_INFO = {
    1: {
      name: "Layer 1: Static & Stratified Entropy",
      desc: "Zero-copy memory-mapped section parsing, 4MB chunked SHA-256 and MD5, Detect-It-Easy packer detection, and 256KB stratified Shannon entropy profiling.",
    },
    2: {
      name: "Layer 2: Headers, IAT & MITRE Mapping",
      desc: "Authenticode signature validation, Import Address Table analysis, Imphash calculation, security mitigation flags, and MITRE ATT&CK technique correlation.",
    },
    3: {
      name: "Layer 3: PE-sieve In-Memory Inspection",
      desc: "Live Ring-3 process memory scan detecting code patches, inline hooks, replaced modules, implanted PEs, and shellcode artifacts.",
    },
    4: {
      name: "Layer 4: OS Token & Registry Posture",
      desc: "Process token privilege evaluation, kernel driver verification, Windows Defender exclusions, Secure Boot / HVCI posture, and startup autoruns.",
    },
    5: {
      name: "Layer 5: DRM vs Threat Correlation Matrix",
      desc: "Proof-gated separation between commercial DRM virtualization (Denuvo/VMProtect) and verified malware or ransomware indicators.",
    },
  };

  let appState = {
    report: null,
    folderReport: null,
    processes: [],
    engines: {},
    activeEngineKey: null,
    selectedLayer: 1,
    tutorialStep: 1,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.hidden = false;
    setTimeout(() => {
      el.hidden = true;
    }, 3200);
  }

  function initLenis() {
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!reduced && typeof window.Lenis === "function") {
      new window.Lenis({ autoRaf: true });
    }
  }

  function switchTab(tabId) {
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tab === tabId);
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("is-active", panel.id === `panel-${tabId}`);
    });
  }

  function updateAnatomyDetail(layerNum) {
    appState.selectedLayer = layerNum;
    const info = LAYER_INFO[layerNum] || LAYER_INFO[1];
    $("anatomy-layer-name").textContent = info.name;
    $("anatomy-layer-desc").textContent = info.desc;

    document.querySelectorAll(".iso-layer").forEach((g) => {
      g.classList.toggle("is-selected", Number(g.dataset.layer) === layerNum);
    });

    const rep = appState.report;
    let status = "IDLE";
    let meta = "Run audit to populate live telemetry for this layer.";
    if (rep) {
      if (layerNum === 1 && rep.static) {
        status = rep.static.denuvo_residual_likely ? "WARN" : "PASS";
        meta = `Entropy: ${rep.static.overall_entropy}/8.0 | Sections: ${(rep.static.sections || []).length} | >=7.5: ${rep.static.high_entropy_gt75_mb} MB`;
      } else if (layerNum === 2 && rep.headers) {
        const tampered = rep.headers.signature_tampered;
        status = tampered ? "THREAT" : "PASS";
        meta = `Sig: ${rep.headers.signature_status} | VUNEs: ${(rep.headers.vune_counts || {}).total || 0} | MITRE: ${(rep.mitre_attack || []).length}`;
      } else if (layerNum === 3 && rep.pesieve) {
        status = rep.pesieve.status === "skipped" ? "SKIPPED" : "PASS";
        meta = rep.pesieve.reason || `Status: ${rep.pesieve.status}`;
      } else if (layerNum === 4 && rep.system_audit) {
        status = "PASS";
        const posture = rep.system_audit.security_posture || {};
        meta = `Posture: ${posture.posture_verdict || "-"} | Drivers: ${(rep.system_audit.kernel_drivers || {}).total_loaded_drivers || 0}`;
      } else if (layerNum === 5 && rep.drm_vs_malware) {
        const tier = String(rep.drm_vs_malware.risk_tier || "CLEAN").toUpperCase();
        status = tier === "CRITICAL" || tier === "HIGH" ? "THREAT" : "PASS";
        meta = `Threat Score: ${rep.drm_vs_malware.malware_risk_score || 0}/100 | DRM Score: ${rep.drm_vs_malware.drm_confidence_score || 0}/100`;
      }
    }
    $("anatomy-status").textContent = status;
    $("anatomy-layer-meta").textContent = meta;
    $("anatomy-active-pill").textContent = `Layer ${layerNum}: ${status}`;
  }

  function renderGauge(score, tone) {
    const arc = $("gauge-arc");
    const clamped = Math.max(0, Math.min(100, Number(score || 0)));
    const circumference = 314.16;
    arc.style.strokeDashoffset = String(circumference - (clamped / 100) * circumference);
    arc.style.stroke = tone === "threat" ? "var(--accent-danger)" : tone === "warn" ? "var(--accent-warn)" : "var(--accent-lime)";
    $("verdict-score").textContent = String(clamped);
  }

  function getCustodyInputs() {
    return {
      case_id: $("custody-case").value.trim(),
      examiner: $("custody-examiner").value.trim(),
      acquisition_utc: $("custody-utc").value.trim(),
    };
  }

  function renderAudit(payload) {
    const rep = payload.report || {};
    appState.report = rep;
    const cust = payload.custody || {};
    if (cust.case_id) $("custody-case").value = cust.case_id;
    if (cust.examiner) $("custody-examiner").value = cust.examiner;
    if (cust.acquisition_utc) $("custody-utc").value = cust.acquisition_utc;

    const s = rep.static || {};
    const h = rep.headers || {};
    const drm = rep.drm_vs_malware || {};
    const mitre = rep.mitre_attack || [];

    $("custody-sha256").textContent = s.sha256 || "-";
    $("custody-md5").textContent = s.md5 || "-";
    $("custody-imphash").textContent = h.imphash || "-";

    $("btn-copy-sha256").disabled = !s.sha256;
    $("btn-export-menu").disabled = false;

    const score = Number(drm.malware_risk_score || 0);
    const drmScore = Number(drm.drm_confidence_score || 0);
    const tier = String(drm.risk_tier || "CLEAN").toUpperCase();

    let tone = "clean";
    let title = "CLEAN";
    let actions = ["No verified malware proof detected across completed layers.", "Export HTML report to archive audit trail."];
    if (tier === "CRITICAL" || tier === "HIGH" || h.signature_tampered || score >= 50) {
      tone = "threat";
      title = "HIGH-RISK THREAT";
      actions = [
        "Isolate sample inside an offline virtual machine before any execution.",
        "Inspect flagged IAT APIs, PE-sieve implants, and MITRE ATT&CK evidence.",
        "Verify Authenticode status and SHA-256 against publisher records.",
      ];
    } else if (drmScore >= 40 || s.denuvo_residual_likely || drm.file_status_detail === "UNSIGNED_APP_NO_PROOF") {
      tone = "warn";
      title = "COMMERCIAL DRM / VM PROTECTED";
      actions = [
        "High entropy or virtualization matches commercial packers/DRM without confirmed malware proof.",
        "Confirm hash reputation and review network/registry activity during sandbox launch.",
      ];
    }

    const vCard = $("verdict-card");
    vCard.classList.remove("tone-clean", "tone-warn", "tone-threat");
    vCard.classList.add(`tone-${tone}`);
    $("verdict-title").textContent = title;
    $("verdict-desc").textContent = drm.plain_summary || "Forensic audit finished.";
    $("verdict-actions").innerHTML = actions.map((a) => `<li>${escapeHtml(a)}</li>`).join("");
    renderGauge(score, tone);

    renderUnpackBanner(rep.unpack_opportunities);
    renderEvidenceFindings(rep.evidence_findings || []);
    renderStringsAndXor(rep.string_iocs || {});

    $("mitre-count-pill").textContent = `${mitre.length} technique${mitre.length === 1 ? "" : "s"}`;
    const mBody = $("overview-mitre-body");
    mBody.innerHTML = mitre.length
      ? mitre
          .map(
            (m) => `<tr>
              <td class="mono">${escapeHtml(m.technique_id)}</td>
              <td>${escapeHtml(m.tactic)}</td>
              <td>${escapeHtml(m.name)}</td>
              <td><span class="badge badge-${escapeHtml(String(m.severity || "low").toLowerCase())}">${escapeHtml(m.severity)}</span></td>
              <td>${escapeHtml(m.source_layer)}</td>
              <td>${escapeHtml(m.evidence)}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="empty-cell">No MITRE ATT&amp;CK indicators triggered.</td></tr>';

    $("die-banner").textContent = `Entropy: ${s.overall_entropy || 0}/8.0 | >=7.5b/B: ${s.high_entropy_gt75_mb || 0} MB | DIE: ${(s.die_protections || []).join(", ") || "None"}`;
    const secBody = $("sections-body");
    const secs = s.sections || [];
    secBody.innerHTML = secs.length
      ? secs
          .map(
            (sec, idx) => `<tr data-sec-idx="${idx}">
              <td class="mono">${escapeHtml(sec.name)}</td>
              <td class="mono">${escapeHtml(sec.va)}</td>
              <td class="mono">${Number(sec.vsize || 0).toLocaleString()}</td>
              <td class="mono">${Number(sec.rsize || 0).toLocaleString()}</td>
              <td class="mono">${escapeHtml(sec.entropy)}</td>
              <td class="mono">${escapeHtml(sec.perms)}</td>
              <td>${escapeHtml(sec.verdict)}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="7" class="empty-cell">No PE sections extracted.</td></tr>';

    secBody.querySelectorAll("tr[data-sec-idx]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const sec = secs[Number(tr.dataset.secIdx)];
        if (sec) $("section-inspector").textContent = sec.inspector_detail || JSON.stringify(sec, null, 2);
      });
    });

    $("headers-banner").textContent = `Sig: ${h.signature_status || "-"} | Imphash: ${h.imphash || "-"} | VUNEs: ${(h.vune_counts || {}).total || 0}`;
    $("headers-json").textContent = JSON.stringify(h, null, 2);
    $("pesieve-banner").textContent = `PE-sieve Status: ${(rep.pesieve || {}).status || "skipped"}`;
    $("pesieve-json").textContent = JSON.stringify(rep.pesieve || {}, null, 2);
    $("sys-json").textContent = JSON.stringify(rep.system_audit || {}, null, 2);

    $("drm-score-val").textContent = String(drmScore);
    $("threat-score-val").textContent = String(score);
    $("drm-list").innerHTML = (drm.drm_indicators || []).length
      ? drm.drm_indicators.map((x) => `<li>${escapeHtml(x)}</li>`).join("")
      : '<li class="empty-cell">None observed</li>';
    $("threat-list").innerHTML = (drm.malware_indicators || []).length
      ? drm.malware_indicators.map((x) => `<li>${escapeHtml(x)}</li>`).join("")
      : '<li class="empty-cell">None observed</li>';
    $("matrix-json").textContent = JSON.stringify(drm, null, 2);

    updateAnatomyDetail(appState.selectedLayer);
  }

  function renderFolder(payload) {
    const f = payload.folder_report || {};
    appState.folderReport = f;
    $("btn-export-menu").disabled = false;
    const stats = f.stats || {};
    const elapsed = f.elapsed_seconds != null ? ` | ${f.elapsed_seconds}s` : "";
    $("folder-banner").textContent = `${f.overall_verdict || "COMPLETED"} | PE: ${stats.pe_files_scanned || 0} | Skipped non-MZ: ${stats.non_mz_skipped || 0} | VUNEs: ${stats.total_vunes_found || 0}${elapsed}`;
    const files = f.files || [];
    $("folder-body").innerHTML = files.length
      ? files
          .map(
            (item) => `<tr data-file-path="${escapeHtml(item.file_path || "")}">
              <td class="mono">${escapeHtml(item.risk_score)}</td>
              <td><span class="badge badge-${escapeHtml(String(item.risk_tier || "low").toLowerCase())}">${escapeHtml(item.risk_tier)}</span></td>
              <td class="mono">${escapeHtml(item.rel_path || item.relative_path || item.file_name)}</td>
              <td>${escapeHtml(item.kind)}</td>
              <td>${escapeHtml(item.signature_status || "-")}</td>
              <td class="mono">${escapeHtml(item.overall_entropy || "-")}</td>
              <td>${escapeHtml((item.findings || []).slice(0, 2).join("; "))}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="7" class="empty-cell">No executable, script, or config files found in directory.</td></tr>';

    $("folder-body").querySelectorAll("tr[data-file-path]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const p = tr.dataset.filePath;
        if (p) {
          $("target-input").value = p;
          showToast("Target selected; double-click row or press RUN AUDIT for full DIE + header analysis");
        }
      });
      tr.addEventListener("dblclick", () => {
        const p = tr.dataset.filePath;
        if (p) {
          $("target-input").value = p;
          switchTab("overview");
          runFullAudit();
        }
      });
    });
    switchTab("folder");
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function runFullAudit() {
    if (!window.pywebview || !window.pywebview.api) return;
    const res = await window.pywebview.api.run_full_audit($("target-input").value, $("pid-input").value, getCustodyInputs());
    if (!res.started && res.message) showToast(res.message);
  }

  async function loadProcesses() {
    if (!window.pywebview || !window.pywebview.api) return;
    $("proc-table-body").innerHTML = '<tr><td colspan="3" class="empty-cell">Enumerating active processes...</td></tr>';
    appState.processes = await window.pywebview.api.list_processes();
    renderProcesses($("proc-filter-input").value);
  }

  function renderProcesses(filter) {
    const q = (filter || "").trim().toLowerCase();
    const rows = appState.processes.filter(
      (p) => !q || String(p.pid).includes(q) || (p.name || "").toLowerCase().includes(q) || (p.exe || "").toLowerCase().includes(q)
    );
    const body = $("proc-table-body");
    body.innerHTML = rows.length
      ? rows
          .slice(0, 250)
          .map(
            (p) => `<tr data-pid="${escapeHtml(p.pid)}" data-exe="${escapeHtml(p.exe || "")}">
              <td class="mono">${escapeHtml(p.pid)}</td>
              <td class="mono">${escapeHtml(p.name)}</td>
              <td class="mono">${escapeHtml(p.exe || "[System / Protected]")}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="3" class="empty-cell">No matching processes found.</td></tr>';

    body.querySelectorAll("tr[data-pid]").forEach((tr) => {
      tr.addEventListener("click", () => {
        $("pid-input").value = tr.dataset.pid;
        if (tr.dataset.exe && !$("target-input").value.trim()) {
          $("target-input").value = tr.dataset.exe;
        }
        $("proc-modal").hidden = true;
        showToast(`Attached PID ${tr.dataset.pid}`);
      });
    });
  }

  // Fast Tutorial Modal (3-step progressive disclosure)
  function setTutorialStep(stepNum) {
    const clamped = Math.max(1, Math.min(3, Number(stepNum || 1)));
    appState.tutorialStep = clamped;
    document.querySelectorAll(".tut-step").forEach((el) => {
      el.classList.toggle("is-active", Number(el.dataset.tutStep) === clamped);
    });
    document.querySelectorAll(".tutorial-step-pane").forEach((el) => {
      el.classList.toggle("is-active", Number(el.dataset.tutPane) === clamped);
    });
    $("btn-tut-prev").disabled = clamped <= 1;
    $("btn-tut-next").hidden = clamped >= 3;
    $("btn-tut-done").hidden = clamped < 3;
  }

  function openTutorial(stepNum) {
    setTutorialStep(stepNum || 1);
    $("tutorial-modal").hidden = false;
  }

  function closeTutorial() {
    $("tutorial-modal").hidden = true;
  }

  async function persistTutorialPref() {
    if (!window.pywebview || !window.pywebview.api) return;
    await window.pywebview.api.save_preferences({
      hide_fast_tutorial: Boolean($("chk-hide-tutorial").checked),
    });
  }

  // External Engine Status Strip & PE-bear Launcher
  function renderEngines(engines) {
    appState.engines = engines || {};
    ["diec", "pe-bear", "pe-sieve64", "upx"].forEach((key) => {
      const pill = $(`eng-pill-${key}`);
      const info = appState.engines[key];
      if (!pill || !info) return;
      pill.textContent = `${info.short_label}: ${info.status}`;
      pill.classList.toggle("is-ready", Boolean(info.available));
      pill.classList.toggle("is-missing", !info.available);
      pill.title = info.available ? `Ready: ${info.path}` : `Missing ${info.exe_name} - click to locate or download`;
    });
    if (appState.activeEngineKey && !$("engine-modal").hidden) {
      openEngineModal(appState.activeEngineKey);
    }
  }

  // v4.2.0: Contextual Unpack Banner, Explainable Evidence Accordion, Strings/XOR, & Unpacker/Carver
  function renderUnpackBanner(opp) {
    const banner = $("unpack-banner");
    if (!opp || !opp.recommended) {
      banner.hidden = true;
      return;
    }
    const reasons = (opp.reasons || []).join("; ") || "Packing or embedded payload indicators detected";
    $("unpack-banner-msg").textContent = `${reasons}. Unpack or carve inside isolated quarantine and re-audit.`;
    banner.hidden = false;
  }

  function renderEvidenceFindings(findings) {
    const list = $("why-flagged-list");
    const items = Array.isArray(findings) ? findings : [];
    $("evidence-count-pill").textContent = `${items.length} finding${items.length === 1 ? "" : "s"}`;
    if (!items.length) {
      list.innerHTML = '<div class="empty-cell">No explainable evidence cards generated yet.</div>';
      return;
    }
    list.innerHTML = items
      .map((f, idx) => {
        const sev = String(f.severity || "INFO").toLowerCase();
        const openCls = idx === 0 ? " is-open" : "";
        const evHtml = (f.evidence || []).map((e) => `<li>${escapeHtml(e)}</li>`).join("");
        return `<div class="ev-card sev-${escapeHtml(sev)}${openCls}">
          <button type="button" class="ev-head">
            <span>${escapeHtml(f.title)}</span>
            <span class="ev-head-meta">
              <span class="badge badge-${escapeHtml(sev)}">${escapeHtml(f.severity)}</span>
              <span class="pill mono">${escapeHtml(f.mitre_id || "NONE")}</span>
            </span>
          </button>
          <div class="ev-body">
            <p>${escapeHtml(f.why_suspicious)}</p>
            <div class="eyebrow">Concrete Forensic Evidence</div>
            <ul class="ev-list">${evHtml}</ul>
            <div class="ev-fp"><strong>False-Positive Calibration:</strong> ${escapeHtml(f.false_positive_context)}</div>
          </div>
        </div>`;
      })
      .join("");

    list.querySelectorAll(".ev-head").forEach((btn) => {
      btn.addEventListener("click", () => {
        btn.parentElement.classList.toggle("is-open");
      });
    });
  }

  function renderStringsAndXor(iocs) {
    appState.stringIocs = iocs || { items: [], xor_detections: [] };
    renderFilteredIocs();

    const xors = appState.stringIocs.xor_detections || [];
    $("xor-count-pill").textContent = `${xors.length} XOR hit${xors.length === 1 ? "" : "s"}`;
    const xBody = $("xor-table-body");
    xBody.innerHTML = xors.length
      ? xors
          .map(
            (x) => `<tr>
              <td class="mono">${escapeHtml(x.key_hex)}</td>
              <td class="mono">${escapeHtml(x.section)}</td>
              <td class="mono">${escapeHtml(x.file_offset)}</td>
              <td class="mono">${escapeHtml(x.marker)}</td>
              <td class="mono">${escapeHtml(x.decoded_preview)}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="5" class="empty-cell">No single-byte XOR obfuscated markers detected.</td></tr>';
  }

  function renderFilteredIocs() {
    const allItems = (appState.stringIocs && appState.stringIocs.items) || [];
    const catFilter = $("ioc-cat-filter").value;
    const query = $("ioc-search-input").value.trim().toLowerCase();
    const filtered = allItems.filter((it) => {
      if (catFilter !== "all" && it.category !== catFilter) return false;
      if (!query) return true;
      return (
        String(it.value || "").toLowerCase().includes(query) ||
        String(it.rule || "").toLowerCase().includes(query) ||
        String(it.offset || "").toLowerCase().includes(query)
      );
    });
    $("ioc-count-pill").textContent = `${filtered.length} / ${allItems.length} IOCs`;
    const body = $("ioc-table-body");
    body.innerHTML = filtered.length
      ? filtered
          .map(
            (it) => `<tr>
              <td class="mono">${escapeHtml(it.category)}</td>
              <td class="mono">${escapeHtml(it.encoding)} @ ${escapeHtml(it.offset)}</td>
              <td>${escapeHtml(it.rule)}</td>
              <td class="mono">${escapeHtml(it.value)}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="empty-cell">No matching IOC strings extracted.</td></tr>';
  }

  function inspectTargetInVexa(path) {
    if (!path) return;
    $("target-input").value = path;
    switchTab("overview");
    runFullAudit();
  }

  async function inspectInPebear(path) {
    if (!window.pywebview || !window.pywebview.api) return;
    const res = await window.pywebview.api.open_pebear(path || "");
    if (res && res.ok) showToast("Launched PE-bear on quarantined payload");
    else if (res && res.missing) openEngineModal("pe-bear");
    else if (res && res.message) showToast(res.message);
  }

  function renderUnpackResult(res) {
    if (!res || !res.ok) {
      if (res && res.missing) openEngineModal(res.engine || "upx");
      if (res && res.message) showToast(res.message);
      return;
    }
    appState.unpackedPath = res.unpacked_path || "";
    const diff = res.diff || {};
    $("unpack-path-pill").textContent = res.unpacked_path || "Unpacked";
    $("diff-entropy").textContent = `${diff.entropy_before} -> ${diff.entropy_after} (delta ${diff.entropy_delta})`;
    $("diff-apis-count").textContent = `${diff.api_count_before} -> ${diff.api_count_after} (+${(diff.newly_revealed_apis || []).length} new)`;
    $("diff-findings-count").textContent = `${(diff.newly_revealed_findings || []).length} new high/critical`;
    $("btn-inspect-unpacked").disabled = !appState.unpackedPath;
    $("btn-pebear-unpacked").disabled = !appState.unpackedPath;
    $("diff-details-pre").textContent = JSON.stringify(diff, null, 2);
    switchTab("unpacker");
    showToast("Static UPX unpack & re-audit complete");
  }

  function renderCarveResult(res) {
    const items = (res && res.carved_payloads) || [];
    $("carve-count-pill").textContent = `${items.length} carved`;
    const body = $("carve-table-body");
    body.innerHTML = items.length
      ? items
          .map(
            (c) => `<tr>
              <td class="mono">${escapeHtml(c.type)}</td>
              <td class="mono">${escapeHtml(c.region)}</td>
              <td class="mono">${escapeHtml(c.offset)}</td>
              <td class="mono">${Number(c.size_bytes || 0).toLocaleString()}</td>
              <td class="mono">${escapeHtml(c.filename)}</td>
              <td>
                <div class="btn-group">
                  <button type="button" class="btn btn-primary btn-sm carve-inspect" data-path="${escapeHtml(c.carved_path || "")}">Inspect in VEXA</button>
                  <button type="button" class="btn btn-secondary btn-sm carve-pebear" data-path="${escapeHtml(c.carved_path || "")}">PE-bear</button>
                </div>
              </td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="empty-cell">No embedded PEs, ZIPs, or scripts found in overlay or .rsrc.</td></tr>';

    body.querySelectorAll(".carve-inspect").forEach((b) => {
      b.addEventListener("click", () => inspectTargetInVexa(b.dataset.path));
    });
    body.querySelectorAll(".carve-pebear").forEach((b) => {
      b.addEventListener("click", () => inspectInPebear(b.dataset.path));
    });
    switchTab("unpacker");
  }

  function renderDynamicUnpackResult(res) {
    if (!res || !res.ok) {
      if (res && res.missing) openEngineModal(res.engine || "pe-sieve64");
      if (res && res.message) showToast(res.message);
      return;
    }
    const items = res.dumped_payloads || [];
    $("dyn-count-pill").textContent = `${items.length} dumped`;
    const body = $("dyn-table-body");
    body.innerHTML = items.length
      ? items
          .map(
            (d) => `<tr>
              <td class="mono">${escapeHtml(d.rel_path || d.filename)}</td>
              <td class="mono">${Number(d.size_bytes || 0).toLocaleString()}</td>
              <td class="mono">${escapeHtml(d.sha256)}</td>
              <td>
                <div class="btn-group">
                  <button type="button" class="btn btn-primary btn-sm dyn-inspect" data-path="${escapeHtml(d.path || "")}">Re-Audit in VEXA</button>
                  <button type="button" class="btn btn-secondary btn-sm dyn-pebear" data-path="${escapeHtml(d.path || "")}">PE-bear</button>
                </div>
              </td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="empty-cell">No modified/implanted payloads dumped by PE-sieve for this PID.</td></tr>';

    body.querySelectorAll(".dyn-inspect").forEach((b) => {
      b.addEventListener("click", () => inspectTargetInVexa(b.dataset.path));
    });
    body.querySelectorAll(".dyn-pebear").forEach((b) => {
      b.addEventListener("click", () => inspectInPebear(b.dataset.path));
    });
    switchTab("unpacker");
  }

  function openEngineModal(engineKey) {
    const info = (appState.engines || {})[engineKey];
    if (!info) return;
    appState.activeEngineKey = engineKey;
    $("engine-modal-title").textContent = `${info.display_name} (${info.exe_name})`;
    $("engine-modal-status").textContent = info.available ? "READY" : "MISSING (Setup Required)";
    $("engine-modal-author").textContent = `${info.author} (${info.license})`;
    $("engine-modal-path").textContent = info.path || `Not found inside bin/ (expected ${info.exe_name})`;
    $("engine-modal").hidden = false;
  }

  function closeEngineModal() {
    $("engine-modal").hidden = true;
    appState.activeEngineKey = null;
  }

  async function launchPebear() {
    if (!window.pywebview || !window.pywebview.api) return;
    const res = await window.pywebview.api.open_pebear($("target-input").value);
    if (res && res.ok) {
      showToast(res.mode === "target" ? "Launched PE-bear with loaded target" : "Launched PE-bear (standalone)");
    } else if (res && res.missing) {
      const updated = await window.pywebview.api.get_engine_status();
      renderEngines(updated);
      openEngineModal("pe-bear");
      showToast(res.message || "PE-bear.exe not found");
    } else if (res && res.message) {
      showToast(res.message);
    }
  }

  // Callbacks pushed by Python bridge
  window.vexaOnEnginesUpdated = renderEngines;
  window.vexaOnProgress = (ev) => {
    $("status-message").textContent = ev.message || "";
    $("status-pct").textContent = `${Math.round(ev.percent || 0)}%`;
    $("progress-fill").style.width = `${ev.percent || 0}%`;
    const cancelBtn = $("btn-cancel-scan");
    cancelBtn.hidden = !ev.active;
    if (ev.active) cancelBtn.disabled = false;

    document.querySelectorAll("#stepper-track .step").forEach((el) => {
      const idx = Number(el.dataset.step);
      el.classList.toggle("is-done", ev.stage > idx || (!ev.active && ev.percent >= 100));
      el.classList.toggle("is-active", ev.active && ev.stage === idx);
    });
  };
  window.vexaOnAuditComplete = renderAudit;
  window.vexaOnFolderComplete = renderFolder;
  window.vexaOnUnpackComplete = renderUnpackResult;
  window.vexaOnCarveComplete = renderCarveResult;
  window.vexaOnDynamicUnpackComplete = renderDynamicUnpackResult;
  window.vexaOnError = (err) => showToast(err.message || "Forensic error occurred");
  window.vexaOnIdle = () => {
    $("btn-cancel-scan").hidden = true;
  };
  window.vexaOnFileDropped = (info) => {
    if (info && info.path) {
      $("target-input").value = info.path;
      showToast(`Loaded target: ${info.path}`);
      if (info.is_dir) {
        const deepDie = Boolean($("chk-deep-die").checked);
        window.pywebview.api.run_folder_triage(info.path, deepDie);
      } else {
        runFullAudit();
      }
    }
  };

  function bindEvents() {
    document.querySelectorAll("#tab-bar .tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll(".iso-layer").forEach((g) => {
      const idx = Number(g.dataset.layer);
      g.addEventListener("mouseenter", () => updateAnatomyDetail(idx));
      g.addEventListener("click", () => updateAnatomyDetail(idx));
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") updateAnatomyDetail(idx);
      });
    });

    $("btn-browse").addEventListener("click", async () => {
      const res = await window.pywebview.api.browse_pe();
      if (res && res.path) $("target-input").value = res.path;
    });

    $("btn-batch-triage").addEventListener("click", async () => {
      const res = await window.pywebview.api.browse_folder();
      if (res && res.path) {
        $("target-input").value = res.path;
        const deepDie = Boolean($("chk-deep-die").checked);
        window.pywebview.api.run_folder_triage(res.path, deepDie);
      }
    });

    $("btn-run-audit").addEventListener("click", runFullAudit);
    $("target-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runFullAudit();
    });

    $("btn-cancel-scan").addEventListener("click", async () => {
      if (!window.pywebview || !window.pywebview.api) return;
      $("btn-cancel-scan").disabled = true;
      await window.pywebview.api.cancel_scan();
    });

    document.querySelectorAll(".layer-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const res = await window.pywebview.api.run_single_layer(Number(btn.dataset.layer), $("target-input").value, $("pid-input").value);
        if (!res.started && res.message) showToast(res.message);
      });
    });

    $("btn-pick-proc").addEventListener("click", () => {
      $("proc-modal").hidden = false;
      loadProcesses();
    });
    $("btn-close-proc").addEventListener("click", () => {
      $("proc-modal").hidden = true;
    });
    $("btn-refresh-proc").addEventListener("click", loadProcesses);
    $("proc-filter-input").addEventListener("input", (e) => renderProcesses(e.target.value));

    $("btn-guide").addEventListener("click", () => openTutorial(1));
    $("btn-close-tutorial").addEventListener("click", closeTutorial);
    $("btn-tut-done").addEventListener("click", async () => {
      await persistTutorialPref();
      closeTutorial();
    });
    $("btn-tut-prev").addEventListener("click", () => setTutorialStep(appState.tutorialStep - 1));
    $("btn-tut-next").addEventListener("click", () => setTutorialStep(appState.tutorialStep + 1));
    $("chk-hide-tutorial").addEventListener("change", persistTutorialPref);
    document.querySelectorAll(".tut-step").forEach((btn) => {
      btn.addEventListener("click", () => setTutorialStep(Number(btn.dataset.tutStep)));
    });

    $("btn-credits").addEventListener("click", () => {
      $("credits-modal").hidden = false;
    });
    $("btn-close-credits").addEventListener("click", () => {
      $("credits-modal").hidden = true;
    });
    document.querySelectorAll(".ext-link").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (window.pywebview && window.pywebview.api && btn.dataset.url) {
          await window.pywebview.api.open_external_url(btn.dataset.url);
        }
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "F1") {
        e.preventDefault();
        openTutorial(1);
      } else if (e.key === "Escape") {
        $("proc-modal").hidden = true;
        $("tutorial-modal").hidden = true;
        $("credits-modal").hidden = true;
        $("vm-confirm-modal").hidden = true;
        closeEngineModal();
      }
    });

    const isoUnpack = $("iso-unpacker-node");
    if (isoUnpack) {
      isoUnpack.addEventListener("click", () => switchTab("unpacker"));
      isoUnpack.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") switchTab("unpacker");
      });
    }
    $("btn-banner-carve").addEventListener("click", () => switchTab("unpacker"));
    $("btn-banner-unpack").addEventListener("click", async () => {
      const p = $("target-input").value;
      const opp = appState.report && appState.report.unpack_opportunities;
      if (opp && opp.upx_detected) {
        const res = await window.pywebview.api.run_static_unpack_upx(p);
        if (!res.started && res.message) showToast(res.message);
      } else {
        const res = await window.pywebview.api.run_carve_payloads(p);
        if (!res.started && res.message) showToast(res.message);
      }
    });
    $("btn-upx-unpack").addEventListener("click", async () => {
      const res = await window.pywebview.api.run_static_unpack_upx($("target-input").value);
      if (!res.started && res.message) showToast(res.message);
    });
    $("btn-carve-payloads").addEventListener("click", async () => {
      const res = await window.pywebview.api.run_carve_payloads($("target-input").value);
      if (!res.started && res.message) showToast(res.message);
    });
    $("btn-inspect-unpacked").addEventListener("click", () => inspectTargetInVexa(appState.unpackedPath));
    $("btn-pebear-unpacked").addEventListener("click", () => inspectInPebear(appState.unpackedPath));

    $("btn-dyn-unpack").addEventListener("click", () => {
      const pid = $("pid-input").value.trim();
      if (!pid || !/^\d+$/.test(pid) || Number(pid) <= 0) {
        showToast("Attach a live running PID via PICK PROC first.");
        return;
      }
      $("vm-confirm-pid").textContent = pid;
      $("vm-confirm-modal").hidden = false;
    });
    $("btn-vm-confirm-close").addEventListener("click", () => { $("vm-confirm-modal").hidden = true; });
    $("btn-vm-confirm-cancel").addEventListener("click", () => { $("vm-confirm-modal").hidden = true; });
    $("btn-vm-confirm-run").addEventListener("click", async () => {
      $("vm-confirm-modal").hidden = true;
      const res = await window.pywebview.api.run_dynamic_unpack($("pid-input").value);
      if (!res.started && res.message) showToast(res.message);
    });

    $("ioc-cat-filter").addEventListener("change", renderFilteredIocs);
    $("ioc-search-input").addEventListener("input", renderFilteredIocs);

    $("btn-copy-sha256").addEventListener("click", async () => {
      const sha = $("custody-sha256").textContent.trim();
      const res = await window.pywebview.api.copy_to_clipboard(sha);
      showToast(res.ok ? "SHA-256 copied to clipboard" : res.message || "Copy failed");
    });

    $("btn-topbar-pebear").addEventListener("click", launchPebear);
    $("btn-open-pebear").addEventListener("click", launchPebear);
    const isoPebear = $("iso-pebear-launch");
    if (isoPebear) {
      isoPebear.addEventListener("click", launchPebear);
      isoPebear.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") launchPebear();
      });
    }
    document.querySelectorAll(".iso-pebear-trigger").forEach((el) => {
      el.addEventListener("click", launchPebear);
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") launchPebear();
      });
    });

    document.querySelectorAll(".engine-pill").forEach((pill) => {
      pill.addEventListener("click", () => openEngineModal(pill.dataset.engine));
    });
    $("btn-close-engine").addEventListener("click", closeEngineModal);
    $("btn-engine-locate").addEventListener("click", async () => {
      if (!window.pywebview || !window.pywebview.api || !appState.activeEngineKey) return;
      const res = await window.pywebview.api.locate_engine_executable(appState.activeEngineKey);
      if (res && res.engines) renderEngines(res.engines);
      if (res && res.ok) showToast(`Saved ${appState.activeEngineKey} path`);
      else if (res && !res.cancelled && res.message) showToast(res.message);
    });
    $("btn-engine-release").addEventListener("click", async () => {
      const info = (appState.engines || {})[appState.activeEngineKey];
      if (info && info.release_url && window.pywebview && window.pywebview.api) {
        await window.pywebview.api.open_external_url(info.release_url);
      }
    });

    const drop = $("export-dropdown");
    $("btn-export-menu").addEventListener("click", () => {
      drop.classList.toggle("is-open");
    });
    document.addEventListener("click", (e) => {
      if (!drop.contains(e.target)) drop.classList.remove("is-open");
    });
    document.querySelectorAll(".dropdown-item").forEach((btn) => {
      btn.addEventListener("click", async () => {
        drop.classList.remove("is-open");
        const res = await window.pywebview.api.export_report(btn.dataset.export, getCustodyInputs());
        if (res.ok) showToast(`Saved: ${res.path}`);
        else if (!res.cancelled && res.message) showToast(res.message);
      });
    });

    const dz = $("target-dropzone");
    ["dragenter", "dragover"].forEach((ev) => {
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.add("is-drag-over");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.remove("is-drag-over");
      });
    });
  }

  window.addEventListener("pywebviewready", async () => {
    if (window.pywebview && window.pywebview.api) {
      const st = await window.pywebview.api.get_initial_state();
      if (st && st.custody) {
        $("custody-case").value = st.custody.case_id || "";
        $("custody-examiner").value = st.custody.examiner || "";
        $("custody-utc").value = st.custody.acquisition_utc || "";
      }
      if (st && st.engines) {
        renderEngines(st.engines);
      }
      const prefs = (st && st.prefs) || {};
      $("chk-hide-tutorial").checked = Boolean(prefs.hide_fast_tutorial);
      if (!prefs.hide_fast_tutorial) {
        openTutorial(1);
      }
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    initLenis();
    bindEvents();
    updateAnatomyDetail(1);
  });
})();
