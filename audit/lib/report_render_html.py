"""HTML report renderer: Markdown-to-HTML conversion, CSS, and CSP wrapper.

Imported by the ``report_render`` compatibility facade.
"""
from __future__ import annotations

import base64
import hashlib
import html
import math
import re
from typing import Any, Callable

from . import common as C
from . import remediation_examples as REMEX
from .report_render_common import (
    _CODE_SPAN,
    _REMEX_INSECURE_LABEL,
    _REMEX_INTRO_PREFIX,
    _REMEX_SECURE_LABEL,
    _branding_fields,
    _logo_data_uri,
)
from .report_render_md import render_markdown

_SEV_BADGE_RE = re.compile(
    r"^\*\*Severity:\*\*\s*(Critical|High|Medium|Low|Informational|Info)\b",
    re.IGNORECASE,
)
_CONF_BADGE_RE = re.compile(
    r"^\*\*Confidence:\*\*\s*(confirmed|likely|potential|refuted)\b",
    re.IGNORECASE,
)
_ID_FIELD_RE = re.compile(r"^\*\*ID:\*\*\s*(.+)$")
_MASVS_FIELD_RE = re.compile(r"^\*\*MASVS:\*\*\s*(.+)$")
_CWE_FIELD_RE = re.compile(r"^\*\*CWE:\*\*\s*(.+)$")
_LOCATION_FIELD_RE = re.compile(r"^\*\*Location:\*\*\s*(.+)$")
_KIND_FIELD_RE = re.compile(r"^\*\*Kind:\*\*\s*(.+)$", re.IGNORECASE)
_VERIF_STATE_FIELD_RE = re.compile(r"^\*\*Verification:\*\*\s*(.+)$", re.IGNORECASE)
_EVIDENCE_QUALITY_FIELD_RE = re.compile(r"^\*\*Evidence Quality:\*\*\s*(.+)$", re.IGNORECASE)
_EXPLOITABILITY_FIELD_RE = re.compile(r"^\*\*Exploitability:\*\*\s*(.+)$", re.IGNORECASE)
_MASVS_DOMAIN_RE = re.compile(r"^(MASVS-[A-Z]+)-\d+$", re.IGNORECASE)

_SEMANTICS_KIND_TOKENS = frozenset({"defect", "indicator", "control", "coverage", "lead"})
_SEMANTICS_VERIF_TOKENS = frozenset({
    "unverified", "verified", "manually_validated", "manually_refuted",
    "needs_review", "refuted", "corroborated",
})
_SEMANTICS_QUALITY_TOKENS = frozenset({"high", "medium", "low", "strong", "moderate", "weak"})
_SEMANTICS_EXPL_TOKENS = frozenset({
    "proven", "likely", "possible", "unknown", "not-applicable", "not_applicable",
})

_SEV_CHART_COLORS: tuple[tuple[str, str, str], ...] = (
    ("critical", "Critical", "#b60205"),
    ("high", "High", "#d93f0b"),
    ("medium", "Medium", "#dbab09"),
    ("low", "Low", "#0e8a16"),
    ("informational", "Info", "#6a737d"),
)
_SVG_DOMAIN_CAP = 8
_MORE_PARA_RE = re.compile(r"^\*\*More:\*\*\s*(.+)$")
_FIELD_LABEL_RE = re.compile(r"^\*\*([A-Za-z][A-Za-z0-9 /-]*):\*\*\s*(.*)$")

_LONG_SNIPPET_CHARS = 180
_LONG_SNIPPET_LINES = 4
_COLLAPSE_MORE_COUNT = 2

# Analyst triage dispositions offered by the per-card controls.  The inline
# script whitelists exactly these values (in this order); anything else in an
# imported snapshot is rejected entry-by-entry.
_TRIAGE_DISPOSITIONS: tuple[tuple[str, str], ...] = (
    ("reviewed", "Reviewed"),
    ("fixed", "Fixed"),
    ("false_positive", "False positive"),
    ("risk_accepted", "Risk accepted"),
)

# Upper bound for one triage note, enforced identically by the note input's
# maxlength, the save handler, and import normalization.
_TRIAGE_NOTE_MAX_CHARS = 500

_SEVERITY_FILTERS: tuple[tuple[str, str], ...] = (
    ("critical", "Critical"),
    ("high", "High"),
    ("medium", "Medium"),
    ("low", "Low"),
    ("informational", "Info"),
)

# Static client-side enhancement script. It contains no app-derived data and
# uses only textContent, dataset, hidden, and classList — never innerHTML or
# dynamic code evaluation — so its exact SHA-256 hash can pin script-src.
_FILTER_SCRIPT = """(function () {
  "use strict";
  document.documentElement.classList.add("js-enabled");
  var cards = Array.prototype.slice.call(document.querySelectorAll(".finding-card"));
  var toggles = Array.prototype.slice.call(document.querySelectorAll(".sev-toggle"));
  var search = document.getElementById("finding-search");
  var confFilter = document.getElementById("confidence-filter");
  var masvsFilter = document.getElementById("masvs-filter");
  var verifFilter = document.getElementById("verification-filter");
  var verifWrap = document.getElementById("verification-filter-wrap");
  var status = document.getElementById("filter-status");
  var emptyMsg = document.getElementById("no-matches-msg");
  var expandBtn = document.getElementById("expand-all-btn");
  var collapseBtn = document.getElementById("collapse-all-btn");
  var resetBtn = document.getElementById("reset-filters-btn");
  var countNodes = Array.prototype.slice.call(document.querySelectorAll("[data-count-for]"));

  var sevCounts = {};
  var masvsDomains = {};
  var verifStates = {};
  cards.forEach(function (card) {
    var sev = card.dataset.severity || "unknown";
    sevCounts[sev] = (sevCounts[sev] || 0) + 1;
    var dom = (card.dataset.masvs || "").trim();
    if (dom) {
      masvsDomains[dom] = true;
    }
    var vs = (card.dataset.verification || "").trim();
    if (vs) {
      verifStates[vs] = true;
    }
  });
  countNodes.forEach(function (node) {
    var sev = node.dataset.countFor || "";
    node.textContent = " (" + (sevCounts[sev] || 0) + ")";
  });
  function populateSelect(sel, values) {
    if (!sel) {
      return;
    }
    Object.keys(values).sort().forEach(function (val) {
      var opt = document.createElement("option");
      opt.value = val;
      opt.textContent = val;
      sel.appendChild(opt);
    });
  }
  populateSelect(masvsFilter, masvsDomains);
  var verifKeys = Object.keys(verifStates);
  if (verifKeys.length > 0) {
    populateSelect(verifFilter, verifStates);
    if (verifWrap) {
      verifWrap.hidden = false;
    }
  }

  function applyFilters() {
    var toggleVals = {};
    var allowed = {};
    toggles.forEach(function (cb) {
      toggleVals[cb.value] = true;
      if (cb.checked) {
        allowed[cb.value] = true;
      }
    });
    var query = search ? search.value.trim().toLowerCase() : "";
    var wantConf = confFilter ? confFilter.value : "";
    var wantMasvs = masvsFilter ? masvsFilter.value : "";
    var wantVerif = verifFilter ? verifFilter.value : "";
    var visible = 0;
    cards.forEach(function (card) {
      var sev = card.dataset.severity || "unknown";
      var sevOk = !toggleVals[sev] || Boolean(allowed[sev]);
      var hay = (card.dataset.search || "").toLowerCase();
      var textOk = !query || hay.indexOf(query) !== -1;
      var confOk = !wantConf || (card.dataset.confidence || "") === wantConf;
      var masvsOk = !wantMasvs || (card.dataset.masvs || "") === wantMasvs;
      var verifOk = !wantVerif || (card.dataset.verification || "") === wantVerif;
      var show = sevOk && textOk && confOk && masvsOk && verifOk;
      card.hidden = !show;
      if (show) {
        visible += 1;
      }
    });
    if (status) {
      status.textContent = "Showing " + visible + " of " + cards.length + " finding(s)";
    }
    if (emptyMsg) {
      emptyMsg.hidden = !(cards.length > 0 && visible === 0);
    }
  }

  toggles.forEach(function (cb) {
    cb.addEventListener("change", applyFilters);
  });
  if (search) {
    search.addEventListener("input", applyFilters);
  }
  [confFilter, masvsFilter, verifFilter].forEach(function (sel) {
    if (sel) {
      sel.addEventListener("change", applyFilters);
    }
  });
  if (expandBtn) {
    expandBtn.addEventListener("click", function () {
      document.querySelectorAll(".finding-card details").forEach(function (d) {
        d.open = true;
      });
    });
  }
  if (collapseBtn) {
    collapseBtn.addEventListener("click", function () {
      document.querySelectorAll(".finding-card details.finding-disclosure").forEach(function (d) {
        d.open = false;
      });
      document.querySelectorAll(".finding-card details.finding-details").forEach(function (d) {
        d.open = false;
      });
    });
  }
  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      toggles.forEach(function (cb) {
        cb.checked = true;
      });
      if (search) {
        search.value = "";
      }
      [confFilter, masvsFilter, verifFilter].forEach(function (sel) {
        if (sel) {
          sel.value = "";
        }
      });
      applyFilters();
    });
  }

  var printSnapshot = null;
  window.addEventListener("beforeprint", function () {
    if (printSnapshot) {
      return;
    }
    var allDetails = Array.prototype.slice.call(document.querySelectorAll(".finding-card details"));
    printSnapshot = allDetails.map(function (d) {
      var prev = d.open;
      d.open = true;
      return { el: d, open: prev };
    });
  });
  window.addEventListener("afterprint", function () {
    if (!printSnapshot) {
      return;
    }
    printSnapshot.forEach(function (item) {
      item.el.open = item.open;
    });
    printSnapshot = null;
  });

  var TRIAGE_DISPOSITIONS = ["reviewed", "fixed", "false_positive", "risk_accepted"];
  var TRIAGE_DISPOSITION_LABELS = {
    reviewed: "Reviewed",
    fixed: "Fixed",
    false_positive: "False positive",
    risk_accepted: "Risk accepted"
  };
  var TRIAGE_NOTE_MAX = 500;
  var TRIAGE_ID_RE = /^[0-9a-f]{16}(-\\d+)?$/;
  var triagePanel = document.querySelector("[data-triage-report]");
  var triageReportKey = triagePanel ? triagePanel.dataset.triageReport || "report" : "report";
  var triageStorageKey = "secaudit-triage:" + triageReportKey;
  var triageSummary = document.getElementById("triage-summary");
  var triageStatus = document.getElementById("triage-status");
  var triageExportBtn = document.getElementById("triage-export-btn");
  var triageExportWrap = document.getElementById("triage-export-wrap");
  var triageExportBox = document.getElementById("triage-export-box");
  var triageImportInput = document.getElementById("triage-import-input");
  var triageState = {};

  function setTriageStatus(message) {
    if (triageStatus) {
      triageStatus.textContent = message;
    }
  }

  function normalizeTriageEntry(entry) {
    if (!entry || typeof entry !== "object") {
      return null;
    }
    var disposition = entry.disposition == null ? "" : entry.disposition;
    if (typeof disposition !== "string") {
      return null;
    }
    if (disposition !== "" && TRIAGE_DISPOSITIONS.indexOf(disposition) === -1) {
      return null;
    }
    var note = entry.note == null ? "" : entry.note;
    if (typeof note !== "string") {
      return null;
    }
    note = Array.from(note).slice(0, TRIAGE_NOTE_MAX).join("");
    var updatedAt = entry.updated_at == null ? "" : entry.updated_at;
    if (typeof updatedAt !== "string") {
      return null;
    }
    if (!disposition && !note) {
      return null;
    }
    return { disposition: disposition, note: note, updated_at: updatedAt };
  }

  function normalizeTriageState(raw) {
    var state = {};
    var rejected = 0;
    if (!raw || typeof raw !== "object") {
      return { state: state, rejected: 1 };
    }
    if (Array.isArray(raw)) {
      return { state: state, rejected: 1 };
    }
    var entries = raw.findings && typeof raw.findings === "object" ? raw.findings : raw;
    if (Array.isArray(entries)) {
      return { state: state, rejected: entries.length };
    }
    Object.keys(entries).forEach(function (id) {
      if (!TRIAGE_ID_RE.test(id)) {
        rejected += 1;
        return;
      }
      var normalized = normalizeTriageEntry(entries[id]);
      if (!normalized) {
        rejected += 1;
        return;
      }
      state[id] = normalized;
    });
    return { state: state, rejected: rejected };
  }

  function mergeTriageState(current, incoming) {
    var merged = {};
    Object.keys(current).forEach(function (id) {
      merged[id] = current[id];
    });
    Object.keys(incoming).forEach(function (id) {
      merged[id] = incoming[id];
    });
    return merged;
  }

  function loadTriageState() {
    try {
      var rawText = window.localStorage.getItem(triageStorageKey);
      if (!rawText) {
        return {};
      }
      return normalizeTriageState(JSON.parse(rawText)).state;
    } catch (err) {
      return {};
    }
  }

  function persistTriageState() {
    try {
      window.localStorage.setItem(triageStorageKey, JSON.stringify(triageState));
    } catch (err) {
      return;
    }
  }

  function applyTriageState() {
    var triaged = 0;
    var total = 0;
    cards.forEach(function (card) {
      var id = card.dataset.triageId || "";
      var select = card.querySelector(".triage-disposition");
      var noteInput = card.querySelector(".triage-note");
      var badge = card.querySelector("[data-triage-badge]");
      if (!id) {
        return;
      }
      total += 1;
      var entry = triageState[id] || null;
      if (entry) {
        triaged += 1;
      }
      if (select) {
        select.value = entry ? entry.disposition : "";
      }
      if (noteInput && document.activeElement !== noteInput) {
        noteInput.value = entry ? entry.note : "";
      }
      if (badge) {
        if (entry && entry.disposition) {
          badge.textContent = TRIAGE_DISPOSITION_LABELS[entry.disposition] || entry.disposition;
          badge.dataset.disposition = entry.disposition;
          badge.hidden = false;
        } else {
          badge.textContent = "";
          delete badge.dataset.disposition;
          badge.hidden = true;
        }
      }
      if (entry) {
        card.dataset.triage = entry.disposition || "note";
      } else {
        delete card.dataset.triage;
      }
    });
    if (triageSummary) {
      triageSummary.textContent = "Triage: " + triaged + " of " + total + " finding(s) triaged";
    }
  }

  cards.forEach(function (card) {
    var id = card.dataset.triageId || "";
    var select = card.querySelector(".triage-disposition");
    var noteInput = card.querySelector(".triage-note");
    var saveBtn = card.querySelector(".triage-save");
    if (!id || !select || !noteInput || !saveBtn) {
      return;
    }
    saveBtn.addEventListener("click", function () {
      var disposition = select.value || "";
      var note = Array.from(String(noteInput.value || "")).slice(0, TRIAGE_NOTE_MAX).join("");
      if (!disposition && !note) {
        delete triageState[id];
        setTriageStatus("Triage cleared for this finding.");
      } else {
        triageState[id] = {
          disposition: disposition,
          note: note,
          updated_at: new Date().toISOString()
        };
        setTriageStatus("Triage saved.");
      }
      persistTriageState();
      applyTriageState();
    });
  });

  if (triageExportBtn && triageExportWrap && triageExportBox) {
    triageExportBtn.addEventListener("click", function () {
      var snapshot = {
        format: "secaudit-triage",
        version: 1,
        report: triageReportKey,
        exported_at: new Date().toISOString(),
        findings: triageState
      };
      triageExportBox.value = JSON.stringify(snapshot, null, 2);
      triageExportWrap.hidden = false;
      triageExportBox.focus();
      triageExportBox.select();
    });
  }

  if (triageImportInput) {
    triageImportInput.addEventListener("change", function () {
      var file = triageImportInput.files && triageImportInput.files[0];
      if (!file) {
        return;
      }
      var reader = new FileReader();
      reader.addEventListener("load", function () {
        var parsed;
        try {
          parsed = JSON.parse(String(reader.result || ""));
        } catch (err) {
          setTriageStatus("Import failed: file is not valid JSON; nothing imported.");
          triageImportInput.value = "";
          return;
        }
        var normalized = normalizeTriageState(parsed);
        var imported = Object.keys(normalized.state).length;
        triageState = mergeTriageState(triageState, normalized.state);
        persistTriageState();
        applyTriageState();
        setTriageStatus(
          "Imported " + imported + (imported === 1 ? " entry" : " entries") +
          "; ignored " + normalized.rejected + " invalid."
        );
        triageImportInput.value = "";
      });
      reader.readAsText(file);
    });
  }

  triageState = loadTriageState();
  applyTriageState();

  applyFilters();
})();"""

_SCRIPT_SHA256 = base64.b64encode(
    hashlib.sha256(_FILTER_SCRIPT.encode("utf-8")).digest()
).decode("ascii")

_CSP_POLICY = (
    "default-src 'none'; "
    f"script-src 'sha256-{_SCRIPT_SHA256}'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

_STYLESHEET = """\
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #24292e;
  --muted: #57606a;
  --surface: #f6f8fa;
  --surface-alt: #f8f9fb;
  --card-bg: #ffffff;
  --border: #dfe2e5;
  --border-subtle: #eaecef;
  --link: #0366d6;
  --code-bg: rgba(27, 31, 35, 0.06);
  --focus: #0969da;
  --btn-bg: #ffffff;
  --btn-hover: #f3f4f6;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --fg: #e6edf3;
    --muted: #8b949e;
    --surface: #161b22;
    --surface-alt: #13181f;
    --card-bg: #11161d;
    --border: #30363d;
    --border-subtle: #21262d;
    --link: #58a6ff;
    --code-bg: rgba(110, 118, 129, 0.28);
    --focus: #58a6ff;
    --btn-bg: #21262d;
    --btn-hover: #30363d;
  }
}
* { box-sizing: border-box; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.6;
  color: var(--fg);
  background-color: var(--bg);
  max-width: 1080px;
  margin: 32px auto;
  padding: 0 20px 48px;
}
a { color: var(--link); }
h1, h2, h3, h4, h5 {
  border-bottom: 1px solid var(--border-subtle);
  padding-bottom: 0.3em;
  margin-top: 24px;
  margin-bottom: 14px;
  overflow-wrap: anywhere;
}
.report-logo {
  margin: 0 0 16px;
}
.report-logo img {
  max-height: 96px;
  max-width: 280px;
  height: auto;
}
nav.toc {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 18px;
  margin: 16px 0;
}
nav.toc ul { margin: 6px 0 0 0; padding-left: 1.4em; }
nav.toc a { color: var(--link); text-decoration: none; }
nav.toc a:hover { text-decoration: underline; }
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
.js-only { display: none; }
html.js-enabled .js-only { display: inline-flex; }
html.js-enabled input.js-only,
html.js-enabled div.js-only { display: flex; }
.report-controls {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  margin: 18px 0;
}
.filter-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  justify-content: space-between;
}
.filter-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.filter-chip {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 85%;
  font-weight: 600;
  cursor: pointer;
  user-select: none;
  border: 2px solid transparent;
  opacity: 0.48;
  transition: opacity 0.12s ease, border-color 0.12s ease;
}
.sev-toggle:checked + .filter-chip { opacity: 1; }
.sev-toggle:focus-visible + .filter-chip {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}
.chip-critical { background-color: #b60205; color: #fff; }
.chip-high { background-color: #d93f0b; color: #fff; }
.chip-medium { background-color: #dbab09; color: #24292e; }
.chip-low { background-color: #0e8a16; color: #fff; }
.chip-informational { background-color: #6a737d; color: #fff; }
.search-wrap {
  flex: 1 1 260px;
  min-width: 220px;
}
.finding-search {
  width: 100%;
  padding: 6px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--fg);
  font: inherit;
  font-size: 92%;
}
.finding-search:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}
.filter-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 10px;
  font-size: 88%;
  color: var(--muted);
}
.filter-actions {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 6px;
}
.ctrl-btn {
  padding: 3px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--btn-bg);
  color: var(--fg);
  font: inherit;
  font-size: 92%;
  cursor: pointer;
}
.ctrl-btn:hover { background: var(--btn-hover); }
.ctrl-btn:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}
.no-script-note {
  margin: 8px 0 0;
  font-size: 85%;
  color: var(--muted);
}
.triage-status {
  display: block;
  margin-top: 8px;
  min-height: 1.2em;
  font-size: 88%;
  color: var(--muted);
}
.triage-export-wrap {
  margin-top: 10px;
  font-size: 88%;
  color: var(--muted);
}
.triage-export-wrap textarea {
  display: block;
  width: 100%;
  margin-top: 6px;
  padding: 8px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--fg);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 85%;
}
.triage-badge { background-color: #57606a; }
.triage-badge[hidden] { display: none; }
.triage-badge[data-disposition="reviewed"] { background-color: #0969da; }
.triage-badge[data-disposition="fixed"] { background-color: #0e8a16; }
.triage-badge[data-disposition="false_positive"] { background-color: #6a737d; }
.triage-badge[data-disposition="risk_accepted"] { background-color: #dbab09; color: #24292e; }
.triage-controls {
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--border-subtle);
  font-size: 90%;
}
.triage-field {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.triage-disposition,
.triage-note {
  padding: 4px 8px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--fg);
  font: inherit;
  font-size: 92%;
}
.triage-note {
  flex: 1 1 180px;
  min-width: 140px;
}
.triage-disposition:focus-visible,
.triage-note:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}
.no-matches {
  padding: 14px 16px;
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: 6px;
  color: var(--muted);
  text-align: center;
}
.badge {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 12px;
  font-size: 85%;
  font-weight: 600;
  color: #fff;
  vertical-align: middle;
}
.sev-critical { background-color: #b60205; }
.sev-high { background-color: #d93f0b; }
.sev-medium { background-color: #dbab09; color: #24292e; }
.sev-low { background-color: #0e8a16; }
.sev-informational { background-color: #6a737d; }
.conf-confirmed { background-color: #0e8a16; }
.conf-likely { background-color: #0969da; }
.conf-potential { background-color: #6a737d; }
.conf-refuted { background-color: #57606a; }
.finding-card {
  background: var(--card-bg);
  border: 1px solid var(--border);
  border-left: 4px solid var(--border);
  border-radius: 8px;
  margin: 14px 0;
  overflow: hidden;
}
.finding-card[data-severity="critical"] { border-left-color: #b60205; }
.finding-card[data-severity="high"] { border-left-color: #d93f0b; }
.finding-card[data-severity="medium"] { border-left-color: #dbab09; }
.finding-card[data-severity="low"] { border-left-color: #0e8a16; }
.finding-card[data-severity="informational"] { border-left-color: #6a737d; }
body:has(#sev-filter-critical:not(:checked)) .finding-card[data-severity="critical"],
body:has(#sev-filter-high:not(:checked)) .finding-card[data-severity="high"],
body:has(#sev-filter-medium:not(:checked)) .finding-card[data-severity="medium"],
body:has(#sev-filter-low:not(:checked)) .finding-card[data-severity="low"],
body:has(#sev-filter-informational:not(:checked)) .finding-card[data-severity="informational"] {
  display: none;
}
.finding-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  padding: 10px 14px;
  background: var(--surface);
  cursor: pointer;
  list-style: none;
}
.finding-summary::-webkit-details-marker { display: none; }
.finding-summary::before {
  content: "\\25B8";
  font-size: 90%;
  color: var(--muted);
  margin-right: 4px;
  transition: transform 0.12s ease;
}
.finding-disclosure[open] > .finding-summary::before { transform: rotate(90deg); }
.finding-summary:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
.finding-summary h3,
.finding-summary h4,
.finding-summary h5 {
  flex: 1 1 260px;
  border-bottom: none;
  padding: 0;
  margin: 0;
  font-size: 1.05em;
}
.finding-meta-pills {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.pill-id {
  font-size: 80%;
  background: var(--code-bg);
  color: var(--fg);
}
.finding-content {
  padding: 10px 16px 14px;
  border-top: 1px solid var(--border-subtle);
}
.finding-content > ul { margin: 6px 0 10px; }
.finding-details {
  margin-top: 10px;
  border: 1px solid var(--border-subtle);
  border-radius: 6px;
  background: var(--surface-alt);
}
.finding-details > summary {
  padding: 7px 12px;
  cursor: pointer;
  font-weight: 600;
  font-size: 90%;
  color: var(--fg);
}
.finding-details > summary:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
.finding-details > pre {
  margin: 0;
  border-top: 1px solid var(--border-subtle);
  border-radius: 0 0 6px 6px;
}
.finding-details > ul,
.finding-details > p {
  margin: 8px 14px;
}
.remediation-examples > p.remex-note {
  margin: 8px 14px 0;
  color: var(--muted);
  font-size: 92%;
}
.remediation-examples > p.remex-label {
  margin: 10px 14px 0;
  font-weight: 600;
  font-size: 88%;
  color: var(--muted);
  text-transform: none;
}
.remediation-examples > pre {
  margin: 6px 14px 10px;
  border: 1px solid var(--border-subtle);
}
.table-wrap {
  width: 100%;
  overflow-x: auto;
  margin: 16px 0;
}
table {
  border-collapse: collapse;
  width: 100%;
  margin: 0;
}
th, td {
  border: 1px solid var(--border);
  padding: 6px 13px;
  text-align: left;
  vertical-align: top;
}
th { background-color: var(--surface); font-weight: 600; }
tr:nth-child(2n) { background-color: var(--surface-alt); }
code {
  background-color: var(--code-bg);
  border-radius: 3px;
  padding: 0.15em 0.38em;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 85%;
  overflow-wrap: anywhere;
}
pre {
  background-color: var(--surface);
  border-radius: 4px;
  padding: 14px 16px;
  overflow: auto;
  line-height: 1.45;
  margin: 10px 0;
}
pre code { background-color: transparent; padding: 0; overflow-wrap: normal; }
blockquote {
  margin: 10px 0;
  padding: 0 1em;
  color: var(--muted);
  border-left: 0.25em solid var(--border);
}
ul { padding-left: 2em; }
li { overflow-wrap: anywhere; }
@media (max-width: 640px) {
  body { margin: 16px auto; padding: 0 12px 32px; }
  .search-wrap { flex-basis: 100%; min-width: 0; }
  .finding-summary { padding: 9px 12px; }
  .finding-content { padding: 8px 12px 12px; }
  th, td { padding: 5px 8px; font-size: 92%; }
}
@media print {
  :root {
    color-scheme: light;
    --bg: #ffffff;
    --fg: #000000;
    --muted: #444444;
    --surface: #f4f4f4;
    --surface-alt: #fafafa;
    --card-bg: #ffffff;
    --border: #cccccc;
    --border-subtle: #dddddd;
    --link: #000000;
    --code-bg: #f0f0f0;
  }
  body {
    max-width: none;
    margin: 0;
    padding: 0;
    color: #000;
    background: #fff;
    font-size: 10pt;
  }
  .report-controls,
  .no-script-note,
  .no-matches,
  .triage-controls,
  .triage-export-wrap,
  .triage-status {
    display: none !important;
  }
  h1, h2, h3, h4, h5 { break-after: avoid; page-break-after: avoid; }
  .finding-card,
  pre,
  blockquote,
  tr {
    break-inside: avoid;
    page-break-inside: avoid;
  }
  .finding-summary::before { content: none; }
  pre {
    white-space: pre-wrap;
    word-break: break-word;
    overflow: visible;
  }
  a { text-decoration: none; color: #000; }
  nav.toc { break-inside: avoid; }
  .visual-summary { break-inside: avoid; page-break-inside: avoid; border-color: #cccccc; background: #fff; }
  .badge-neutral, .kind-defect, .verif-verified, .verif-manually_validated,
  .verif-unverified, .verif-manually_refuted, .verif-needs_review,
  .quality-high, .quality-medium, .quality-low, .expl-proven, .expl-likely,
  .expl-possible, .expl-unknown, .expl-not-applicable, .expl-not_applicable { border: 1px solid #999999; }
}
.visual-summary {
  margin: 16px 0 20px;
  padding: 14px 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
}
.visual-summary-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
  align-items: center;
}
.visual-chart-box { flex: 1 1 220px; min-width: 200px; }
.visual-chart-box svg { display: block; max-width: 100%; height: auto; }
.visual-legend { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 6px; font-size: 82%; color: var(--muted); }
.visual-legend-item { display: inline-flex; align-items: center; gap: 4px; }
.visual-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.extra-filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 8px; }
.extra-filter-label { display: inline-flex; align-items: center; gap: 6px; font-size: 86%; color: var(--muted); }
.extra-filter-select {
  padding: 4px 8px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--bg);
  color: var(--fg);
  font-size: 95%;
}
.badge-neutral,
.verif-unverified,
.expl-possible,
.expl-unknown,
.expl-not-applicable,
.expl-not_applicable { background: #6a737d; color: #fff; }
.verif-verified, .verif-manually_validated, .verif-corroborated { background: #0e8a16; color: #fff; }
.verif-manually_refuted, .verif-refuted { background: #6a737d; color: #fff; }
.verif-needs_review { background: #dbab09; color: #24292e; }
.quality-high, .quality-strong { background: #0e8a16; color: #fff; }
.quality-medium, .quality-moderate { background: #dbab09; color: #24292e; }
.quality-low, .quality-weak { background: #d93f0b; color: #fff; }
.expl-proven { background: #b60205; color: #fff; }
.expl-likely { background: #d93f0b; color: #fff; }
.kind-defect { background: #57606a; color: #fff; }
.kind-indicator, .kind-lead, .kind-coverage { background: #6e7781; color: #fff; }
.kind-control { background: #0e8a16; color: #fff; }"""


_INTERNAL_ANCHOR_RE = re.compile(r"\[([^\]\n]+)\]\(#([a-z0-9-]+)\)")


def _inline_html(text: str) -> str:
    """Escape HTML and apply safe inline bold/code/anchor formatting without nesting inside code spans."""
    parts = re.split(r"(`[^`\n]*`)", text)
    rendered: list[str] = []
    for part in parts:
        if len(part) >= 2 and part.startswith("`") and part.endswith("`"):
            rendered.append(f"<code>{html.escape(part[1:-1])}</code>")
        else:
            escaped = html.escape(part)
            escaped = _INTERNAL_ANCHOR_RE.sub(r'<a href="#\2">\1</a>', escaped)
            escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
            rendered.append(escaped)
    return "".join(rendered)


from .report_render_common import _heading_slug  # noqa: E402, F401


def _strip_code_ticks(text: str) -> str:
    s = text.strip()
    if len(s) >= 2 and s.startswith("`") and s.endswith("`"):
        return s[1:-1].strip()
    return s


def _normalize_severity(raw: str) -> str:
    val = raw.strip().lower()
    if val in ("info", "informational"):
        return "informational"
    if val in ("critical", "high", "medium", "low"):
        return val
    return "unknown"


def _render_list_item(body: str) -> str:
    m_sev = _SEV_BADGE_RE.match(body)
    if m_sev:
        sev_lbl = m_sev.group(1)
        sev_cls = _normalize_severity(sev_lbl)
        tail = body[m_sev.end():]
        tail_html = _inline_html(tail) if tail else ""
        return (
            f'<li><strong>Severity:</strong> '
            f'<span class="badge sev-{sev_cls}">{html.escape(sev_lbl)}</span>{tail_html}</li>'
        )
    m_conf = _CONF_BADGE_RE.match(body)
    if m_conf:
        conf_lbl = m_conf.group(1)
        conf_cls = conf_lbl.lower()
        tail = body[m_conf.end():]
        tail_html = _inline_html(tail) if tail else ""
        return (
            f'<li><strong>Confidence:</strong> '
            f'<span class="badge conf-{conf_cls}">{html.escape(conf_lbl)}</span>{tail_html}</li>'
        )
    return f"<li>{_inline_html(body)}</li>"


def _render_table(rows: list[tuple[bool, list[str]]]) -> str:
    lines = ['<div class="table-wrap">', "<table>"]
    for is_header, cells in rows:
        tag = "th" if is_header else "td"
        row_html = "".join(f"<{tag}>{_inline_html(c)}</{tag}>" for c in cells)
        lines.append(f"<tr>{row_html}</tr>")
    lines.append("</table>")
    lines.append("</div>")
    return "\n".join(lines)


def _render_code_block(code_lines: list[str]) -> str:
    return "<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>"


def _render_paragraph(groups: list[list[str]]) -> str:
    lines_html = [_inline_html(" ".join(grp)) for grp in groups if grp]
    return "<p>" + "<br>\n".join(lines_html) + "</p>"


def _is_finding_start(blocks: list[tuple[Any, ...]], idx: int) -> bool:
    if idx + 1 >= len(blocks):
        return False
    kind, level, _slug, _raw = blocks[idx]
    if kind != "heading" or level < 3:
        return False
    next_block = blocks[idx + 1]
    if next_block[0] != "ul":
        return False
    items: list[str] = next_block[1]
    has_id = any(_ID_FIELD_RE.match(item) for item in items)
    has_sev = any(_SEV_BADGE_RE.match(item) for item in items)
    return has_id and has_sev


def _render_remex_block(rule_id: str, sections: list[tuple[str, list[str]]]) -> str:
    """Collapsed before/after remediation-example block for one finding card.

    Snippets arrive from the Markdown renderer's catalog-driven block; the
    language label and note come from the catalog so the collapsed summary
    names the language without re-parsing prose.  All text is escaped with
    ``html.escape()`` — snippet content is untrusted-adjacent by convention
    even though the catalog is vendored.
    """
    summary = "Remediation example"
    note = ""
    ex = REMEX.examples_for(rule_id)
    if ex:
        lang_label = REMEX.language_label(ex["language"])
        if lang_label:
            summary = f"Remediation example ({lang_label})"
        note = str(ex.get("note") or "").strip()
    body: list[str] = []
    if note:
        body.append(f'<p class="remex-note">{html.escape(note)}</p>')
    for role, code_lines in sections:
        label = "Insecure pattern" if role == "insecure" else "Secure pattern"
        body.append(f'<p class="remex-label">{html.escape(label)}</p>')
        body.append(_render_code_block(code_lines))
    return (
        '<details class="finding-details remediation-examples">'
        f"<summary>{html.escape(summary)}</summary>"
        + "\n".join(body)
        + "</details>"
    )


def _triage_id(
    rule_id: str,
    core_items: list[str],
    more_locations: list[str],
    seen: dict[str, int],
) -> str:
    """Stable content-derived triage id for one finding card.

    The Markdown ``**ID:**`` bullet carries the rule id, which every
    occurrence of a rule shares, so it cannot key per-finding triage state.
    The triage id therefore hashes the card's own identity material (rule
    id, core bullets, additional locations): re-rendering the same findings
    reproduces the same id, and the digest carries no finding text.
    ``seen`` counts identical digests within one conversion so byte-identical
    cards still receive distinct ids (``<digest>-<n>``).
    """
    material = "\x1f".join([rule_id, *core_items, *more_locations])
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    ordinal = seen.get(digest, 0) + 1
    seen[digest] = ordinal
    return digest if ordinal == 1 else f"{digest}-{ordinal}"


def _triage_controls_html() -> str:
    """Per-card triage control strip (hidden until the script enables it)."""
    options = '<option value="">—</option>' + "".join(
        f'<option value="{html.escape(value, quote=True)}">{html.escape(label)}</option>'
        for value, label in _TRIAGE_DISPOSITIONS
    )
    return (
        '<div class="triage-controls js-only">'
        '<label class="triage-field">Disposition '
        f'<select class="triage-disposition" aria-label="Triage disposition">{options}</select>'
        "</label>"
        f'<input type="text" class="triage-note" placeholder="Triage note" '
        f'maxlength="{_TRIAGE_NOTE_MAX_CHARS}" autocomplete="off" aria-label="Triage note">'
        '<button type="button" class="triage-save ctrl-btn">Save triage</button>'
        "</div>"
    )


def _triage_report_key(context: dict | None) -> str:
    """Report identity keying browser-local triage persistence.

    The target hash (``sha``) identifies one assessed artifact across
    re-renders; the package name is the fallback for contexts built without
    one.  The value is redacted like every other context string and escaped
    again at the attribute boundary where it is embedded.
    """
    ctx = context or {}
    for field in ("sha", "pkg"):
        value = str(ctx.get(field) or "").strip()
        if value:
            return C.redact(value)
    return "report"


def _badge_token(raw: str, allowlist: frozenset[str]) -> str:
    tok = raw.strip().lower().replace(" ", "_")
    return tok if tok in allowlist else "neutral"


def _masvs_domain_of(raw_masvs: str) -> str:
    s = raw_masvs.strip()
    if not s or s == "—":
        return ""
    m = _MASVS_DOMAIN_RE.match(s)
    return m.group(1).upper() if m else s


def _clamp_score(raw: Any) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    if not math.isfinite(raw):
        return None
    return max(0, min(100, int(round(raw))))


def _render_visual_summary_svg(
    findings: list[dict],
    context: dict | None = None,
) -> str:
    """Render an offline, accessible inline SVG summary (gauge, severity bar, MASVS domains)."""
    ctx = context or {}
    score = _clamp_score(ctx.get("score"))
    rating_raw = str(ctx.get("rating") or "").strip()
    rating_esc = html.escape(rating_raw, quote=True)

    counts: dict[str, int] = {k: 0 for k, _lbl, _col in _SEV_CHART_COLORS}
    domain_counts: dict[str, int] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = _normalize_severity(str(f.get("severity") or "info"))
        if sev in counts:
            counts[sev] += 1
        dom = _masvs_domain_of(str(f.get("masvs") or ""))
        if dom:
            domain_counts[dom] = domain_counts.get(dom, 0) + 1

    total = sum(counts.values())
    parts: list[str] = [
        '<section class="visual-summary" aria-label="Visual security summary">',
        '<div class="visual-summary-grid">',
    ]

    if score is not None:
        if score < 30:
            gauge_color = "#b60205"
        elif score < 55:
            gauge_color = "#d93f0b"
        elif score < 75:
            gauge_color = "#dbab09"
        else:
            gauge_color = "#0e8a16"
        radius = 42.0
        half_circ = math.pi * radius
        filled = half_circ * (score / 100.0)
        gap = max(0.0, half_circ - filled)
        gauge_label = f"Risk score {score} out of 100" + (f" ({rating_esc})" if rating_esc else "")
        parts.append(
            '<div class="visual-chart-box">'
            f'<svg viewBox="0 0 120 76" width="160" height="100" role="img" aria-label="{gauge_label}">'
            f"<title>{gauge_label}</title>"
            '<path d="M 18 62 A 42 42 0 0 1 102 62" fill="none" stroke="#d0d7de" stroke-width="10" stroke-linecap="round"/>'
            f'<path d="M 18 62 A 42 42 0 0 1 102 62" fill="none" stroke="{gauge_color}" stroke-width="10" '
            f'stroke-linecap="round" stroke-dasharray="{filled:.2f} {gap:.2f}"/>'
            f'<text x="60" y="54" text-anchor="middle" font-size="22" font-weight="700" fill="currentColor">{score}</text>'
            '<text x="60" y="69" text-anchor="middle" font-size="8.5" fill="currentColor">/ 100</text>'
            "</svg>"
            + (f'<div class="visual-legend"><span>{rating_esc}</span></div>' if rating_esc else "")
            + "</div>"
        )

    # Stacked horizontal severity distribution bar (handles total == 0 cleanly).
    bar_w = 240.0
    rects: list[str] = []
    x = 0.0
    if total > 0:
        for key, label, color in _SEV_CHART_COLORS:
            c = counts[key]
            if c <= 0:
                continue
            w = max(0.0, min(bar_w - x, bar_w * (c / total)))
            seg_label = html.escape(f"{label}: {c}", quote=True)
            rects.append(
                f'<rect x="{x:.2f}" y="0" width="{w:.2f}" height="18" fill="{color}">'
                f"<title>{seg_label}</title></rect>"
            )
            x += w
    else:
        rects.append('<rect x="0" y="0" width="240" height="18" fill="#d0d7de"><title>No findings</title></rect>')
    sev_title = html.escape(
        f"Severity distribution: {total} finding(s)", quote=True
    )
    legend_items = "".join(
        f'<span class="visual-legend-item">'
        f'<span class="visual-swatch" style="background:{color}"></span>'
        f"{html.escape(label)} ({counts[key]})</span>"
        for key, label, color in _SEV_CHART_COLORS
    )
    parts.append(
        '<div class="visual-chart-box">'
        f'<svg viewBox="0 0 240 20" width="240" height="20" role="img" aria-label="{sev_title}">'
        f"<title>{sev_title}</title>"
        "<g>"
        + "".join(rects)
        + "</g></svg>"
        f'<div class="visual-legend">{legend_items}</div>'
        "</div>"
    )

    if domain_counts:
        top_domains = sorted(domain_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:_SVG_DOMAIN_CAP]
        max_c = max(c for _d, c in top_domains) or 1
        row_h = 16
        svg_h = len(top_domains) * row_h + 6
        rows_svg: list[str] = []
        for idx_d, (dom, cnt) in enumerate(top_domains):
            y = idx_d * row_h + 2
            bw = max(2.0, min(110.0, 110.0 * (cnt / max_c)))
            dom_esc = html.escape(dom, quote=True)
            dom_disp = html.escape(dom if len(dom) <= 22 else dom[:21] + "\u2026", quote=True)
            rows_svg.append(
                f'<text x="0" y="{y + 10}" font-size="9" fill="currentColor">{dom_disp}</text>'
                f'<rect x="118" y="{y + 2}" width="{bw:.2f}" height="10" rx="2" fill="#0969da">'
                f"<title>{dom_esc}: {cnt}</title></rect>"
                f'<text x="{122 + bw:.2f}" y="{y + 10}" font-size="9" fill="currentColor">{cnt}</text>'
            )
        dom_title = html.escape(f"MASVS domain breakdown ({len(top_domains)} domain(s))", quote=True)
        parts.append(
            '<div class="visual-chart-box">'
            f'<svg viewBox="0 0 250 {svg_h}" width="250" height="{svg_h}" role="img" aria-label="{dom_title}">'
            f"<title>{dom_title}</title>"
            + "".join(rows_svg)
            + "</svg></div>"
        )

    parts.append("</div></section>")
    return "\n".join(parts)


def _inject_visual_summary(
    body_html: str,
    findings: list[dict],
    context: dict | None = None,
) -> str:
    svg_html = _render_visual_summary_svg(findings, context=context)
    m_sum = re.search(r'<h2 id="1-summary">', body_html)
    if m_sum:
        return body_html[: m_sum.start()] + svg_html + "\n" + body_html[m_sum.start() :]
    return svg_html + "\n" + body_html


def _render_finding_card(
    heading_block: tuple[str, int, str, str],
    section_blocks: list[tuple[str, Any]],
    *,
    triage_seen: dict[str, int] | None = None,
) -> str:
    _kind, level, slug, raw_heading = heading_block

    core_items: list[str] = []
    pre_more_html: list[str] = []
    more_paras: list[list[list[str]]] = []
    more_items: list[str] = []
    post_snippet_items: list[str] = []
    remediation_items: list[str] = []
    extra_blocks_html: list[str] = []
    remex_sections: list[tuple[str, list[str]]] = []

    rule_id = ""
    sev_norm = "unknown"
    sev_label = ""
    conf_norm = "unknown"
    conf_label = ""
    masvs = ""
    cwe = ""
    location = ""
    more_locations: list[str] = []
    kind_label = ""
    verif_label = ""
    quality_label = ""
    expl_label = ""

    after_remediation = False
    seen_code = False
    expect_more_list = False
    remex_pending = ""

    def ingest_field_item(item: str) -> None:
        nonlocal rule_id, sev_norm, sev_label, conf_norm, conf_label
        nonlocal masvs, cwe, location, after_remediation
        nonlocal kind_label, verif_label, quality_label, expl_label
        m_id = _ID_FIELD_RE.match(item)
        if m_id and not rule_id:
            rule_id = _strip_code_ticks(m_id.group(1))
        m_sev = _SEV_BADGE_RE.match(item)
        if m_sev and not sev_label:
            sev_label = m_sev.group(1)
            sev_norm = _normalize_severity(sev_label)
        m_conf = _CONF_BADGE_RE.match(item)
        if m_conf and not conf_label:
            conf_label = m_conf.group(1)
            conf_norm = conf_label.lower()
        m_masvs = _MASVS_FIELD_RE.match(item)
        if m_masvs and not masvs:
            masvs = _strip_code_ticks(m_masvs.group(1))
        m_cwe = _CWE_FIELD_RE.match(item)
        if m_cwe and not cwe:
            cwe = _strip_code_ticks(m_cwe.group(1))
        m_loc = _LOCATION_FIELD_RE.match(item)
        if m_loc and not location:
            location = _strip_code_ticks(m_loc.group(1))
        m_kind = _KIND_FIELD_RE.match(item)
        if m_kind and not kind_label:
            kind_label = _strip_code_ticks(m_kind.group(1))
        m_verif = _VERIF_STATE_FIELD_RE.match(item)
        if m_verif and not after_remediation and not verif_label:
            verif_label = _strip_code_ticks(m_verif.group(1))
        m_qual = _EVIDENCE_QUALITY_FIELD_RE.match(item)
        if m_qual and not quality_label:
            raw_q = m_qual.group(1).strip()
            m_qtok = re.match(r"^`([^`]+)`", raw_q)
            quality_label = m_qtok.group(1).strip() if m_qtok else raw_q.split(" — ", 1)[0].strip()
        m_expl = _EXPLOITABILITY_FIELD_RE.match(item)
        if m_expl and not expl_label:
            expl_label = _strip_code_ticks(m_expl.group(1))

        m_lbl = _FIELD_LABEL_RE.match(item)
        lbl = m_lbl.group(1).lower() if m_lbl else ""
        if lbl == "remediation":
            after_remediation = True
            remediation_items.append(item)
        elif lbl == "verification" and after_remediation:
            remediation_items.append(item)
        elif seen_code:
            post_snippet_items.append(item)
        else:
            core_items.append(item)

    for blk in section_blocks:
        bkind = blk[0]
        if bkind == "ul":
            items = blk[1]
            if expect_more_list:
                expect_more_list = False
                in_more_snippets = True
                for item in items:
                    if in_more_snippets and not _FIELD_LABEL_RE.match(item):
                        more_items.append(item)
                    else:
                        in_more_snippets = False
                        ingest_field_item(item)
            else:
                for item in items:
                    ingest_field_item(item)
        elif bkind == "p":
            groups: list[list[str]] = blk[1]
            non_more: list[list[str]] = []
            saw_more = False
            for grp in groups:
                grp_text = " ".join(grp).strip()
                # Remediation-example structure: the intro paragraph and the
                # two label paragraphs are renderer-emitted markers, not
                # finding prose.  The labels pair with the fenced code block
                # that follows; the intro is rebuilt inside the collapsed
                # details from the catalog (summary + note).
                if grp_text == _REMEX_INSECURE_LABEL:
                    if non_more:
                        target = extra_blocks_html if seen_code else pre_more_html
                        target.append(_render_paragraph(non_more))
                        non_more = []
                    remex_pending = "insecure"
                    saw_more = False
                    continue
                if grp_text == _REMEX_SECURE_LABEL:
                    if non_more:
                        target = extra_blocks_html if seen_code else pre_more_html
                        target.append(_render_paragraph(non_more))
                        non_more = []
                    remex_pending = "secure"
                    saw_more = False
                    continue
                if grp_text.startswith(_REMEX_INTRO_PREFIX):
                    saw_more = False
                    continue
                m_more = _MORE_PARA_RE.match(grp_text)
                if m_more:
                    if non_more:
                        target = extra_blocks_html if seen_code else pre_more_html
                        target.append(_render_paragraph(non_more))
                        non_more = []
                    more_paras.append([grp])
                    more_locations.append(m_more.group(1))
                    saw_more = True
                else:
                    saw_more = False
                    non_more.append(grp)
            if non_more:
                target = extra_blocks_html if seen_code else pre_more_html
                target.append(_render_paragraph(non_more))
            expect_more_list = saw_more
        elif bkind == "code":
            expect_more_list = False
            code_lines: list[str] = blk[1]
            if remex_pending:
                remex_sections.append((remex_pending, code_lines))
                remex_pending = ""
                continue
            seen_code = True
            raw_code = "\n".join(code_lines)
            line_count = len(code_lines)
            char_count = len(raw_code)
            is_long = char_count > _LONG_SNIPPET_CHARS or line_count > _LONG_SNIPPET_LINES
            open_attr = "" if is_long else " open"
            line_word = "line" if line_count == 1 else "lines"
            summary_label = f"Evidence snippet ({line_count} {line_word}, {char_count} chars)"
            extra_blocks_html.append(
                f'<details class="finding-details evidence-details"{open_attr}>'
                f"<summary>{html.escape(summary_label)}</summary>"
                f"{_render_code_block(code_lines)}"
                "</details>"
            )
        elif bkind == "table":
            expect_more_list = False
            extra_blocks_html.append(_render_table(blk[1]))
        elif bkind == "blockquote":
            expect_more_list = False
            extra_blocks_html.append(f"<blockquote>{_inline_html(blk[1])}</blockquote>")

    search_parts = [rule_id, raw_heading, location, cwe, masvs, *more_locations]
    search_text = " ".join(p for p in search_parts if p).replace("`", " ")

    pills: list[str] = []
    if sev_label:
        pills.append(f'<span class="badge sev-{sev_norm}">{html.escape(sev_label)}</span>')
    if conf_label:
        pills.append(f'<span class="badge conf-{conf_norm}">{html.escape(conf_label)}</span>')
    if kind_label:
        ktok = _badge_token(kind_label, _SEMANTICS_KIND_TOKENS)
        kcls = "badge-neutral" if ktok == "neutral" else f"kind-{ktok}"
        pills.append(f'<span class="badge {kcls}">{html.escape(kind_label, quote=True)}</span>')
    if verif_label:
        vtok = _badge_token(verif_label, _SEMANTICS_VERIF_TOKENS)
        vcls = "badge-neutral" if vtok == "neutral" else f"verif-{vtok}"
        pills.append(f'<span class="badge {vcls}">{html.escape(verif_label, quote=True)}</span>')
    if quality_label:
        qtok = _badge_token(quality_label, _SEMANTICS_QUALITY_TOKENS)
        qcls = "badge-neutral" if qtok == "neutral" else f"quality-{qtok}"
        pills.append(f'<span class="badge {qcls}">{html.escape(quality_label, quote=True)}</span>')
    if expl_label:
        etok = _badge_token(expl_label, _SEMANTICS_EXPL_TOKENS)
        ecls = "badge-neutral" if etok == "neutral" else f"expl-{etok}"
        pills.append(f'<span class="badge {ecls}">{html.escape(expl_label, quote=True)}</span>')
    if rule_id:
        pills.append(f'<code class="pill-id">{html.escape(rule_id)}</code>')
    # Triage badge: filled in by the inline script from browser-local state;
    # hidden until a disposition exists.  Unlike the control strip it stays
    # visible in print, where it records the saved disposition.
    pills.append('<span class="badge triage-badge" data-triage-badge hidden></span>')
    pills_html = "".join(pills)

    content_parts: list[str] = []
    if core_items:
        content_parts.append(
            "<ul>\n" + "\n".join(_render_list_item(item) for item in core_items) + "\n</ul>"
        )
    content_parts.extend(pre_more_html)
    if more_paras and more_items:
        more_open = "" if len(more_items) > _COLLAPSE_MORE_COUNT else " open"
        more_para_html = "\n".join(_render_paragraph(g) for g in more_paras)
        more_list_html = "<ul>\n" + "\n".join(_render_list_item(item) for item in more_items) + "\n</ul>"
        content_parts.append(
            f'<details class="finding-details evidence-details"{more_open}>'
            f"<summary>Additional locations ({len(more_items)})</summary>"
            f"{more_para_html}\n{more_list_html}"
            "</details>"
        )
    elif more_paras:
        content_parts.extend(_render_paragraph(g) for g in more_paras)

    content_parts.extend(extra_blocks_html)

    if post_snippet_items:
        content_parts.append(
            "<ul>\n" + "\n".join(_render_list_item(item) for item in post_snippet_items) + "\n</ul>"
        )

    if remediation_items:
        rem_list = "<ul>\n" + "\n".join(_render_list_item(item) for item in remediation_items) + "\n</ul>"
        content_parts.append(
            '<details class="finding-details remediation-details">'
            "<summary>Remediation &amp; verification guidance</summary>"
            f"{rem_list}"
            "</details>"
        )

    if remex_sections:
        content_parts.append(_render_remex_block(rule_id, remex_sections))

    triage_id = _triage_id(
        rule_id,
        core_items,
        more_locations,
        triage_seen if triage_seen is not None else {},
    )
    content_parts.append(_triage_controls_html())

    heading_html = (
        f'<h{level} id="{html.escape(slug, quote=True)}">{_inline_html(raw_heading)}</h{level}>'
    )
    content_html = "\n".join(content_parts)
    masvs_domain = _masvs_domain_of(masvs)
    return (
        f'<article class="finding-card" '
        f'data-triage-id="{html.escape(triage_id, quote=True)}" '
        f'data-severity="{sev_norm}" '
        f'data-confidence="{html.escape(conf_norm, quote=True)}" '
        f'data-masvs="{html.escape(masvs_domain, quote=True)}" '
        f'data-verification="{html.escape(verif_label, quote=True)}" '
        f'data-search="{html.escape(search_text, quote=True)}">\n'
        '<details class="finding-disclosure" open>\n'
        f'<summary class="finding-summary">{heading_html}'
        f'<span class="finding-meta-pills">{pills_html}</span></summary>\n'
        f'<div class="finding-content">\n{content_html}\n</div>\n'
        "</details>\n"
        "</article>"
    )


def _parse_markdown_blocks(text: str) -> tuple[list[tuple[Any, ...]], list[tuple[str, str]]]:
    lines = text.splitlines()
    blocks: list[tuple[Any, ...]] = []
    toc: list[tuple[str, str]] = []
    seen_slugs: dict[str, int] = {}
    in_code = False
    open_fence_len = 0
    code_lines: list[str] = []
    table_rows: list[tuple[bool, list[str]]] = []
    table_header = True
    list_items: list[str] = []
    para_groups: list[list[str]] = []

    def close_blocks() -> None:
        nonlocal table_header
        if para_groups:
            blocks.append(("p", [list(grp) for grp in para_groups if grp]))
            para_groups.clear()
        if table_rows:
            blocks.append(("table", list(table_rows)))
            table_rows.clear()
            table_header = True
        if list_items:
            blocks.append(("ul", list(list_items)))
            list_items.clear()

    for line in lines:
        s = line.strip()
        if s.startswith("```"):
            run_len = len(s) - len(s.lstrip("`"))
            if in_code:
                # A closing fence must be backticks only and at least as long
                # as the opening one: a shorter or content-bearing run inside
                # the block is literal text, not a terminator.
                if run_len >= open_fence_len and s == _CODE_SPAN * run_len:
                    blocks.append(("code", list(code_lines)))
                    code_lines = []
                    in_code = False
                    open_fence_len = 0
                else:
                    code_lines.append(line)
            else:
                close_blocks()
                in_code = True
                open_fence_len = run_len
            continue
        if in_code:
            code_lines.append(line)
            continue

        if s.startswith("|") and s.endswith("|"):
            if not table_rows:
                close_blocks()
                table_header = True
            cells = [c.strip() for c in s[1:-1].split("|")]
            if all(re.match(r"^:?-+:?$", c) for c in cells):
                table_header = False
                continue
            table_rows.append((table_header, cells))
            continue
        elif table_rows:
            close_blocks()

        if s.startswith("- "):
            if not list_items:
                close_blocks()
            list_items.append(s[2:])
            continue
        elif list_items and line.startswith("  ") and s:
            list_items[-1] = list_items[-1] + " " + s
            continue
        elif list_items:
            close_blocks()

        if s.startswith("#"):
            close_blocks()
            m = re.match(r"^(#+)\s*(.*)$", s)
            if m:
                level = min(6, len(m.group(1)))
                raw_heading = m.group(2)
                slug = _heading_slug(raw_heading, seen_slugs)
                if level == 2:
                    toc.append((slug, raw_heading))
                blocks.append(("heading", level, slug, raw_heading))
                continue

        if s.startswith(">"):
            close_blocks()
            blocks.append(("blockquote", s[1:].strip()))
            continue

        if not s:
            close_blocks()
            continue

        if para_groups and s.startswith("**"):
            para_groups.append([s])
        elif para_groups:
            para_groups[-1].append(s)
        else:
            para_groups.append([s])

    close_blocks()
    if in_code and code_lines:
        blocks.append(("code", list(code_lines)))
    return blocks, toc


def _markdown_to_html(text: str) -> str:
    blocks, toc = _parse_markdown_blocks(text)
    triage_seen: dict[str, int] = {}
    out: list[str] = []
    first_h1_idx: int | None = None
    idx = 0
    total = len(blocks)

    while idx < total:
        blk = blocks[idx]
        bkind = blk[0]
        if bkind == "heading":
            _k, level, slug, raw_heading = blk
            if _is_finding_start(blocks, idx):
                end = idx + 1
                while end < total and blocks[end][0] != "heading":
                    end += 1
                out.append(
                    _render_finding_card(blk, blocks[idx + 1 : end], triage_seen=triage_seen)
                )
                idx = end
                continue
            if level == 1 and first_h1_idx is None:
                # The h1 is about to become element len(out), so that is
                # the index the TOC must be inserted at to precede it.
                first_h1_idx = len(out)
            out.append(
                f'<h{level} id="{html.escape(slug, quote=True)}">{_inline_html(raw_heading)}</h{level}>'
            )
        elif bkind == "p":
            out.append(_render_paragraph(blk[1]))
        elif bkind == "table":
            out.append(_render_table(blk[1]))
        elif bkind == "ul":
            out.append("<ul>\n" + "\n".join(_render_list_item(item) for item in blk[1]) + "\n</ul>")
        elif bkind == "code":
            out.append(_render_code_block(blk[1]))
        elif bkind == "blockquote":
            out.append(f"<blockquote>{_inline_html(blk[1])}</blockquote>")
        idx += 1

    if toc:
        toc_items = "".join(
            f'<li><a href="#{html.escape(slug, quote=True)}">{html.escape(label)}</a></li>'
            for slug, label in toc
        )
        toc_html = f'<nav class="toc"><strong>Contents</strong><ul>{toc_items}</ul></nav>'
        insert_at = first_h1_idx if first_h1_idx is not None else 0
        out.insert(insert_at, toc_html)
    return "\n".join(out)


def _filter_controls_html(report_key: str = "") -> str:
    chips = "\n".join(
        f'<input type="checkbox" class="sev-toggle sr-only" '
        f'id="sev-filter-{sev}" value="{sev}" checked>\n'
        f'<label class="filter-chip chip-{sev}" for="sev-filter-{sev}">'
        f'{html.escape(label)}<span class="chip-count" data-count-for="{sev}"></span>'
        "</label>"
        for sev, label in _SEVERITY_FILTERS
    )
    return (
        '<section class="report-controls" aria-label="Filter findings">\n'
        '<div class="filter-row">\n'
        '<div class="filter-chips" role="group" aria-label="Filter by severity">\n'
        f"{chips}\n"
        "</div>\n"
        '<div class="search-wrap js-only">\n'
        '<label class="sr-only" for="finding-search">Search findings</label>\n'
        '<input type="search" id="finding-search" class="finding-search" '
        'placeholder="Search rule ID, title, location, CWE, or MASVS..." autocomplete="off">\n'
        "</div>\n"
        "</div>\n"
        '<div class="extra-filters js-only" role="group" aria-label="Additional filters">\n'
        '<label class="extra-filter-label" for="confidence-filter">Confidence '
        '<select id="confidence-filter" class="extra-filter-select">'
        '<option value="">All</option>'
        '<option value="confirmed">Confirmed</option>'
        '<option value="likely">Likely</option>'
        '<option value="potential">Potential</option>'
        "</select></label>\n"
        '<label class="extra-filter-label" for="masvs-filter">MASVS '
        '<select id="masvs-filter" class="extra-filter-select">'
        '<option value="">All</option>'
        "</select></label>\n"
        '<label id="verification-filter-wrap" class="extra-filter-label" for="verification-filter" hidden>Verification '
        '<select id="verification-filter" class="extra-filter-select">'
        '<option value="">All</option>'
        "</select></label>\n"
        "</div>\n"
        '<div class="filter-meta js-only">\n'
        '<span id="filter-status" class="filter-status" aria-live="polite"></span>\n'
        '<span class="filter-actions">\n'
        '<button type="button" id="expand-all-btn" class="ctrl-btn">Expand all</button>\n'
        '<button type="button" id="collapse-all-btn" class="ctrl-btn">Collapse all</button>\n'
        '<button type="button" id="reset-filters-btn" class="ctrl-btn">Reset</button>\n'
        "</span>\n"
        "</div>\n"
        '<div class="filter-meta js-only triage-panel" '
        f'data-triage-report="{html.escape(report_key, quote=True)}">\n'
        '<span id="triage-summary" class="triage-summary" aria-live="polite">'
        "Triage: 0 of 0 finding(s) triaged</span>\n"
        '<span class="filter-actions">\n'
        '<button type="button" id="triage-export-btn" class="ctrl-btn">Export triage JSON</button>\n'
        '<label class="ctrl-btn" for="triage-import-input">Import triage JSON</label>\n'
        '<input type="file" id="triage-import-input" class="sr-only" '
        'accept=".json,application/json">\n'
        "</span>\n"
        "</div>\n"
        '<span id="triage-status" class="triage-status" aria-live="polite"></span>\n'
        '<div id="triage-export-wrap" class="triage-export-wrap" hidden>\n'
        '<label for="triage-export-box">Triage JSON — copy this text to save the snapshot:</label>\n'
        '<textarea id="triage-export-box" rows="6" readonly></textarea>\n'
        "</div>\n"
        '<noscript><p class="no-script-note">'
        "Severity filter chips and collapsible finding cards work without JavaScript; "
        "enable JavaScript for live text search, bulk expand/collapse, and triage controls."
        "</p></noscript>\n"
        "</section>\n"
        '<p id="no-matches-msg" class="no-matches" hidden>No findings match the current filters.</p>'
    )


def _inject_filter_controls(body_html: str, report_key: str = "") -> str:
    controls = _filter_controls_html(report_key)
    m_findings = re.search(r'<h2 id="4-findings">', body_html)
    if m_findings:
        return body_html[: m_findings.start()] + controls + "\n" + body_html[m_findings.start() :]
    m_card = re.search(r'<article class="finding-card"', body_html)
    if m_card:
        return body_html[: m_card.start()] + controls + "\n" + body_html[m_card.start() :]
    return controls + "\n" + body_html


def _inject_logo(body_html: str, cfg: C.Config | dict | None) -> str:
    """Prepend the configured organization logo above the report body.

    The logo travels as a base64 ``data:`` URI — the only image source the
    document's CSP allows (``img-src data:``) and the only scheme the PDF
    backends' fetchers accept — so a branded report stays self-contained and
    offline exactly like the unbranded one.  The byline and footer need no
    injection here: they ride the rendered Markdown this document converts.
    """
    data_uri = _logo_data_uri(cfg)
    if not data_uri:
        return body_html
    alt = _branding_fields(cfg).get("organization_name") or "Organization logo"
    logo = (
        '<div class="report-logo">'
        f'<img src="{html.escape(data_uri, quote=True)}" '
        f'alt="{html.escape(alt, quote=True)}">'
        "</div>"
    )
    return f"{logo}\n{body_html}"


def render_html(
    findings: list[dict],
    context: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    markdown_fn: Callable[..., str] | None = None,
) -> str:
    """Render findings into self-contained HTML report format."""
    md_renderer = render_markdown if markdown_fn is None else markdown_fn
    md_text = md_renderer(findings, context=context, cfg=cfg)
    title = C.redact(str((context or {}).get("pkg", "SecAudit Report")))
    body_html = _inject_filter_controls(
        _markdown_to_html(md_text), _triage_report_key(context)
    )
    body_html = _inject_visual_summary(body_html, findings, context=context)
    body_html = _inject_logo(body_html, cfg)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{_CSP_POLICY}\">\n"
        f"<title>SecAudit Report - {html.escape(str(title))}</title>\n"
        "<style>\n"
        f"{_STYLESHEET}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{body_html}\n"
        f"<script>{_FILTER_SCRIPT}</script>\n"
        "</body>\n"
        "</html>\n"
    )
