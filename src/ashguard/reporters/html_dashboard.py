"""Standalone, zero-external-dependency HTML security & GRC report for Ashguard.

Crafted with a crisp, restrained developer security aesthetic inspired by Linear,
GitHub Dark Dimmed, and Snyk: flat dark surfaces (#0B0D10 / #12151A / #181C23),
1px hairline borders (#26292E), tabular numerals, strict semantic severity accents,
multi-framework GRC control crosswalks, risk exception register, git provenance,
IDE-style line-highlighted code snippets, and one-click copyable remediation diffs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from ashguard.models import AuditReport, Finding

_ENV = Environment(autoescape=select_autoescape(["html", "xml"]))

HTML_DASHBOARD_TEMPLATE = _ENV.from_string(
    """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ashguard report — {{ report.target_path }}</title>
  <style>
    :root {
      --bg-page: #0B0D10;
      --bg-surface: #12151A;
      --bg-elevated: #181C23;
      --bg-code: #0E1116;
      --border: #26292E;
      --border-subtle: #1D2128;

      --text-primary: #F3F4F6;
      --text-secondary: #9CA3AF;
      --text-muted: #6B7280;

      --crit-text: #F87171;
      --crit-bg: #EF44441A;
      --crit-border: #EF444440;

      --high-text: #FB923C;
      --high-bg: #F973161A;
      --high-border: #F9731640;

      --med-text: #FBBF24;
      --med-bg: #F59E0B1A;
      --med-border: #F59E0B40;

      --pass-text: #34D399;
      --pass-bg: #10B9811A;
      --pass-border: #10B98140;

      --radius: 6px;
      --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      --font-mono: "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }

    *, *::before, *::after {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    html {
      background-color: var(--bg-page);
      color: var(--text-primary);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    body {
      background-color: var(--bg-page);
      min-height: 100vh;
    }

    .tabular { font-variant-numeric: tabular-nums; }
    .mono { font-family: var(--font-mono); }

    /* Sticky Top Header Bar */
    .topbar {
      position: sticky;
      top: 0;
      z-index: 20;
      background-color: var(--bg-surface);
      border-bottom: 1px solid var(--border);
    }

    .topbar-inner {
      max-width: 1200px;
      margin: 0 auto;
      padding: 11px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }

    .topbar-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .brand-icon {
      width: 22px;
      height: 22px;
      border-radius: 4px;
      background-color: var(--bg-elevated);
      border: 1px solid var(--border);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 700;
      color: var(--text-primary);
      flex-shrink: 0;
    }

    .brand-name {
      font-size: 14px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--text-primary);
    }

    .ver-tag {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-muted);
      background-color: var(--bg-elevated);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 4px;
    }

    .sep {
      color: #374151;
      font-size: 13px;
      user-select: none;
    }

    .target-pill {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
      background-color: var(--bg-page);
      border: 1px solid var(--border);
      padding: 2px 8px;
      border-radius: 4px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      max-width: 340px;
    }

    .topbar-right {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-shrink: 0;
    }

    .meta-inline {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 12px;
      color: var(--text-muted);
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }

    .meta-inline strong {
      color: var(--text-secondary);
      font-weight: 500;
    }

    .commit-pill {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      background-color: var(--bg-page);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 4px;
    }

    .score-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 12px;
      font-weight: 600;
      padding: 3px 10px;
      border-radius: 4px;
      letter-spacing: -0.01em;
    }

    .score-pill.status-pass {
      color: var(--pass-text);
      background-color: var(--pass-bg);
      border: 1px solid var(--pass-border);
    }

    .score-pill.status-warn {
      color: var(--med-text);
      background-color: var(--med-bg);
      border: 1px solid var(--med-border);
    }

    .score-pill.status-fail {
      color: var(--crit-text);
      background-color: var(--crit-bg);
      border: 1px solid var(--crit-border);
    }

    .score-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background-color: currentColor;
    }

    /* Main Container */
    .main {
      max-width: 1200px;
      margin: 0 auto;
      padding: 20px 24px 48px;
    }

    /* 2-Column Summary Strip */
    .summary-grid {
      display: grid;
      grid-template-columns: 1.05fr 1fr;
      gap: 14px;
      margin-bottom: 16px;
    }

    .panel {
      background-color: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
    }

    .panel-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 11px 16px;
      border-bottom: 1px solid var(--border-subtle);
    }

    .panel-title {
      font-size: 13px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--text-primary);
    }

    .panel-meta {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 11px;
      color: var(--text-muted);
    }

    .panel-body {
      padding: 14px 16px;
    }

    /* NIST 4-Row Horizontal Bar List */
    .nist-list {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .nist-row-top {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 5px;
    }

    .nist-label-group {
      display: flex;
      align-items: baseline;
      gap: 8px;
      min-width: 0;
    }

    .nist-fn {
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 600;
      color: var(--text-primary);
      width: 64px;
      flex-shrink: 0;
    }

    .nist-desc {
      font-size: 12px;
      color: var(--text-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .nist-right {
      display: flex;
      align-items: baseline;
      gap: 10px;
      flex-shrink: 0;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 12px;
    }

    .nist-count {
      font-size: 11px;
      color: var(--text-muted);
    }

    .nist-score {
      font-weight: 600;
      width: 38px;
      text-align: right;
    }

    .bar-track {
      height: 4px;
      width: 100%;
      background-color: var(--bg-elevated);
      border-radius: 2px;
      overflow: hidden;
    }

    .bar-fill {
      height: 100%;
      border-radius: 2px;
    }

    /* OWASP Key-Value Table */
    .owasp-table {
      width: 100%;
      border-collapse: collapse;
    }

    .owasp-table tr {
      border-bottom: 1px solid var(--border-subtle);
    }

    .owasp-table tr:last-child {
      border-bottom: none;
    }

    .owasp-table td {
      padding: 7px 0;
      font-size: 12.5px;
      vertical-align: middle;
    }

    .owasp-cat { color: var(--text-secondary); }

    .owasp-cat-code {
      font-family: var(--font-mono);
      color: var(--text-primary);
      font-weight: 500;
      margin-right: 4px;
    }

    .owasp-num-cell {
      text-align: right;
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 12px;
      font-weight: 600;
      width: 56px;
    }

    .count-chip {
      display: inline-block;
      min-width: 24px;
      text-align: center;
      padding: 1px 7px;
      border-radius: 4px;
      background-color: var(--bg-elevated);
      border: 1px solid var(--border);
      color: var(--text-primary);
    }

    .count-chip.pass {
      color: var(--pass-text);
      background-color: var(--pass-bg);
      border-color: var(--pass-border);
    }

    .stack-footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 9px 16px;
      border-top: 1px solid var(--border-subtle);
      background-color: var(--bg-code);
      border-bottom-left-radius: var(--radius);
      border-bottom-right-radius: var(--radius);
    }

    .stack-label {
      font-size: 11px;
      color: var(--text-muted);
      font-family: var(--font-mono);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .stack-tags {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      align-items: center;
    }

    .stack-tag {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      background-color: var(--bg-elevated);
      border: 1px solid var(--border);
      padding: 1px 7px;
      border-radius: 4px;
    }

    .model-tag {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-primary);
      background-color: var(--bg-surface);
      border: 1px solid #374151;
      padding: 1px 7px;
      border-radius: 4px;
    }

    /* Policy Change Banner */
    .policy-banner {
      padding: 12px 16px;
      border-radius: var(--radius);
      margin-bottom: 16px;
      border: 1px solid var(--med-border);
      background-color: var(--med-bg);
    }

    .policy-banner.is-weakening {
      border-color: var(--crit-border);
      background-color: var(--crit-bg);
    }

    .policy-banner-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 6px;
    }

    .policy-banner-title {
      font-size: 13px;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: var(--med-text);
    }

    .policy-banner.is-weakening .policy-banner-title {
      color: var(--crit-text);
    }

    .policy-banner-list {
      margin-left: 16px;
      font-size: 12.5px;
      color: var(--text-primary);
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .policy-banner-note {
      margin-top: 6px;
      font-size: 11.5px;
      color: var(--text-secondary);
      font-family: var(--font-mono);
    }

    /* Exceptions Register */
    .exceptions-panel {
      margin-bottom: 16px;
    }

    .exc-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
    }

    .exc-table th {
      text-align: left;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 500;
      color: var(--text-muted);
      padding: 7px 14px;
      border-bottom: 1px solid var(--border-subtle);
      background-color: var(--bg-code);
    }

    .exc-table td {
      padding: 8px 14px;
      border-bottom: 1px solid var(--border-subtle);
      color: var(--text-secondary);
      vertical-align: top;
    }

    .exc-table tr:last-child td { border-bottom: none; }

    /* Filter Toolbar */
    .toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 8px 12px;
      margin-bottom: 12px;
      background-color: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
    }

    .tabs {
      display: flex;
      align-items: center;
      gap: 4px;
      flex-wrap: wrap;
    }

    .tab-btn {
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: 4px;
      border: 1px solid transparent;
      background-color: transparent;
      color: var(--text-secondary);
      font-family: var(--font-sans);
      font-size: 12px;
      font-weight: 500;
      transition: background-color 0.12s ease, color 0.12s ease, border-color 0.12s ease;
    }

    .tab-btn:hover {
      background-color: var(--bg-elevated);
      color: var(--text-primary);
    }

    .tab-btn.active {
      background-color: var(--bg-elevated);
      border-color: var(--border);
      color: var(--text-primary);
    }

    .tab-count {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 11px;
      color: var(--text-muted);
    }

    .tab-btn.active .tab-count { color: var(--text-secondary); }

    .dot-crit { color: var(--crit-text); }
    .dot-high { color: var(--high-text); }
    .dot-med  { color: var(--med-text); }
    .dot-low  { color: var(--pass-text); }

    .search-wrap {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .visible-counter {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 11px;
      color: var(--text-muted);
    }

    .search-input {
      background-color: var(--bg-page);
      border: 1px solid var(--border);
      border-radius: 4px;
      color: var(--text-primary);
      font-family: var(--font-mono);
      font-size: 12px;
      padding: 5px 10px;
      width: 260px;
      outline: none;
      transition: border-color 0.12s ease;
    }

    .search-input::placeholder { color: var(--text-muted); }
    .search-input:focus { border-color: #4B5563; }

    /* Findings List */
    .findings-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .finding-card {
      background-color: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow: hidden;
    }

    .finding-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 10px 14px;
      background-color: var(--bg-surface);
      border-bottom: 1px solid var(--border-subtle);
    }

    .finding-left {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      min-width: 0;
    }

    .sev-pill {
      font-family: var(--font-mono);
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.03em;
      padding: 1px 6px;
      border-radius: 4px;
      flex-shrink: 0;
    }

    .sev-CRITICAL { color: var(--crit-text); background-color: var(--crit-bg); border: 1px solid var(--crit-border); }
    .sev-HIGH     { color: var(--high-text); background-color: var(--high-bg); border: 1px solid var(--high-border); }
    .sev-MEDIUM   { color: var(--med-text);  background-color: var(--med-bg);  border: 1px solid var(--med-border); }
    .sev-LOW      { color: var(--pass-text); background-color: var(--pass-bg); border: 1px solid var(--pass-border); }

    .rule-id {
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 600;
      color: var(--text-primary);
    }

    .mid-dot { color: #4B5563; user-select: none; }

    .finding-title {
      font-size: 13px;
      font-weight: 500;
      letter-spacing: -0.01em;
      color: var(--text-primary);
    }

    .finding-right {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
      flex-wrap: wrap;
    }

    .meta-tag {
      font-family: var(--font-mono);
      font-size: 10.5px;
      color: var(--text-muted);
      padding: 1px 6px;
      border-radius: 4px;
      border: 1px solid var(--border-subtle);
      background-color: var(--bg-page);
    }

    .loc-badge {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 11.5px;
      color: var(--text-secondary);
      background-color: var(--bg-elevated);
      border: 1px solid var(--border);
      padding: 2px 7px;
      border-radius: 4px;
    }

    .finding-body {
      padding: 11px 14px 14px;
    }

    .finding-explanation {
      font-size: 12.5px;
      color: var(--text-secondary);
      margin-bottom: 10px;
      line-height: 1.5;
    }

    .crosswalk-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 11px;
    }

    /* Side-by-side Code & Diff Grid */
    .code-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }

    .code-pane {
      background-color: var(--bg-code);
      border: 1px solid var(--border);
      border-radius: 5px;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }

    .code-pane-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 5px 10px;
      background-color: var(--bg-elevated);
      border-bottom: 1px solid var(--border-subtle);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-muted);
    }

    .copy-btn {
      cursor: pointer;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 500;
      color: var(--text-secondary);
      background-color: var(--bg-surface);
      border: 1px solid var(--border);
      padding: 2px 8px;
      border-radius: 4px;
      transition: background-color 0.12s ease, color 0.12s ease, border-color 0.12s ease;
    }

    .copy-btn:hover {
      background-color: #222731;
      color: var(--text-primary);
      border-color: #374151;
    }

    .copy-btn.copied {
      color: var(--pass-text);
      background-color: var(--pass-bg);
      border-color: var(--pass-border);
    }

    /* IDE Code Table */
    .ide-table {
      width: 100%;
      border-collapse: collapse;
      font-family: var(--font-mono);
      font-size: 11.5px;
      line-height: 1.55;
      overflow-x: auto;
      display: block;
    }

    .ide-table tbody { display: table; width: 100%; }
    .ide-line td { padding: 1px 10px; white-space: pre; }

    .ide-gutter {
      width: 42px;
      text-align: right;
      color: #4B5563;
      user-select: none;
      font-variant-numeric: tabular-nums;
      border-right: 1px solid var(--border-subtle);
      padding-right: 8px !important;
      padding-left: 8px !important;
    }

    .ide-code { color: #D1D5DB; padding-left: 10px !important; }
    .ide-line.is-offending { background-color: #EF444414; }
    .ide-line.is-offending .ide-gutter { color: var(--crit-text); box-shadow: inset 2px 0 0 var(--crit-text); }
    .ide-line.is-offending .ide-code { color: var(--text-primary); }

    /* Diff Pre */
    .diff-block {
      padding: 6px 0;
      margin: 0;
      overflow-x: auto;
      font-family: var(--font-mono);
      font-size: 11.5px;
      line-height: 1.55;
      color: var(--text-secondary);
    }

    .diff-line { display: block; padding: 0 10px; white-space: pre; }
    .diff-del { color: var(--crit-text); background-color: #EF444414; }
    .diff-add { color: var(--pass-text); background-color: #10B98114; }

    /* Empty / Zero-Match State */
    .empty-box {
      background-color: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 36px 20px;
      text-align: center;
    }

    .empty-title {
      font-size: 14px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--pass-text);
      margin-bottom: 4px;
    }

    .empty-desc { font-size: 12.5px; color: var(--text-muted); }

    /* Attestation Scope & Control Boundary Panel */
    .scope-panel {
      margin-top: 20px;
    }

    .scope-badges {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }

    .coverage-badge {
      font-family: var(--font-mono);
      font-size: 10.5px;
      font-weight: 600;
      padding: 1px 7px;
      border-radius: 4px;
      color: var(--med-text);
      background-color: var(--med-bg);
      border: 1px solid var(--med-border);
    }

    .scope-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 18px;
    }

    .scope-col-title {
      font-size: 12px;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: var(--text-primary);
      margin-bottom: 8px;
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .scope-list {
      list-style: none;
      display: flex;
      flex-direction: column;
      gap: 6px;
      font-size: 12px;
      color: var(--text-secondary);
      line-height: 1.5;
    }

    .scope-list li {
      display: flex;
      align-items: flex-start;
      gap: 8px;
    }

    .scope-mark-in {
      color: var(--pass-text);
      font-family: var(--font-mono);
      font-weight: 700;
      flex-shrink: 0;
    }

    .scope-mark-out {
      color: var(--text-muted);
      font-family: var(--font-mono);
      flex-shrink: 0;
    }

    .scope-disclaimer {
      padding: 10px 16px;
      border-top: 1px solid var(--border-subtle);
      background-color: var(--bg-code);
      border-bottom-left-radius: var(--radius);
      border-bottom-right-radius: var(--radius);
      font-size: 11.5px;
      color: var(--text-muted);
      line-height: 1.5;
    }

    .scope-disclaimer strong {
      color: var(--text-secondary);
      font-weight: 600;
    }

    .footer {
      margin-top: 28px;
      padding-top: 14px;
      border-top: 1px solid var(--border-subtle);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-muted);
    }

    @media (max-width: 920px) {
      .summary-grid,
      .code-grid,
      .scope-grid { grid-template-columns: 1fr; }
      .search-input { width: 180px; }
    }
  </style>
</head>
<body>
  <!-- Sticky Top Header Bar -->
  <header class="topbar">
    <div class="topbar-inner">
      <div class="topbar-left">
        <span class="brand-icon" aria-hidden="true">A</span>
        <span class="brand-name">ashguard</span>
        <span class="ver-tag">v{{ report.tool_version }}</span>
        <span class="sep">/</span>
        <span class="target-pill" title="{{ report.target_path }}">{{ report.target_path }}</span>
      </div>

      <div class="topbar-right">
        <div class="meta-inline">
          {% if report.provenance.is_available %}
          <span class="commit-pill" title="Git commit provenance">{{ report.provenance.branch }}@{{ report.provenance.commit_short }}{% if report.provenance.is_dirty %}*{% endif %}</span>
          {% endif %}
          <span><strong>{{ report.scanned_files }}</strong> file{{ '' if report.scanned_files == 1 else 's' }}</span>
          <span class="sep">·</span>
          <span>{{ report.timestamp }}</span>
        </div>
        <div class="score-pill {{ score_status_class }}" title="AI Governance Readiness Score">
          <span class="score-dot"></span>
          <span>{{ report.readiness_score }}/100 · GRADE {{ report.risk_grade }}</span>
        </div>
      </div>
    </div>
  </header>

  <main class="main">
    {% if report.policy_change.detected %}
    <section class="policy-banner{{ ' is-weakening' if report.policy_change.is_weakening else '' }}" role="alert">
      <div class="policy-banner-head">
        <span class="policy-banner-title">
          {{ 'POLICY WEAKENED — Mandatory AppSec / MRM Review Required' if report.policy_change.is_weakening else 'Governance Policy Modified (.ashguard.toml)' }}
        </span>
        <span class="panel-meta">{{ report.policy_change.config_rel_path }} vs {{ report.policy_change.base_ref or 'HEAD' }}</span>
      </div>
      <ul class="policy-banner-list">
        {% for reason in report.policy_change.summary_reasons %}
        <li>{{ reason }}</li>
        {% endfor %}
      </ul>
      <div class="policy-banner-note">Segregation of Duties: verify .github/CODEOWNERS approval before merging.</div>
    </section>
    {% endif %}

    <!-- 2-Column Summary Strip -->
    <section class="summary-grid">
      <!-- Left: NIST AI RMF 1.0 Posture -->
      <div class="panel">
        <div class="panel-header">
          <h2 class="panel-title">NIST AI RMF 1.0 Posture</h2>
          <span class="panel-meta">{{ report.compliance_status }}</span>
        </div>
        <div class="panel-body">
          <div class="nist-list">
            {% for item in nist_bars %}
            <div>
              <div class="nist-row-top">
                <div class="nist-label-group">
                  <span class="nist-fn">{{ item.name }}</span>
                  <span class="nist-desc">{{ item.subtitle }}</span>
                </div>
                <div class="nist-right">
                  <span class="nist-count">{{ item.count }} issue{{ '' if item.count == 1 else 's' }}</span>
                  <span class="nist-score" style="color: {{ item.color }};">{{ item.score }}%</span>
                </div>
              </div>
              <div class="bar-track">
                <div class="bar-fill" style="width: {{ item.score }}%; background-color: {{ item.color }};"></div>
              </div>
            </div>
            {% endfor %}
          </div>
        </div>
      </div>

      <!-- Right: OWASP LLM Top 10 Breakdown -->
      <div class="panel" style="display: flex; flex-direction: column; justify-content: space-between;">
        <div>
          <div class="panel-header">
            <h2 class="panel-title">OWASP LLM Top 10 Breakdown</h2>
            <span class="panel-meta">{{ report.findings | length }} open{% if report.accepted_findings %} · {{ report.accepted_findings | length }} accepted{% endif %}</span>
          </div>
          <div class="panel-body" style="padding-top: 6px; padding-bottom: 8px;">
            <table class="owasp-table">
              <tbody>
                {% if report.owasp_counts %}
                  {% for cat, cnt in report.owasp_counts.items() %}
                  {% set parts = cat.split(': ', 1) %}
                  <tr>
                    <td class="owasp-cat">
                      {% if parts | length == 2 %}
                        <span class="owasp-cat-code">{{ parts[0] }}</span> {{ parts[1] }}
                      {% else %}
                        {{ cat }}
                      {% endif %}
                    </td>
                    <td class="owasp-num-cell">
                      <span class="count-chip">{{ cnt }}</span>
                    </td>
                  </tr>
                  {% endfor %}
                {% else %}
                  <tr>
                    <td class="owasp-cat">All OWASP LLM Top 10 Static Controls</td>
                    <td class="owasp-num-cell"><span class="count-chip pass">PASS</span></td>
                  </tr>
                {% endif %}
              </tbody>
            </table>
          </div>
        </div>

        <div class="stack-footer">
          <span class="stack-label">Stack &amp; Models</span>
          <div class="stack-tags">
            {% for m in report.detected_models %}
            <span class="model-tag" title="Detected model ID">{{ m }}</span>
            {% endfor %}
            {% if stack_items %}
              {% for item in stack_items %}
              <span class="stack-tag">{{ item }}</span>
              {% endfor %}
            {% elif not report.detected_models %}
              <span class="stack-tag">none detected</span>
            {% endif %}
          </div>
        </div>
      </div>
    </section>

    {% if report.expired_exceptions %}
    <section class="panel exceptions-panel" style="border-color: var(--crit-border);">
      <div class="panel-header">
        <h2 class="panel-title" style="color: var(--crit-text);">Expired Risk Exceptions</h2>
        <span class="panel-meta">{{ report.expired_exceptions | length }} expired — CI gate blocked</span>
      </div>
      <table class="exc-table">
        <thead>
          <tr>
            <th>Rule ID</th>
            <th>File Pattern</th>
            <th>Owner</th>
            <th>Approver</th>
            <th>Expired On</th>
          </tr>
        </thead>
        <tbody>
          {% for e in report.expired_exceptions %}
          <tr>
            <td class="mono" style="color: var(--crit-text);">{{ e.rule_id }}</td>
            <td class="mono">{{ e.file_path }}</td>
            <td>{{ e.owner }}</td>
            <td>{{ e.approver }}</td>
            <td class="mono tabular" style="color: var(--crit-text);">{{ e.expires_on }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>
    {% endif %}

    {% if report.accepted_findings %}
    <section class="panel exceptions-panel">
      <div class="panel-header">
        <h2 class="panel-title">Approved Risk Exceptions Register</h2>
        <span class="panel-meta">{{ report.accepted_findings | length }} active time-bound waiver{{ '' if (report.accepted_findings | length) == 1 else 's' }}</span>
      </div>
      <table class="exc-table">
        <thead>
          <tr>
            <th>Rule ID</th>
            <th>Location</th>
            <th>Approver</th>
            <th>Compensating Control</th>
            <th>Expires</th>
          </tr>
        </thead>
        <tbody>
          {% for a in report.accepted_findings %}
          <tr>
            <td class="mono" style="color: var(--text-primary);">{{ a.finding.rule_id }}</td>
            <td class="mono">{{ a.finding.file_path }}:{{ a.finding.line_number }}</td>
            <td>{{ a.approver }}</td>
            <td>{{ a.compensating_control }}</td>
            <td class="mono tabular" style="color: var(--pass-text);">{{ a.expires_on }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>
    {% endif %}

    <!-- Interactive Filter Toolbar -->
    <section class="toolbar">
      <div class="tabs" id="severity-filters" role="tablist" aria-label="Severity filter">
        <button class="tab-btn active" type="button" data-filter="ALL">
          <span>All</span><span class="tab-count">{{ report.findings | length }}</span>
        </button>
        <button class="tab-btn" type="button" data-filter="CRITICAL">
          <span class="dot-crit">●</span><span>Critical</span><span class="tab-count">{{ sev.CRITICAL }}</span>
        </button>
        <button class="tab-btn" type="button" data-filter="HIGH">
          <span class="dot-high">●</span><span>High</span><span class="tab-count">{{ sev.HIGH }}</span>
        </button>
        <button class="tab-btn" type="button" data-filter="MEDIUM">
          <span class="dot-med">●</span><span>Medium</span><span class="tab-count">{{ sev.MEDIUM }}</span>
        </button>
        <button class="tab-btn" type="button" data-filter="LOW">
          <span class="dot-low">●</span><span>Low</span><span class="tab-count">{{ sev.LOW }}</span>
        </button>
      </div>

      <div class="search-wrap">
        <span class="visible-counter" id="visible-counter">{{ report.findings | length }} shown</span>
        <input
          id="search-box"
          class="search-input"
          type="search"
          placeholder="Filter rule, file, NIST, ISO, SOC2..."
          aria-label="Filter findings"
        />
      </div>
    </section>

    <!-- Findings List -->
    <section class="findings-list" id="findings-container">
      {% if finding_views %}
        {% for item in finding_views %}
        {% set f = item.finding %}
        {% set c = f.controls %}
        <article
          class="finding-card"
          data-severity="{{ f.severity.value }}"
          data-search="{{ (f.rule_id ~ ' ' ~ f.title ~ ' ' ~ f.owasp_category ~ ' ' ~ c.nist_ai_rmf ~ ' ' ~ c.nist_ai_600_1 ~ ' ' ~ c.iso_42001 ~ ' ' ~ c.eu_ai_act ~ ' ' ~ c.soc2 ~ ' ' ~ c.mitre_atlas ~ ' ' ~ f.file_path ~ ' ' ~ f.explanation) | lower }}"
        >
          <div class="finding-header">
            <div class="finding-left">
              <span class="sev-pill sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
              <span class="rule-id">{{ f.rule_id }}</span>
              <span class="mid-dot">·</span>
              <span class="finding-title">{{ f.title }}</span>
            </div>
            <div class="finding-right">
              <span class="meta-tag">{{ f.owasp_category.split(':')[0] }}</span>
              <span class="meta-tag">NIST {{ c.nist_ai_rmf }}</span>
              <span class="loc-badge">{{ f.file_path }}:{{ f.line_number }}</span>
            </div>
          </div>

          <div class="finding-body">
            <p class="finding-explanation">{{ f.explanation }}</p>

            <div class="crosswalk-strip">
              <span class="meta-tag">600-1 {{ c.nist_ai_600_1 }}</span>
              <span class="meta-tag">ISO 42001 {{ c.iso_42001 }}</span>
              <span class="meta-tag">EU AI Act {{ c.eu_ai_act }}</span>
              <span class="meta-tag">SOC 2 {{ c.soc2 }}</span>
              <span class="meta-tag">ATLAS {{ c.mitre_atlas }}</span>
            </div>

            <div class="code-grid">
              <!-- IDE Source Snippet -->
              <div class="code-pane">
                <div class="code-pane-bar">
                  <span>{{ f.file_path }}</span>
                  <span class="tabular">Line {{ f.line_number }}</span>
                </div>
                <table class="ide-table">
                  <tbody>
                    {% for line in item.snippet_lines %}
                    <tr class="ide-line{{ ' is-offending' if line.is_offending else '' }}">
                      <td class="ide-gutter">{{ line.lineno }}</td>
                      <td class="ide-code">{{ line.code }}</td>
                    </tr>
                    {% endfor %}
                  </tbody>
                </table>
              </div>

              <!-- Remediation Diff -->
              <div class="code-pane">
                <div class="code-pane-bar">
                  <span>Remediation diff</span>
                  <button class="copy-btn" type="button" data-copy="{{ f.remediation_diff | e }}">Copy fix</button>
                </div>
                <pre class="diff-block">{% for line in f.remediation_diff.splitlines() %}<span class="diff-line{% if line.startswith('-') %} diff-del{% elif line.startswith('+') %} diff-add{% endif %}">{{ line }}</span>{% endfor %}</pre>
              </div>
            </div>
          </div>
        </article>
        {% endfor %}
      {% else %}
        <div class="empty-box">
          <div class="empty-title">All static security checks passed</div>
          <p class="empty-desc">Zero open OWASP LLM Top 10 or AI supply-chain findings detected (Readiness Score 100/100).</p>
        </div>
      {% endif %}
    </section>

    <div id="no-matches" class="empty-box" style="display: none;">
      <div class="empty-title" style="color: var(--text-primary);">No matching findings</div>
      <p class="empty-desc">Adjust the severity tab or clear the filter query to view all results.</p>
    </div>

    <!-- Attestation Scope & Control Boundary -->
    <section class="panel scope-panel" aria-label="Attestation Scope and Control Boundary">
      <div class="panel-header">
        <h2 class="panel-title">Attestation Scope &amp; Control Boundary</h2>
        <div class="scope-badges">
          <span class="coverage-badge">{{ scope.control_coverage }}</span>
          <span class="meta-tag">{{ scope.verification_method }}</span>
        </div>
      </div>
      <div class="panel-body">
        <div class="scope-grid">
          <div>
            <h3 class="scope-col-title">
              <span class="scope-mark-in">✓</span>
              <span>Static Code Technical Controls Verified (Automated)</span>
            </h3>
            <ul class="scope-list">
              {% for item in scope.in_scope %}
              <li><span class="scope-mark-in">+</span><span>{{ item }}</span></li>
              {% endfor %}
            </ul>
          </div>
          <div>
            <h3 class="scope-col-title">
              <span class="scope-mark-out">○</span>
              <span>Organizational, Data, &amp; Runtime Controls Required (Out of Scope)</span>
            </h3>
            <ul class="scope-list">
              {% for item in scope.out_of_scope %}
              <li><span class="scope-mark-out">-</span><span>{{ item }}</span></li>
              {% endfor %}
            </ul>
          </div>
        </div>
      </div>
      <div class="scope-disclaimer">
        <strong>Scope &amp; Limitations Disclaimer:</strong> {{ scope.disclaimer }}
      </div>
    </section>

    <footer class="footer">
      <span>ashguard v{{ report.tool_version }} · deterministic offline AST &amp; regex audit</span>
      <span class="tabular">sha256:{{ report.evidence_sha256[:16] }} · zero external API calls</span>
    </footer>
  </main>

  <script>
    (function () {
      const tabs = document.querySelectorAll('#severity-filters .tab-btn');
      const searchBox = document.getElementById('search-box');
      const cards = Array.from(document.querySelectorAll('.finding-card'));
      const noMatches = document.getElementById('no-matches');
      const counter = document.getElementById('visible-counter');
      let activeSeverity = 'ALL';

      function applyFilters() {
        const query = (searchBox ? searchBox.value : '').trim().toLowerCase();
        let visible = 0;
        cards.forEach((card) => {
          const matchesSev = activeSeverity === 'ALL' || card.dataset.severity === activeSeverity;
          const matchesQuery = !query || (card.dataset.search || '').includes(query);
          const show = matchesSev && matchesQuery;
          card.style.display = show ? '' : 'none';
          if (show) visible += 1;
        });
        if (counter) {
          counter.textContent = visible + ' shown';
        }
        if (cards.length > 0 && noMatches) {
          noMatches.style.display = visible === 0 ? '' : 'none';
        }
      }

      tabs.forEach((tab) => {
        tab.addEventListener('click', () => {
          tabs.forEach((t) => t.classList.remove('active'));
          tab.classList.add('active');
          activeSeverity = tab.dataset.filter || 'ALL';
          applyFilters();
        });
      });

      if (searchBox) {
        searchBox.addEventListener('input', applyFilters);
      }

      document.querySelectorAll('.copy-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const raw = btn.getAttribute('data-copy') || '';
          const cleanFix = raw
            .split('\\n')
            .filter((l) => !l.startsWith('-'))
            .map((l) => (l.startsWith('+ ') ? l.slice(2) : l.startsWith('+') ? l.slice(1) : l))
            .join('\\n');
          try {
            await navigator.clipboard.writeText(cleanFix);
          } catch (_) {
            const ta = document.createElement('textarea');
            ta.value = cleanFix;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
          }
          const orig = btn.textContent;
          btn.textContent = 'Copied!';
          btn.classList.add('copied');
          setTimeout(() => {
            btn.textContent = orig;
            btn.classList.remove('copied');
          }, 1500);
        });
      });
    })();
  </script>
</body>
</html>
"""
)


def _score_color(score: int) -> str:
    if score >= 85:
        return "#34D399"
    if score >= 60:
        return "#FBBF24"
    return "#F87171"


def _score_status_class(score: int) -> str:
    if score >= 85:
        return "status-pass"
    if score >= 60:
        return "status-warn"
    return "status-fail"


def _parse_snippet_lines(finding: Finding) -> list[dict[str, Any]]:
    """Parse `  20 | code` snippets into structured IDE rows with offending-line flag."""
    parsed: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(finding.code_snippet.splitlines(), start=1):
        if " | " in raw_line:
            prefix, code = raw_line.split(" | ", 1)
            lineno_str = prefix.strip()
            try:
                lineno_int = int(lineno_str)
            except ValueError:
                lineno_int = idx
        else:
            lineno_str = str(finding.line_number)
            lineno_int = finding.line_number
            code = raw_line
        parsed.append(
            {
                "lineno": lineno_str,
                "code": code,
                "is_offending": lineno_int == finding.line_number,
            }
        )
    return parsed


def render_html_report(report: AuditReport) -> str:
    """Render the standalone security-engineering HTML report string."""
    score = report.readiness_score

    nist_meta = [
        ("GOVERN", "Policies, credentials & agency bounds"),
        ("MAP", "Supply chain, dependencies & provenance"),
        ("MEASURE", "Token caps & timeout guardrails"),
        ("MANAGE", "Prompt injection & output controls"),
    ]
    nist_bars = [
        {
            "name": name,
            "subtitle": subtitle,
            "score": report.nist_scores[name],
            "count": report.nist_counts[name],
            "color": _score_color(report.nist_scores[name]),
        }
        for name, subtitle in nist_meta
    ]

    stack_items = list(report.detected_providers)
    for fw in report.detected_frameworks:
        if fw not in stack_items:
            stack_items.append(fw)

    finding_views = [
        {
            "finding": f,
            "snippet_lines": _parse_snippet_lines(f),
        }
        for f in report.findings
    ]

    return HTML_DASHBOARD_TEMPLATE.render(
        report=report,
        scope=report.attestation_scope,
        sev=report.severity_counts,
        score_color=_score_color(score),
        score_status_class=_score_status_class(score),
        nist_bars=nist_bars,
        stack_items=stack_items,
        finding_views=finding_views,
    )


def write_html_report(report: AuditReport, output_path: str | Path) -> Path:
    """Write the standalone `ashguard-report.html` file to disk."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_html_report(report), encoding="utf-8")
    return dest
