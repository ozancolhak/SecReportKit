"""
SecReport - HTML Rapor Üretici
Profesyonel pentest raporu HTML çıktısı — CSS dahil, tek dosya.
"""

import datetime
from modules.cvss import SEVERITY_COLORS
from utils.banner import ok, info

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "NONE": 5}

def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#6b7280")
    return f'<span class="badge" style="background:{color}">{severity}</span>'

def cvss_gauge(score: float, color: str) -> str:
    pct = (score / 10) * 100
    return f"""
    <div class="cvss-gauge">
      <div class="cvss-score" style="color:{color}">{score}</div>
      <div class="gauge-bar"><div class="gauge-fill" style="width:{pct}%;background:{color}"></div></div>
      <div class="gauge-label">/ 10.0</div>
    </div>"""

def build_html(meta: dict, findings: list, stats: dict) -> str:
    now        = datetime.datetime.now().strftime("%B %d, %Y")
    company    = meta.get("company", "Target Organization")
    assessor   = meta.get("assessor", "Security Team")
    scope      = meta.get("scope", "N/A")
    start_date = meta.get("start_date", "N/A")
    end_date   = meta.get("end_date", "N/A")
    report_ver = meta.get("version", "1.0")
    confidential = meta.get("confidential", True)

    # Sort by severity
    findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))

    # Executive summary stats
    total    = stats["total"]
    critical = stats.get("CRITICAL", 0)
    high     = stats.get("HIGH", 0)
    medium   = stats.get("MEDIUM", 0)
    low      = stats.get("LOW", 0)
    info_c   = stats.get("INFO", 0)
    avg_cvss = stats.get("avg_cvss", 0.0)
    risk_level = "CRITICAL" if critical > 0 else "HIGH" if high > 0 else "MEDIUM" if medium > 0 else "LOW"
    risk_color = SEVERITY_COLORS.get(risk_level, "#6b7280")

    # Finding cards
    finding_cards = ""
    for f in findings_sorted:
        color      = f.get("cvss_detail", {}).get("color", SEVERITY_COLORS.get(f["severity"], "#6b7280"))
        score      = f.get("cvss_score", 0.0)
        vector_str = f.get("cvss_vector", "")
        affected   = "".join(f'<li><code>{a}</code></li>' for a in f.get("affected", []))
        refs       = "".join(f'<li><a href="{r}" target="_blank">{r}</a></li>'
                             if r.startswith("http") else f'<li>{r}</li>'
                             for r in f.get("references", []))
        tags = "".join(f'<span class="tag">{t}</span>' for t in f.get("tags", []))
        proof_html = f'<pre class="code-block">{f["proof"]}</pre>' if f.get("proof") else ""
        gauge      = cvss_gauge(score, color) if score else ""
        vector_html = f'<div class="vector-str"><code>{vector_str}</code></div>' if vector_str else ""

        finding_cards += f"""
        <div class="finding-card" id="{f['id']}">
          <div class="finding-header" style="border-left: 4px solid {color}">
            <div class="finding-meta">
              <span class="finding-id">{f['id']}</span>
              {severity_badge(f['severity'])}
              <span class="finding-cat">{f.get('category','')}</span>
            </div>
            <h3 class="finding-title">{f['title']}</h3>
            <div class="finding-tags">{tags}</div>
          </div>
          <div class="finding-body">
            <div class="finding-grid">
              <div class="finding-info">
                <div class="info-row"><span class="label">Status</span><span class="value status-{f.get('status','Open').lower()}">{f.get('status','Open')}</span></div>
                <div class="info-row"><span class="label">Discovered</span><span class="value">{f.get('discovered','')}</span></div>
                <div class="info-row"><span class="label">Category</span><span class="value">{f.get('category','')}</span></div>
              </div>
              <div class="cvss-section">
                {gauge}
                {vector_html}
              </div>
            </div>
            <div class="section-block">
              <h4>Affected Components</h4>
              <ul class="affected-list">{affected}</ul>
            </div>
            <div class="section-block">
              <h4>Description</h4>
              <p>{f.get('description','')}</p>
            </div>
            <div class="section-block">
              <h4>Impact</h4>
              <p class="impact-text">{f.get('impact','')}</p>
            </div>
            {"<div class='section-block'><h4>Proof of Concept</h4>" + proof_html + "</div>" if f.get('proof') else ""}
            <div class="section-block remediation">
              <h4>Remediation</h4>
              <p>{f.get('remediation','')}</p>
            </div>
            {"<div class='section-block'><h4>References</h4><ul class='ref-list'>" + refs + "</ul></div>" if f.get('references') else ""}
          </div>
        </div>"""

    # TOC
    toc = "".join(
        f'<li><a href="#{f["id"]}">'
        f'<span class="toc-id">{f["id"]}</span>'
        f'<span class="toc-sev" style="color:{f.get("cvss_detail",{}).get("color", SEVERITY_COLORS.get(f["severity"],"#6b7280"))}">[{f["severity"]}]</span> '
        f'{f["title"]}</a></li>'
        for f in findings_sorted
    )

    # Category breakdown
    cats = {}
    for f in findings:
        cats[f.get("category","Other")] = cats.get(f.get("category","Other"), 0) + 1
    cat_rows = "".join(
        f'<tr><td>{cat}</td><td>{count}</td></tr>'
        for cat, count in sorted(cats.items(), key=lambda x: x[1], reverse=True)
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Penetration Test Report — {company}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #f8fafc; color: #1e293b; line-height: 1.6; }}
    a {{ color: #2563eb; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code {{ font-family: 'Cascadia Code', 'Fira Code', monospace; font-size: 0.85em; background: #f1f5f9; padding: 2px 6px; border-radius: 4px; }}

    /* Cover Page */
    .cover {{ min-height: 100vh; background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 50%, #0f172a 100%); color: white; display: flex; flex-direction: column; justify-content: center; align-items: center; text-align: center; padding: 4rem 2rem; page-break-after: always; }}
    .cover-logo {{ font-size: 3rem; margin-bottom: 1rem; }}
    .cover h1 {{ font-size: 2.8rem; font-weight: 800; letter-spacing: -0.5px; margin-bottom: 0.5rem; }}
    .cover h2 {{ font-size: 1.4rem; font-weight: 400; color: #94a3b8; margin-bottom: 3rem; }}
    .cover-meta {{ background: rgba(255,255,255,0.07); border: 1px solid rgba(255,255,255,0.1); border-radius: 12px; padding: 2rem 3rem; margin-bottom: 2rem; min-width: 400px; }}
    .cover-meta table {{ width: 100%; border-collapse: collapse; }}
    .cover-meta td {{ padding: 0.5rem 1rem; text-align: left; }}
    .cover-meta td:first-child {{ color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .cover-meta td:last-child {{ color: white; font-weight: 500; }}
    .confidential-badge {{ background: #dc2626; color: white; padding: 0.3rem 1rem; border-radius: 20px; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; }}
    .risk-summary-cover {{ margin-top: 2rem; }}
    .risk-level-badge {{ display: inline-block; padding: 0.5rem 2rem; border-radius: 8px; font-size: 1.2rem; font-weight: 700; background: {risk_color}; color: white; }}

    /* Layout */
    .container {{ max-width: 1100px; margin: 0 auto; padding: 2rem; }}
    .page-section {{ background: white; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-bottom: 2rem; overflow: hidden; }}

    /* Section Headers */
    .section-title {{ background: #0f172a; color: white; padding: 1.2rem 2rem; font-size: 1.1rem; font-weight: 700; letter-spacing: 0.03em; text-transform: uppercase; }}
    .section-body {{ padding: 2rem; }}

    /* Stats Cards */
    .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
    .stat-card {{ background: white; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.2rem; text-align: center; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }}
    .stat-card .stat-number {{ font-size: 2.2rem; font-weight: 800; line-height: 1; }}
    .stat-card .stat-label {{ font-size: 0.75rem; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 0.3rem; }}
    .stat-critical {{ border-top: 3px solid #dc2626; }} .stat-critical .stat-number {{ color: #dc2626; }}
    .stat-high {{ border-top: 3px solid #ea580c; }} .stat-high .stat-number {{ color: #ea580c; }}
    .stat-medium {{ border-top: 3px solid #d97706; }} .stat-medium .stat-number {{ color: #d97706; }}
    .stat-low {{ border-top: 3px solid #16a34a; }} .stat-low .stat-number {{ color: #16a34a; }}
    .stat-info {{ border-top: 3px solid #2563eb; }} .stat-info .stat-number {{ color: #2563eb; }}
    .stat-total {{ border-top: 3px solid #0f172a; }} .stat-total .stat-number {{ color: #0f172a; }}

    /* Risk Bar */
    .risk-bar-wrap {{ margin: 1.5rem 0; }}
    .risk-bar-label {{ font-size: 0.85rem; color: #64748b; margin-bottom: 0.5rem; }}
    .risk-bar {{ height: 12px; background: #e2e8f0; border-radius: 6px; overflow: hidden; display: flex; }}
    .risk-seg {{ height: 100%; transition: width 0.3s; }}

    /* Executive Summary */
    .exec-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 2rem; }}
    .exec-block h4 {{ font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 0.75rem; }}
    .scope-list {{ list-style: none; }}
    .scope-list li {{ padding: 0.3rem 0; border-bottom: 1px solid #f1f5f9; font-size: 0.9rem; }}
    .scope-list li:before {{ content: '→ '; color: #2563eb; }}
    .cat-table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    .cat-table th {{ text-align: left; padding: 0.5rem; background: #f8fafc; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; }}
    .cat-table td {{ padding: 0.5rem; border-bottom: 1px solid #f1f5f9; }}

    /* TOC */
    .toc-list {{ list-style: none; }}
    .toc-list li {{ border-bottom: 1px solid #f1f5f9; }}
    .toc-list a {{ display: flex; align-items: center; gap: 0.75rem; padding: 0.6rem 0; color: #1e293b; font-size: 0.9rem; }}
    .toc-list a:hover {{ color: #2563eb; text-decoration: none; background: #f8fafc; padding-left: 0.5rem; border-radius: 4px; }}
    .toc-id {{ font-family: monospace; font-size: 0.8rem; background: #f1f5f9; padding: 2px 6px; border-radius: 4px; color: #64748b; }}
    .toc-sev {{ font-weight: 700; font-size: 0.8rem; }}

    /* Finding Cards */
    .finding-card {{ background: white; border: 1px solid #e2e8f0; border-radius: 12px; margin-bottom: 1.5rem; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
    .finding-header {{ padding: 1.5rem; background: #fafafa; }}
    .finding-meta {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.75rem; flex-wrap: wrap; }}
    .finding-id {{ font-family: monospace; font-size: 0.85rem; font-weight: 700; color: #64748b; background: #f1f5f9; padding: 2px 8px; border-radius: 4px; }}
    .finding-cat {{ font-size: 0.8rem; color: #64748b; background: #f1f5f9; padding: 2px 8px; border-radius: 4px; }}
    .finding-title {{ font-size: 1.2rem; font-weight: 700; color: #0f172a; }}
    .finding-tags {{ display: flex; gap: 0.4rem; flex-wrap: wrap; margin-top: 0.75rem; }}
    .tag {{ font-size: 0.72rem; padding: 2px 8px; border-radius: 12px; background: #eff6ff; color: #2563eb; font-weight: 500; }}
    .finding-body {{ padding: 1.5rem; }}
    .finding-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 1.5rem; }}
    .info-row {{ display: flex; align-items: center; gap: 1rem; padding: 0.4rem 0; border-bottom: 1px solid #f1f5f9; font-size: 0.9rem; }}
    .info-row .label {{ color: #64748b; font-size: 0.8rem; min-width: 90px; }}
    .status-open {{ color: #dc2626; font-weight: 600; }}
    .status-resolved {{ color: #16a34a; font-weight: 600; }}
    .status-accepted {{ color: #d97706; font-weight: 600; }}

    /* CVSS Gauge */
    .cvss-gauge {{ display: flex; align-items: center; gap: 1rem; }}
    .cvss-score {{ font-size: 2.5rem; font-weight: 900; line-height: 1; }}
    .gauge-bar {{ flex: 1; height: 8px; background: #e2e8f0; border-radius: 4px; overflow: hidden; }}
    .gauge-fill {{ height: 100%; border-radius: 4px; }}
    .gauge-label {{ font-size: 0.85rem; color: #94a3b8; }}
    .vector-str {{ margin-top: 0.75rem; font-size: 0.75rem; }}

    /* Blocks */
    .section-block {{ margin-bottom: 1.25rem; }}
    .section-block h4 {{ font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 0.5rem; font-weight: 600; }}
    .section-block p {{ font-size: 0.92rem; color: #334155; }}
    .affected-list {{ list-style: none; }}
    .affected-list li {{ padding: 0.25rem 0; font-size: 0.88rem; }}
    .impact-text {{ color: #7c3aed; font-style: italic; }}
    .code-block {{ background: #0f172a; color: #e2e8f0; padding: 1rem; border-radius: 8px; font-size: 0.82rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }}
    .remediation {{ background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; padding: 1rem 1.25rem; }}
    .remediation h4 {{ color: #166534; }}
    .remediation p {{ color: #166534; }}
    .ref-list {{ list-style: none; }}
    .ref-list li {{ padding: 0.2rem 0; font-size: 0.85rem; }}
    .badge {{ display: inline-block; color: white; padding: 3px 10px; border-radius: 12px; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.05em; }}

    /* Footer */
    footer {{ text-align: center; padding: 2rem; color: #94a3b8; font-size: 0.82rem; }}

    @media print {{
      .cover {{ page-break-after: always; }}
      .finding-card {{ break-inside: avoid; }}
      body {{ background: white; }}
      .container {{ max-width: 100%; }}
    }}
  </style>
</head>
<body>

<!-- COVER PAGE -->
<div class="cover">
  <div class="cover-logo">🛡️</div>
  <h1>Penetration Test Report</h1>
  <h2>{company}</h2>
  <div class="cover-meta">
    <table>
      <tr><td>Client</td><td>{company}</td></tr>
      <tr><td>Assessor</td><td>{assessor}</td></tr>
      <tr><td>Start Date</td><td>{start_date}</td></tr>
      <tr><td>End Date</td><td>{end_date}</td></tr>
      <tr><td>Report Date</td><td>{now}</td></tr>
      <tr><td>Version</td><td>{report_ver}</td></tr>
      <tr><td>Scope</td><td>{scope}</td></tr>
    </table>
  </div>
  {"<div><span class='confidential-badge'>⚠ Confidential</span></div>" if confidential else ""}
  <div class="risk-summary-cover">
    <div style="color:#94a3b8;font-size:0.85rem;margin-bottom:0.5rem">OVERALL RISK LEVEL</div>
    <div class="risk-level-badge">{risk_level}</div>
  </div>
</div>

<div class="container">

  <!-- EXECUTIVE SUMMARY -->
  <div class="page-section">
    <div class="section-title">Executive Summary</div>
    <div class="section-body">
      <div class="stats-grid">
        <div class="stat-card stat-total"><div class="stat-number">{total}</div><div class="stat-label">Total Findings</div></div>
        <div class="stat-card stat-critical"><div class="stat-number">{critical}</div><div class="stat-label">Critical</div></div>
        <div class="stat-card stat-high"><div class="stat-number">{high}</div><div class="stat-label">High</div></div>
        <div class="stat-card stat-medium"><div class="stat-number">{medium}</div><div class="stat-label">Medium</div></div>
        <div class="stat-card stat-low"><div class="stat-number">{low}</div><div class="stat-label">Low</div></div>
        <div class="stat-card stat-info"><div class="stat-number">{avg_cvss}</div><div class="stat-label">Avg CVSS</div></div>
      </div>

      <div class="risk-bar-wrap">
        <div class="risk-bar-label">Severity Distribution</div>
        <div class="risk-bar">
          <div class="risk-seg" style="width:{(critical/total*100) if total else 0:.1f}%;background:#dc2626" title="Critical: {critical}"></div>
          <div class="risk-seg" style="width:{(high/total*100) if total else 0:.1f}%;background:#ea580c" title="High: {high}"></div>
          <div class="risk-seg" style="width:{(medium/total*100) if total else 0:.1f}%;background:#d97706" title="Medium: {medium}"></div>
          <div class="risk-seg" style="width:{(low/total*100) if total else 0:.1f}%;background:#16a34a" title="Low: {low}"></div>
          <div class="risk-seg" style="width:{(info_c/total*100) if total else 0:.1f}%;background:#2563eb" title="Info: {info_c}"></div>
        </div>
      </div>

      <div class="exec-grid">
        <div class="exec-block">
          <h4>Assessment Scope</h4>
          <ul class="scope-list">
            {"".join(f"<li>{s.strip()}</li>" for s in scope.split(","))}
          </ul>
        </div>
        <div class="exec-block">
          <h4>Findings by Category</h4>
          <table class="cat-table">
            <tr><th>Category</th><th>Count</th></tr>
            {cat_rows}
          </table>
        </div>
      </div>
    </div>
  </div>

  <!-- TABLE OF CONTENTS -->
  <div class="page-section">
    <div class="section-title">Table of Contents</div>
    <div class="section-body">
      <ul class="toc-list">{toc}</ul>
    </div>
  </div>

  <!-- FINDINGS -->
  <div class="page-section">
    <div class="section-title">Detailed Findings ({total})</div>
    <div class="section-body">
      {finding_cards}
    </div>
  </div>

</div>

<footer>
  <p>Generated by <strong>SecReport</strong> | {now} | Confidential — For authorized recipients only</p>
</footer>
</body>
</html>"""

    return html

def generate_html(meta: dict, findings: list, stats: dict, output_path: str):
    info("Generating HTML report...")
    html = build_html(meta, findings, stats)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    ok(f"HTML report saved → {output_path}")
