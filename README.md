# 📋 SecReport

**Professional Penetration Test Report Generator**  
Transform raw pentest findings into a polished, client-ready HTML report — with CVSS 3.1 scoring, executive summary, severity distribution charts, and full technical detail.

> No more writing reports by hand. Feed it a JSON file, get a professional report.

---

## 🎯 What It Produces

A single self-contained HTML file with:

- **Cover page** — client name, assessor, dates, overall risk level
- **Executive Summary** — severity stats, risk distribution bar, category breakdown
- **Table of Contents** — linked, color-coded by severity
- **Finding Cards** — full technical detail per vulnerability
- **CVSS 3.1 gauge** — visual score bar per finding
- **Remediation blocks** — highlighted in green for easy client reading
- **Print/PDF ready** — proper page breaks, clean layout

---

## 🚀 Installation

```bash
git clone https://github.com/ozancolhak/SecReport
cd SecReport
pip install -r requirements.txt
```

---

## 📖 Usage

### 1. Generate a sample findings template

```bash
python3 secreport.py sample -o my_findings.json
```

Edit `my_findings.json` with your actual findings.

### 2. Generate the report

```bash
python3 secreport.py report \
  -i my_findings.json \
  -o client_report.html \
  --company "ACME Corporation" \
  --assessor "Ozan Ismail Colhak" \
  --scope "Web Application, API, Mobile" \
  --start 2025-01-01 \
  --end 2025-01-07
```

### 3. Calculate CVSS 3.1 score

```bash
# Full vector string
python3 secreport.py cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

# Short form also works
python3 secreport.py cvss "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

Output:
```
  Vector  : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
  Score   : 9.8 / 10.0
  Severity: CRITICAL
  Impact  : 5.87
  Exploit : 3.93
```

---

## 📄 Findings JSON Format

```json
{
  "findings": [
    {
      "title":       "SQL Injection in Login Endpoint",
      "severity":    "CRITICAL",
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "category":    "Injection",
      "affected":    ["https://target.com/api/login", "POST parameter: username"],
      "description": "The login endpoint is vulnerable to SQL injection...",
      "impact":      "Full database compromise including user credentials...",
      "proof":       "Payload: ' OR '1'='1'-- returned HTTP 200 with admin token.",
      "remediation": "Use parameterized queries. Implement input validation.",
      "references":  ["https://owasp.org/www-community/attacks/SQL_Injection", "CWE-89"],
      "status":      "Open",
      "tags":        ["sqli", "authentication", "database"]
    }
  ]
}
```

### Field Reference

| Field | Required | Description |
|-------|----------|-------------|
| `title` | ✅ | Finding name |
| `severity` | ✅ | CRITICAL / HIGH / MEDIUM / LOW / INFO |
| `cvss_vector` | ⭐ | CVSS 3.1 vector — auto-calculates score |
| `category` | — | Injection, XSS, Configuration, etc. |
| `affected` | — | Affected URLs, parameters, components |
| `description` | — | Technical description |
| `impact` | — | Business and technical impact |
| `proof` | — | PoC payload, screenshot reference |
| `remediation` | — | Fix recommendation |
| `references` | — | CVE, CWE, OWASP links |
| `status` | — | Open / Resolved / Accepted |
| `tags` | — | Searchable labels |

---

## 🧮 CVSS 3.1 Metrics

| Metric | Values |
|--------|--------|
| AV — Attack Vector | N (Network), A (Adjacent), L (Local), P (Physical) |
| AC — Attack Complexity | L (Low), H (High) |
| PR — Privileges Required | N (None), L (Low), H (High) |
| UI — User Interaction | N (None), R (Required) |
| S — Scope | U (Unchanged), C (Changed) |
| C — Confidentiality | N (None), L (Low), H (High) |
| I — Integrity | N (None), L (Low), H (High) |
| A — Availability | N (None), L (Low), H (High) |

---

## 🏗️ Project Structure

```
SecReport/
├── secreport.py           # Main CLI (report / cvss / sample)
├── requirements.txt
├── modules/
│   ├── cvss.py            # CVSS 3.1 calculator (full spec)
│   ├── parser.py          # JSON loader, validator, processor
│   ├── html_report.py     # HTML report generator
│   └── stats.py           # Statistics calculator
└── utils/
    ├── banner.py           # Terminal output helpers
```

---

## 📜 License

MIT License
