"""
SecReport - Bulgu Parser ve Validator
JSON input'u alır, CVSS hesaplar, finding objesi üretir.
"""

import json
import datetime
from modules.cvss import calculate_cvss, parse_vector_string, severity_from_score, SEVERITY_COLORS
from utils.banner import ok, fail, info, warn

REQUIRED_FIELDS = ["title", "severity"]
VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"]

FINDING_TEMPLATE = {
    "id":           "",
    "title":        "",
    "severity":     "MEDIUM",
    "cvss_vector":  "",
    "cvss_score":   0.0,
    "cvss_detail":  {},
    "category":     "Web Application",
    "affected":     [],
    "description":  "",
    "impact":       "",
    "proof":        "",
    "remediation":  "",
    "references":   [],
    "status":       "Open",
    "discovered":   "",
    "tags":         [],
}

SAMPLE_FINDINGS = [
    {
        "title":       "SQL Injection in Login Endpoint",
        "severity":    "CRITICAL",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "category":    "Injection",
        "affected":    ["https://target.com/api/login", "POST parameter: username"],
        "description": "The login endpoint is vulnerable to SQL injection via the 'username' parameter. An unauthenticated attacker can bypass authentication and extract the entire database contents.",
        "impact":      "Full database compromise including user credentials, PII, and session tokens. Authentication bypass allows admin-level access.",
        "proof":       "Payload: ' OR '1'='1'-- returned HTTP 200 with admin session token.",
        "remediation": "Use parameterized queries or prepared statements. Implement input validation. Deploy a WAF as a secondary control.",
        "references":  ["https://owasp.org/www-community/attacks/SQL_Injection", "CWE-89"],
        "status":      "Open",
        "tags":        ["sqli", "authentication", "database"],
    },
    {
        "title":       "Reflected Cross-Site Scripting (XSS)",
        "severity":    "HIGH",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "category":    "XSS",
        "affected":    ["https://target.com/search?q=", "GET parameter: q"],
        "description": "The search functionality reflects user input in the HTTP response without proper encoding, allowing injection of arbitrary JavaScript code.",
        "impact":      "Session hijacking, credential theft, defacement, and malicious redirects affecting end users.",
        "proof":       "Payload: <script>alert(document.cookie)</script> executed in browser context.",
        "remediation": "Encode all user-supplied output. Implement Content-Security-Policy header. Use a modern templating engine with auto-escaping.",
        "references":  ["https://owasp.org/www-community/attacks/xss/", "CWE-79"],
        "status":      "Open",
        "tags":        ["xss", "client-side"],
    },
    {
        "title":       "Missing HTTP Security Headers",
        "severity":    "MEDIUM",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "category":    "Configuration",
        "affected":    ["https://target.com (all endpoints)"],
        "description": "Multiple security headers are absent: Content-Security-Policy, X-Frame-Options, and Strict-Transport-Security.",
        "impact":      "Increased attack surface for XSS, clickjacking, and protocol downgrade attacks.",
        "proof":       "curl -I https://target.com returned no CSP, HSTS, or X-Frame-Options headers.",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; Content-Security-Policy: default-src 'self'; X-Frame-Options: DENY",
        "references":  ["https://owasp.org/www-project-secure-headers/", "CWE-693"],
        "status":      "Open",
        "tags":        ["headers", "configuration"],
    },
    {
        "title":       "Sensitive Data Exposure in API Response",
        "severity":    "HIGH",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "category":    "Information Disclosure",
        "affected":    ["GET /api/v1/users/{id}"],
        "description": "The user profile API endpoint returns sensitive fields including hashed passwords, internal IDs, and access tokens for all authenticated users.",
        "impact":      "Exposure of password hashes enables offline cracking. Leaked tokens may allow lateral movement.",
        "proof":       "GET /api/v1/users/1 returned: {password_hash, internal_token, ssn_partial}",
        "remediation": "Implement field-level access control. Remove sensitive fields from API responses. Use DTOs to control serialized output.",
        "references":  ["CWE-200", "OWASP API Security Top 10 - API3"],
        "status":      "Open",
        "tags":        ["api", "information-disclosure", "idor"],
    },
    {
        "title":       "Outdated TLS Protocol (TLS 1.0/1.1)",
        "severity":    "LOW",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "category":    "Cryptography",
        "affected":    ["mail.target.com:443"],
        "description": "The mail server accepts TLS 1.0 and TLS 1.1 connections which are deprecated and vulnerable to POODLE and BEAST attacks.",
        "impact":      "Low-risk under modern browser mitigations but violates compliance requirements (PCI-DSS, HIPAA).",
        "proof":       "testssl.sh --protocols mail.target.com confirmed TLS 1.0 and 1.1 acceptance.",
        "remediation": "Disable TLS 1.0 and 1.1. Support only TLS 1.2 and TLS 1.3.",
        "references":  ["RFC 8996", "CWE-326"],
        "status":      "Open",
        "tags":        ["tls", "cryptography", "compliance"],
    },
]

def load_findings(input_path: str) -> list:
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and "findings" in data:
        return data["findings"]
    raise ValueError("JSON must be a list of findings or {'findings': [...]}")

def process_finding(raw: dict, index: int) -> dict:
    finding = dict(FINDING_TEMPLATE)
    finding.update(raw)

    # ID üret
    finding["id"] = raw.get("id") or f"VULN-{index+1:03d}"

    # Discovered tarih
    if not finding["discovered"]:
        finding["discovered"] = datetime.date.today().isoformat()

    # CVSS hesapla
    if finding.get("cvss_vector"):
        vector_dict = parse_vector_string(finding["cvss_vector"])
        cvss_result = calculate_cvss(vector_dict)
        finding["cvss_score"]  = cvss_result["score"]
        finding["cvss_detail"] = cvss_result
        # Severity'yi CVSS'ten al (verilen severity override etmez)
        if finding["severity"] not in VALID_SEVERITIES:
            finding["severity"] = cvss_result["severity"]
    else:
        # Manuel severity → renk
        finding["cvss_detail"] = {
            "color": SEVERITY_COLORS.get(finding["severity"].upper(), "#6b7280")
        }

    finding["severity"] = finding["severity"].upper()
    return finding

def validate_finding(finding: dict) -> list:
    errors = []
    for field in REQUIRED_FIELDS:
        if not finding.get(field):
            errors.append(f"Missing required field: '{field}'")
    if finding.get("severity", "").upper() not in VALID_SEVERITIES:
        errors.append(f"Invalid severity: {finding.get('severity')}")
    return errors

def load_and_process(input_path: str) -> list:
    info(f"Loading findings from: {input_path}")
    raw_findings = load_findings(input_path)
    ok(f"Loaded {len(raw_findings)} raw findings")

    processed = []
    for i, raw in enumerate(raw_findings):
        errors = validate_finding(raw)
        if errors:
            for e in errors:
                warn(f"Finding {i+1}: {e}")
            continue
        finding = process_finding(raw, i)
        processed.append(finding)
        score_str = f"CVSS:{finding['cvss_score']}" if finding.get('cvss_score') else ""
        ok(f"[{finding['id']}] {finding['title'][:50]} — {finding['severity']} {score_str}")

    ok(f"Processed {len(processed)} valid findings")
    return processed

def generate_sample(output_path: str):
    sample = {"findings": SAMPLE_FINDINGS}
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sample, f, indent=2, ensure_ascii=False)
    ok(f"Sample findings saved → {output_path}")
