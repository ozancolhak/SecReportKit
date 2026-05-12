"""
SecReport - CVSS 3.1 Hesaplama Modülü
NIST CVSS 3.1 spesifikasyonuna göre tam hesaplama.
"""

import math

# ── CVSS 3.1 Metrik Ağırlıkları ──────────────────────────────────────────────

AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}   # Attack Vector
AC  = {"L": 0.77, "H": 0.44}                           # Attack Complexity
PR  = {                                                  # Privileges Required
    "N": {"N": 0.85, "L": 0.68, "H": 0.50},            # Changed scope
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},            # Unchanged scope
}
UI  = {"N": 0.85, "R": 0.62}                           # User Interaction
S   = {"U": "U", "C": "C"}                             # Scope
C   = {"N": 0.00, "L": 0.22, "H": 0.56}               # Confidentiality
I   = {"N": 0.00, "L": 0.22, "H": 0.56}               # Integrity
A   = {"N": 0.00, "L": 0.22, "H": 0.56}               # Availability

SEVERITY_LABELS = {
    (9.0, 10.0): "CRITICAL",
    (7.0,  8.9): "HIGH",
    (4.0,  6.9): "MEDIUM",
    (0.1,  3.9): "LOW",
    (0.0,  0.0): "NONE",
}

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#d97706",
    "LOW":      "#16a34a",
    "NONE":     "#6b7280",
    "INFO":     "#2563eb",
}

def roundup(x: float) -> float:
    """CVSS 3.1 roundup fonksiyonu — en yakın 0.1'e yukarı yuvarlar."""
    i = int(x * 100000)
    if i % 10000 == 0:
        return i / 100000
    return (math.floor(i / 10000) + 1) / 10

def calculate_cvss(vector: dict) -> dict:
    """
    CVSS 3.1 base score hesaplar.
    vector: {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"H"}
    """
    try:
        av_val  = AV[vector["AV"]]
        ac_val  = AC[vector["AC"]]
        scope   = vector["S"]
        pr_val  = PR["C" if scope == "C" else "U"][vector["PR"]]
        ui_val  = UI[vector["UI"]]
        c_val   = C[vector["C"]]
        i_val   = I[vector["I"]]
        a_val   = A[vector["A"]]

        # ISS (Impact Sub Score)
        iss = 1 - (1 - c_val) * (1 - i_val) * (1 - a_val)

        # Impact
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        # Exploitability
        exploitability = 8.22 * av_val * ac_val * pr_val * ui_val

        # Base Score
        if impact <= 0:
            base_score = 0.0
        else:
            if scope == "U":
                base_score = roundup(min(impact + exploitability, 10))
            else:
                base_score = roundup(min(1.08 * (impact + exploitability), 10))

        # Severity
        severity = "NONE"
        for (low, high), label in SEVERITY_LABELS.items():
            if low <= base_score <= high:
                severity = label
                break

        # Vector string
        vector_str = (f"CVSS:3.1/AV:{vector['AV']}/AC:{vector['AC']}/"
                      f"PR:{vector['PR']}/UI:{vector['UI']}/S:{vector['S']}/"
                      f"C:{vector['C']}/I:{vector['I']}/A:{vector['A']}")

        return {
            "score":          base_score,
            "severity":       severity,
            "vector_string":  vector_str,
            "color":          SEVERITY_COLORS.get(severity, "#6b7280"),
            "exploitability": round(exploitability, 2),
            "impact":         round(impact, 2),
        }

    except KeyError as e:
        return {
            "score": 0.0, "severity": "UNKNOWN",
            "vector_string": "", "color": "#6b7280",
            "error": f"Invalid CVSS metric: {e}"
        }

def parse_vector_string(vector_str: str) -> dict:
    """CVSS vector string'i dict'e çevirir."""
    result = {}
    if vector_str.startswith("CVSS:3.1/"):
        vector_str = vector_str[9:]
    for part in vector_str.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            result[k] = v
    return result

def severity_from_score(score: float) -> str:
    if score >= 9.0: return "CRITICAL"
    if score >= 7.0: return "HIGH"
    if score >= 4.0: return "MEDIUM"
    if score > 0.0:  return "LOW"
    return "NONE"
