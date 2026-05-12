"""
SecReport - İstatistik Hesaplama Modülü
"""

def calculate_stats(findings: list) -> dict:
    stats = {"total": len(findings), "CRITICAL": 0, "HIGH": 0,
             "MEDIUM": 0, "LOW": 0, "INFO": 0, "NONE": 0}

    cvss_scores = []
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        if sev in stats:
            stats[sev] += 1
        score = f.get("cvss_score", 0.0)
        if score:
            cvss_scores.append(score)

    stats["avg_cvss"] = round(sum(cvss_scores) / len(cvss_scores), 1) if cvss_scores else 0.0
    stats["max_cvss"] = max(cvss_scores) if cvss_scores else 0.0
    return stats
