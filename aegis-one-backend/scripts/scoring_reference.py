"""Reference for the two published formulas. Writes contracts/scoring_cases.json, which the Java
implementation must reproduce exactly. Run: python3 scripts/scoring_reference.py [--check]"""
import json
import sys
from pathlib import Path

VERSION = "1"
WEIGHTS = {"vulnerabilities": 30, "threats": 25, "exposure": 15, "cloud": 15, "access": 15}
VULN_POINTS = {"critical": 10, "high": 4, "medium": 1, "low": 0.25}
THREAT_POINTS = {"incident_critical": 25, "incident_high": 12, "incident_medium": 5, "incident_low": 1,
                 "alert_critical": 15, "alert_high": 6, "alert_medium": 2}
CHECK_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1}
MIN_COVERAGE, CRITICAL_CAP = 50, 59


def half_up(x: float) -> int:
    return int(x + 0.5)


def priority(cvss, epss, known_exploited, criticality, exposed, impact) -> dict:
    exploit = 1.0 if known_exploited else min(1.0, (epss or 0) / 0.5)
    exposure = {True: 1.0, None: 0.6, False: 0.2}[exposed]
    parts = {"severity": 35 * (cvss if cvss is not None else 7.0) / 10, "exploitability": 25 * exploit,
             "asset_importance": 15 * (criticality - 1) / 4, "exposure": 15 * exposure,
             "business_impact": 10 * (impact - 1) / 4}
    score = half_up(sum(parts.values()))
    if known_exploited and exposed:
        score = max(score, 90)
    band = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
    return {"score": score, "band": band, "due_in_days": {"critical": 7, "high": 30, "medium": 90, "low": 180}[band],
            "severity_assumed": cvss is None, "parts": {k: round(v, 2) for k, v in parts.items()}}


def vulnerabilities(open_by_band, overdue_by_band, assets):
    points = sum(VULN_POINTS[b] * n for b, n in open_by_band.items())
    points += sum(VULN_POINTS[b] * n * 0.5 for b, n in overdue_by_band.items())  # overdue counts half as much again
    return max(0.0, 100 - points * 10 / max(10, assets))


def threats(counts):
    return max(0.0, 100 - sum(THREAT_POINTS[k] * n for k, n in counts.items()))


def checks(passed, failed):  # exposure and cloud: share of checks passed, serious ones counting more
    good = sum(CHECK_WEIGHT[k] * n for k, n in passed.items())
    bad = sum(CHECK_WEIGHT[k] * n for k, n in failed.items())
    return 100 * good / (good + bad)


def posture(factors: dict, weights=WEIGHTS, open_critical_incident=False) -> dict:
    measured = {k: v for k, v in factors.items() if v is not None}
    total = sum(weights[k] for k in measured)
    coverage = half_up(100 * total / sum(weights.values()))
    if coverage < MIN_COVERAGE:
        return {"score": None, "band": "not enough data", "coverage": coverage, "capped": False}
    score = half_up(sum(weights[k] * v for k, v in measured.items()) / total)
    capped = open_critical_incident and score > CRITICAL_CAP
    score = CRITICAL_CAP if capped else score
    band = "strong" if score >= 80 else "fair" if score >= 60 else "weak" if score >= 40 else "at risk"
    return {"score": score, "band": band, "coverage": coverage, "capped": capped}


def cases() -> dict:
    p = [dict(cvss=10.0, epss=0.94, known_exploited=True, criticality=5, exposed=True, impact=5),
         dict(cvss=9.8, epss=0.02, known_exploited=False, criticality=2, exposed=False, impact=2),
         dict(cvss=6.5, epss=0.30, known_exploited=True, criticality=3, exposed=True, impact=3),
         dict(cvss=None, epss=0.01, known_exploited=False, criticality=3, exposed=None, impact=3),
         dict(cvss=3.1, epss=0.001, known_exploited=False, criticality=1, exposed=False, impact=1)]
    v = vulnerabilities({"critical": 1, "high": 5, "medium": 12, "low": 8}, {"high": 2}, 20)
    t = threats({"incident_high": 1, "alert_high": 2, "alert_medium": 3})
    e = checks({"high": 6, "medium": 14, "low": 10}, {"high": 1, "medium": 6})
    full = {"vulnerabilities": v, "threats": t, "exposure": e, "cloud": None, "access": 75.0}
    return {"formula_version": VERSION, "priority": [{"input": i, "expected": priority(**i)} for i in p],
            "posture": [
                {"input": {"factors": full, "open_critical_incident": False}, "expected": posture(full)},
                {"input": {"factors": dict(full, vulnerabilities=95.0, threats=75.0), "open_critical_incident": True},
                 "expected": posture(dict(full, vulnerabilities=95.0, threats=75.0), open_critical_incident=True)},
                {"input": {"factors": {**dict.fromkeys(WEIGHTS), "access": 100.0}, "open_critical_incident": False},
                 "expected": posture({**dict.fromkeys(WEIGHTS), "access": 100.0})}]}


if __name__ == "__main__":
    path = Path(__file__).parent.parent / "contracts/scoring_cases.json"
    text = json.dumps(cases(), indent=2) + "\n"
    if "--check" in sys.argv:
        sys.exit(0 if path.read_text() == text else "scoring_cases.json is out of date")
    path.write_text(text)
    print(text)
