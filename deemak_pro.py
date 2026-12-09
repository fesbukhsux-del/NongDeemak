"""
น้องDeemak v4.0 Sovereign Apex — Enterprise Compliance, Radar Analytics & Audit Certificate
Zero-Dependency Python 3.10+
"""

import hashlib
import html
import os
from pathlib import Path
from typing import Any, Dict, List


def compute_radar_pillars(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    weights = {"CRITICAL": 28, "HIGH": 14, "MEDIUM": 5, "LOW": 2}
    pillars = [
        ("Secrets & PDPA", {"Secrets & PII"}),
        ("Code & AST", {"Code Vulns"}),
        ("Mobile App", {"Mobile Security"}),
        ("Cloud & IaC", {"Cloud/IaC"}),
        ("AI & Supply", {"AI & Supply Chain", "Dependency CVE"}),
        ("Web3 & DeFi", {"Smart Contracts"}),
    ]
    result = []
    for label, cats in pillars:
        penalty = sum(
            weights.get(f.get("severity", "LOW"), 2)
            for f in findings
            if f.get("category") in cats
        )
        result.append({"label": label, "score": max(0, 100 - penalty)})
    return result


def compute_compliance_matrix(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    weights = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 5, "LOW": 2}
    standards = [
        ("OWASP Top 10 (2021)", lambda f: f.get("category") in ("Code Vulns", "Secrets & PII", "Cloud/IaC")),
        ("OWASP LLM Top 10", lambda f: f.get("owasp_llm", "-") != "-" or f.get("category") == "AI & Supply Chain"),
        ("OWASP Mobile (2024)", lambda f: f.get("category") == "Mobile Security"),
        ("Thailand PDPA", lambda f: f.get("rule_id") in ("SEC-046", "SEC-047", "SEC-049", "AI-026", "CODE-029")),
        ("PCI-DSS v4.0", lambda f: f.get("rule_id") in ("SEC-011", "SEC-012", "SEC-014", "SEC-048", "CODE-019", "CODE-025")),
        ("NIST SSDF Supply Chain", lambda f: f.get("category") == "Dependency CVE" or f.get("rule_id", "").startswith("AI-0")),
    ]
    matrix = []
    for name, pred in standards:
        matched = [f for f in findings if pred(f)]
        penalty = sum(weights.get(f.get("severity", "LOW"), 2) for f in matched)
        score = max(0, 100 - penalty)
        has_crit_high = any(f.get("severity") in ("CRITICAL", "HIGH") for f in matched)
        status = "FAIL" if has_crit_high else ("WARN" if matched else "PASS")
        matrix.append({
            "standard": name,
            "status": status,
            "issues": len(matched),
            "score": score,
        })
    return matrix


def compute_file_hotspots(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    weights = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 3, "LOW": 1}
    by_file: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        fpath = f.get("file", "unknown")
        if fpath.startswith(".git"):
            continue
        item = by_file.setdefault(
            fpath,
            {"file": fpath, "risk": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "total": 0},
        )
        sev = f.get("severity", "LOW")
        if sev in item:
            item[sev] += 1
        item["risk"] += weights.get(sev, 1)
        item["total"] += 1
    ranked = sorted(by_file.values(), key=lambda x: (-x["risk"], -x["total"], x["file"]))
    return ranked[:5]


def get_security_grade(score: int, critical_count: int) -> Dict[str, str]:
    if critical_count > 0 or score < 50:
        return {"grade": "F", "label": "BLOCKED • พบความเสี่ยงวิกฤต", "color": "#f43f5e"}
    if score >= 95:
        return {"grade": "S+", "label": "SOVEREIGN • มาตรฐานสูงสุด", "color": "#e5c158"}
    if score >= 85:
        return {"grade": "A", "label": "ENTERPRISE • พร้อมขึ้น Production", "color": "#10b981"}
    if score >= 70:
        return {"grade": "B", "label": "STANDARD • ควรปรับปรุงจุดย่อย", "color": "#38bdf8"}
    return {"grade": "C", "label": "REVIEW • ต้องแก้ไขก่อนปล่อยจริง", "color": "#f59e0b"}


def enrich_report_v4(report: Dict[str, Any]) -> Dict[str, Any]:
    findings = report.get("findings", [])
    score = int(report.get("security_score", 0))
    crit = int(report.get("summary", {}).get("CRITICAL", 0))
    rule_sig = ",".join(f"{f.get('rule_id')}:{f.get('file')}:{f.get('line')}" for f in findings[:100])
    raw_seal = f"{report.get('project_name')}|{report.get('scanned_at')}|{score}|{rule_sig}"
    audit_hash = hashlib.sha256(raw_seal.encode("utf-8")).hexdigest().upper()

    report["radar_pillars"] = compute_radar_pillars(findings)
    report["compliance_matrix"] = compute_compliance_matrix(findings)
    report["hotspots"] = compute_file_hotspots(findings)
    report["grade_info"] = get_security_grade(score, crit)
    report["audit_hash"] = audit_hash
    return report


def read_code_context(project_dir: str, rel_file_path: str, target_line: int, context: int = 3) -> Dict[str, Any]:
    root = Path(project_dir).resolve()
    target = (root / rel_file_path).resolve()
    if not str(target).startswith(str(root) + os.sep) or not target.is_file():
        raise ValueError("ไม่สามารถอ่านไฟล์นอกขอบเขตโปรเจกต์ได้")
    if target.stat().st_size > 1_500_000:
        raise ValueError("ไฟล์มีขนาดใหญ่เกินกำหนด")

    all_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    total = len(all_lines)
    ln = max(1, min(int(target_line), max(1, total)))
    start = max(1, ln - context)
    end = min(total, ln + context)
    snippet_lines = [
        {"line": i, "code": all_lines[i - 1][:220], "highlight": (i == ln)}
        for i in range(start, end + 1)
    ]
    return {"file": rel_file_path, "target_line": ln, "lines": snippet_lines}


def export_executive_certificate(report: Dict[str, Any]) -> str:
    report = enrich_report_v4(dict(report))
    g = report["grade_info"]
    s = report["summary"]
    comp_rows = "".join(
        f"<tr><td><strong>{html.escape(c['standard'])}</strong></td>"
        f"<td style='text-align:center;'>{c['score']}%</td>"
        f"<td style='text-align:center;'>{c['issues']}</td>"
        f"<td style='text-align:center;font-weight:700;color:{'#10b981' if c['status']=='PASS' else ('#f59e0b' if c['status']=='WARN' else '#ef4444')};'>{c['status']}</td></tr>"
        for c in report.get("compliance_matrix", [])
    )
    return f"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Audit Certificate — {html.escape(report['project_name'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#070a12; color:#f8fafc; margin:0; padding:20px; }}
  .cert {{ max-width:860px; margin:0 auto; background:linear-gradient(145deg,#0d1322,#080c16); border:2px solid #d4af37; border-radius:18px; padding:28px; box-shadow:0 20px 60px rgba(0,0,0,0.65); }}
  .top {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid rgba(212,175,55,0.3); padding-bottom:16px; }}
  .title {{ color:#e5c158; font-size:22px; font-weight:800; margin:0; }}
  .grade {{ font-size:34px; font-weight:900; color:{g['color']}; border:2px solid {g['color']}; padding:8px 18px; border-radius:14px; text-align:center; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; margin:18px 0; }}
  .box {{ background:rgba(255,255,255,0.03); border:1px solid rgba(212,175,55,0.2); border-radius:10px; padding:12px; text-align:center; }}
  .box b {{ font-size:20px; display:block; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:13px; }}
  th, td {{ border-bottom:1px solid #1e293b; padding:10px; text-align:left; }}
  th {{ color:#e5c158; }}
  .seal {{ margin-top:20px; padding:12px; background:rgba(212,175,55,0.08); border:1px dashed #d4af37; border-radius:10px; font-size:11px; word-break:break-all; color:#cbd5e1; }}
  .print-btn {{ background:#e5c158; color:#090d16; border:none; padding:10px 18px; border-radius:10px; font-weight:800; cursor:pointer; margin-bottom:14px; }}
  @media print {{ .print-btn {{ display:none; }} body {{ background:#fff; color:#000; }} .cert {{ box-shadow:none; background:#fff; color:#000; }} }}
</style>
</head>
<body>
  <div style="max-width:860px;margin:0 auto;text-align:right;">
    <button class="print-btn" onclick="window.print()">🖨️ พิมพ์ / บันทึกใบรับรองเป็น PDF</button>
  </div>
  <div class="cert">
    <div class="top">
      <div>
        <div style="font-size:12px;letter-spacing:1.5px;color:#94a3b8;">PRE-LAUNCH SECURITY & AI GOVERNANCE AUDIT</div>
        <h1 class="title">🛡️ น้องDeemak v4.0 Sovereign Apex Certificate</h1>
        <div style="font-size:13px;color:#cbd5e1;margin-top:4px;">โปรเจกต์: <strong>{html.escape(report['project_name'])}</strong> | ไฟล์ที่สแกน: {report['scanned_files']} ไฟล์</div>
      </div>
      <div class="grade">{g['grade']}<div style="font-size:11px;font-weight:700;">{report['security_score']}/100</div></div>
    </div>
    <div class="grid">
      <div class="box"><span>สถานะประเมิน</span><b style="font-size:13px;color:{g['color']};">{html.escape(g['label'])}</b></div>
      <div class="box"><span>CRITICAL</span><b style="color:#f43f5e;">{s['CRITICAL']}</b></div>
      <div class="box"><span>HIGH</span><b style="color:#fb923c;">{s['HIGH']}</b></div>
      <div class="box"><span>MEDIUM</span><b style="color:#facc15;">{s['MEDIUM']}</b></div>
      <div class="box"><span>LOW</span><b style="color:#38bdf8;">{s['LOW']}</b></div>
    </div>
    <h3 style="color:#e5c158;margin-bottom:6px;">📋 ผลการประเมินตามมาตรฐานความปลอดภัยสากล</h3>
    <table>
      <thead><tr><th>มาตรฐาน / ข้อกำหนด</th><th style="text-align:center;">คะแนนความพร้อม</th><th style="text-align:center;">จุดที่พบ</th><th style="text-align:center;">สถานะ</th></tr></thead>
      <tbody>{comp_rows}</tbody>
    </table>
    <div class="seal">
      <strong>🔐 SHA-256 Tamper-Evident Verification Seal:</strong> {report['audit_hash']}<br>
      <strong>Timestamp (UTC):</strong> {html.escape(report['scanned_at'])} | <strong>Engine:</strong> {html.escape(report['scanner'])} (148 Rules + Python AST + Entropy + Git History)
    </div>
  </div>
</body>
</html>"""
