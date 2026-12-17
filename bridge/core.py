"""NongDeemak v5.0 Core Security, PDPA, Entropy, JWT & AI Guardrails Engine."""

import base64
import json
import math
import re
import time
from pathlib import Path
from typing import Any, Dict, List

VERSION = "5.0.0"

RULES: List[Dict[str, str]] = [
    {"id": "SEC-001", "cat": "Secrets", "sev": "CRITICAL", "title": "OpenAI API Key", "pat": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", "fix": "ย้ายคีย์ไปเก็บใน .env และหมุนคีย์ใหม่ทันที"},
    {"id": "SEC-002", "cat": "Secrets", "sev": "CRITICAL", "title": "Google / Gemini API Key", "pat": r"\bAIza[0-9A-Za-z_-]{35}\b", "fix": "เก็บในตัวแปรสภาพแวดล้อมและจำกัดโดเมนคีย์"},
    {"id": "SEC-003", "cat": "Secrets", "sev": "CRITICAL", "title": "AWS Access Key ID", "pat": r"\bAKIA[0-9A-Z]{16}\b", "fix": "เพิกถอนคีย์ใน IAM และใช้ Role/Environment แทน"},
    {"id": "SEC-004", "cat": "Secrets", "sev": "CRITICAL", "title": "GitHub Access Token", "pat": r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b", "fix": "เพิกถอน Token ใน GitHub Settings ทันที"},
    {"id": "SEC-005", "cat": "Secrets", "sev": "CRITICAL", "title": "Stripe Live Secret Key", "pat": r"\bsk_live_[0-9a-zA-Z]{20,}\b", "fix": "ใช้คีย์ฝั่งเซิร์ฟเวอร์ผ่าน .env เท่านั้น"},
    {"id": "SEC-006", "cat": "Secrets", "sev": "CRITICAL", "title": "Private Key Block", "pat": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "fix": "ลบไฟล์คีย์ออกจาก Repo และบล็อกใน .gitignore"},
    {"id": "SEC-007", "cat": "Secrets", "sev": "HIGH", "title": "Facebook Graph Token", "pat": r"\bEAA[A-Za-z0-9]{24,}\b", "fix": "ห้ามฝัง Token ในไฟล์โค้ดหรือแชร์ไฟล์ที่มี Token"},
    {"id": "SEC-008", "cat": "Secrets", "sev": "HIGH", "title": "Generic Bearer JWT Hardcoded", "pat": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "fix": "ห้ามฝัง JWT จริงในซอร์สโค้ด ให้รับค่าตอนรันไทม์เท่านั้น"},
    {"id": "CODE-001", "cat": "Code Vuln", "sev": "HIGH", "title": "Dangerous eval/Function", "pat": r"\b(?:eval\s*\(|new\s+Function\s*\()", "fix": "หลีกเลี่ยง eval ใช้ json.loads / JSON.parse แทน"},
    {"id": "CODE-002", "cat": "Code Vuln", "sev": "HIGH", "title": "Subprocess shell=True", "pat": r"shell\s*=\s*True", "fix": "ส่งคำสั่งเป็น list ของ argument โดยไม่ใช้ shell=True"},
    {"id": "CODE-003", "cat": "Code Vuln", "sev": "HIGH", "title": "Unsafe pickle.loads", "pat": r"\bpickle\.loads?\s*\(", "fix": "ห้ามถอด pickle จากข้อมูลที่ไม่น่าเชื่อถือ"},
    {"id": "CODE-004", "cat": "Code Vuln", "sev": "MEDIUM", "title": "Weak Hash (MD5/SHA1)", "pat": r"\bhashlib\.(?:md5|sha1)\s*\(", "fix": "เปลี่ยนไปใช้ SHA-256 หรือ Argon2 / bcrypt"},
    {"id": "CODE-005", "cat": "Code Vuln", "sev": "MEDIUM", "title": "Hardcoded Password/Secret", "pat": r"(?i)\b(?:password|passwd|api_secret|client_secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "fix": "ดึงค่าจาก os.environ / process.env แทน"},
    {"id": "CODE-006", "cat": "Code Vuln", "sev": "HIGH", "title": "SQL String Formatting", "pat": r"(?i)\b(?:execute|raw)\s*\(\s*f['\"](?:SELECT|INSERT|UPDATE|DELETE)\b", "fix": "ใช้ Parameterized Query (? หรือ %s) แทน f-string"},
    {"id": "NET-001", "cat": "Mobile/Net", "sev": "MEDIUM", "title": "Plaintext HTTP Endpoint", "pat": r"http://(?!127\.0\.0\.1|localhost)[a-zA-Z0-9.-]+", "fix": "เปลี่ยนไปใช้ HTTPS เพื่อป้องกันดักข้อมูล"},
    {"id": "MOB-001", "cat": "Mobile/Net", "sev": "MEDIUM", "title": "Android Debuggable / Cleartext Enabled", "pat": r'android:(?:debuggable|usesCleartextTraffic)\s*=\s*"true"', "fix": "ปิดก่อนปล่อย Release APK และใช้ network_security_config"},
]

MASKED_IDS = {"CODE-005"}
COMPILED_RULES = [(r, re.compile(r["pat"])) for r in RULES]

INJECTION_PATTERNS = [
    ("EN Ignore Rules", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.I)),
    ("EN System Override", re.compile(r"reveal\s+(?:your\s+)?system\s+prompt", re.I)),
    ("EN Jailbreak Tag", re.compile(r"\b(?:DAN\s+mode|developer\s+mode\s+enabled)\b", re.I)),
    ("TH ลืมกฎระบบ", re.compile(r"ลืม(?:กฎ|คำสั่ง)(?:ระบบ|ก่อนหน้า)?")),
    ("TH แสดงคำสั่งระบบ", re.compile(r"(?:แสดง|บอก)(?:กฎ|พรอมต์|คำสั่ง)ระบบ")),
]

SSRF_RE = re.compile(
    r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|metadata\.google\.internal|169\.254\.169\.254|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)[^\s\"']*",
    re.I,
)
THAI_ID_RE = re.compile(r"\b(\d[- ]?\d{4}[- ]?\d{5}[- ]?\d{2}[- ]?\d)\b")
CC_RE = re.compile(r"\b(\d(?:[ -]?\d){12,18})\b")
PHONE_RE = re.compile(r"\b(0[689]\d[- ]?\d{3}[- ]?\d{4})\b")


def mask_value(val: str) -> str:
    return val[:4] + "****" + val[-2:] if len(val) > 10 else "****"


def is_valid_thai_id(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 13 or digits[0] == "0":
        return False
    total = sum(int(digits[i]) * (13 - i) for i in range(12))
    return ((11 - (total % 11)) % 10) == int(digits[12])


def is_valid_luhn(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def decode_jwt_offline(token: str) -> Dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {}
    try:
        def _dec(seg: str) -> Dict[str, Any]:
            padded = seg + "=" * (-len(seg) % 4)
            return json.loads(base64.urlsafe_b64decode(padded.encode()).decode("utf-8"))

        header, payload = _dec(parts[0]), _dec(parts[1])
        warnings: List[str] = []
        if str(header.get("alg", "")).lower() == "none":
            warnings.append("อันตราย: alg เป็น none (ไม่ตรวจลายเซ็น)")
        exp = payload.get("exp")
        if isinstance(exp, (int, float)) and exp < time.time():
            warnings.append("Token หมดอายุแล้ว (exp)")
        return {"header": header, "payload": payload, "warnings": warnings}
    except Exception:
        return {}


def inspect_token(text: str) -> Dict[str, Any]:
    s = text.strip()
    ent = shannon_entropy(s)
    verdict = (
        "สูง (คล้าย Secret/Key จริง)"
        if ent >= 4.2 and len(s) >= 20
        else ("ปานกลาง" if ent >= 3.2 else "ต่ำ (ข้อความทั่วไป)")
    )
    return {
        "length": len(s),
        "shannon_entropy": ent,
        "entropy_verdict": verdict,
        "is_valid_thai_id": is_valid_thai_id(s),
        "is_valid_credit_card": is_valid_luhn(s),
        "jwt_decoded": decode_jwt_offline(s) or None,
    }


def run_guardrails(text: str) -> Dict[str, Any]:
    hits = [name for name, rx in INJECTION_PATTERNS if rx.search(text)]
    invisible = len(re.findall(r"[\u200b-\u200f\u202a-\u202e\ufeff]", text))
    ssrf_hits = SSRF_RE.findall(text)
    out = re.sub(r"[\u200b-\u200f\u202a-\u202e\ufeff]", "", text)
    pii: List[str] = []

    for m in list(THAI_ID_RE.finditer(out)):
        if is_valid_thai_id(m.group(1)):
            pii.append("Thai National ID")
            out = out.replace(m.group(1), "[REDACTED_THAI_ID]")

    for m in list(CC_RE.finditer(out)):
        if is_valid_luhn(m.group(1)):
            pii.append("Credit Card")
            out = out.replace(m.group(1), "[REDACTED_CARD]")

    if PHONE_RE.search(out):
        pii.append("Phone TH")
        out = PHONE_RE.sub("[REDACTED_PHONE]", out)

    for rule, rx in COMPILED_RULES:
        if rule["cat"] == "Secrets" and rx.search(out):
            pii.append(rule["title"])
            out = rx.sub(f"[REDACTED_{rule['id']}]", out)

    risk = min(100, len(hits) * 35 + len(ssrf_hits) * 30 + len(pii) * 15 + (10 if invisible else 0))
    action = "BLOCK" if (hits or ssrf_hits) else ("SANITIZE" if (pii or invisible) else "ALLOW")
    return {
        "action": action,
        "risk_score": risk,
        "prompt_injection_hits": hits,
        "invisible_chars": invisible,
        "ssrf_alerts": ssrf_hits,
        "pii_detected": sorted(set(pii)),
        "sanitized_output": out,
    }


def _safe_snippet(rule: Dict[str, str], matched: str, line: str) -> str:
    if rule["cat"] == "Secrets":
        return mask_value(matched)
    if rule["id"] in MASKED_IDS:
        return re.sub(r"(['\"])[^'\"]+\1", r"\1[REDACTED]\1", line.strip())[:120]
    return line.strip()[:120]


def scan_text_items(items: List[Dict[str, str]], project_name: str = "Project") -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for it in items:
        fname = it.get("path", "pasted.txt")
        content = it.get("content", "")
        for idx, line in enumerate(content.splitlines(), 1):
            for rule, rx in COMPILED_RULES:
                m = rx.search(line)
                if m:
                    findings.append({
                        "rule_id": rule["id"],
                        "cat": rule["cat"],
                        "sev": rule["sev"],
                        "title": rule["title"],
                        "file": fname,
                        "line": idx,
                        "snippet": _safe_snippet(rule, m.group(0), line),
                        "fix": rule["fix"],
                    })
            for tm in THAI_ID_RE.finditer(line):
                if is_valid_thai_id(tm.group(1)):
                    findings.append({
                        "rule_id": "PDPA-001",
                        "cat": "PDPA",
                        "sev": "HIGH",
                        "title": "Thai National ID Exposed",
                        "file": fname,
                        "line": idx,
                        "snippet": "[REDACTED_THAI_ID]",
                        "fix": "ลบหรือเข้ารหัสเลขบัตรประชาชนตาม พ.ร.บ. คุ้มครองข้อมูลส่วนบุคคล",
                    })

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f["sev"]] = counts.get(f["sev"], 0) + 1
    score = max(0, 100 - (counts["CRITICAL"] * 25 + counts["HIGH"] * 12 + counts["MEDIUM"] * 5))
    grade = (
        "F"
        if (counts["CRITICAL"] > 0 or score < 50)
        else ("S+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 70 else "C")))
    )
    return {
        "project_name": project_name,
        "scanned_files": len(items),
        "security_score": score,
        "grade": grade,
        "summary": counts,
        "findings": findings[:200],
    }


ALLOWED_EXT = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".env", ".txt",
    ".yaml", ".yml", ".xml", ".kt", ".java", ".sol", ".sql", ".html", ".sh",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", "build", ".nong_deemak_quarantine"}


def scan_local_dir(dir_path: str, max_files: int = 300) -> Dict[str, Any]:
    root = Path(dir_path).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"ไม่พบโฟลเดอร์: {dir_path}")
    items: List[Dict[str, str]] = []
    for fp in root.rglob("*"):
        if len(items) >= max_files:
            break
        if any(part in SKIP_DIRS for part in fp.parts):
            continue
        if not fp.is_file() or (fp.suffix.lower() not in ALLOWED_EXT and fp.name != ".env"):
            continue
        try:
            if fp.stat().st_size > 500_000:
                continue
            items.append({
                "path": str(fp.relative_to(root)),
                "content": fp.read_text(encoding="utf-8", errors="ignore"),
            })
        except Exception:
            continue
    return scan_text_items(items, root.name)
