"""
น้องDeemak v4.7 — Facebook Recovery, Account Diagnostics & ADB App Repair Engine
Zero-Dependency Python 3.10+
"""

import re
from pathlib import Path
from typing import Any, Dict, List
from deemak_device import SAFE_ADDR_RE, _adb_shell

FB_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "hacked": {
        "title": "1. บัญชีโดนแฮก / ถูกเปลี่ยนอีเมล-เบอร์-รหัสผ่าน",
        "primary_url": "https://m.facebook.com/hacked",
        "backup_url": "https://www.facebook.com/login/identify",
        "steps": [
            "เปิดลิงก์ทางการ m.facebook.com/hacked บนมือถือเครื่องเดิมหรือเน็ต Wi-Fi เดิมที่เคยใช้ล็อกอินประจำ",
            "กดปุ่ม 'บัญชีของฉันถูกแฮก' แล้วค้นหาบัญชีด้วยอีเมลเก่า เบอร์โทรเก่า หรือชื่อโปรไฟล์",
            "เมื่อระบบแจ้งว่ามีการเปลี่ยนอีเมล/รหัสผ่าน ให้กด 'ไม่มีสิทธิ์เข้าถึงข้อมูลเหล่านี้ใช่ไหม' เพื่ออัปโหลดรูปบัตรประชาชน/ใบขับขี่และตั้งอีเมลใหม่",
        ],
        "checklist": [
            "ใช้อุปกรณ์เครื่องเดิมที่เคยล็อกอินบัญชีนี้มาก่อน (ระบบ Meta จำ Device Fingerprint)",
            "เตรียมอีเมลใหม่เอี่ยมที่ไม่เคยผูกกับบัญชี Facebook ใดมาก่อนสำหรับรับลิงก์รีเซ็ต",
        ],
    },
    "forgot_pass": {
        "title": "2. ลืมรหัสผ่าน / เข้าเบอร์โทรหรืออีเมลเดิมไม่ได้",
        "primary_url": "https://m.facebook.com/login/identify",
        "backup_url": "https://www.facebook.com/help/105487009541643",
        "steps": [
            "เข้า m.facebook.com/login/identify แล้วพิมพ์ชื่อ-นามสกุลจริงตามโปรไฟล์ หรือวางลิงก์โปรไฟล์ของตัวเอง",
            "เลือกบัญชีของคุณจากรายการ แล้วกด 'ลองวิธีอื่น' หากเข้าอีเมลหรือเบอร์โทรเดิมไม่ได้",
            "ทำตามขั้นตอนยืนยันตัวตนผ่านอุปกรณ์ที่เคยเข้าสู่ระบบหรือส่งเอกสารยืนยันความเป็นเจ้าของ",
        ],
        "checklist": [
            "ให้เพื่อนช่วยคัดลอกลิงก์โปรไฟล์ (URL) ของบัญชีคุณส่งมาให้เพื่อใช้ค้นหาได้แม่นยำขึ้น",
        ],
    },
    "checkpoint_lock": {
        "title": "3. บัญชีติดล็อคความปลอดภัย (Checkpoint / ยืนยันตัวตน)",
        "primary_url": "https://m.facebook.com/checkpoint",
        "backup_url": "https://www.facebook.com/help/121104481304095",
        "steps": [
            "หยุดกดรัวหรือเปลี่ยน VPN/เปลี่ยนเครื่องไปมา เพราะจะทำให้ระบบล็อคยืดเวลาออกไปอีก",
            "ล็อกอินผ่าน Chrome บนมือถือเครื่องเดิมด้วยเน็ตซิมหรือ Wi-Fi บ้านเดิม แล้วกด 'เริ่มต้นใช้งาน' (Get Started)",
            "เลือกวิธียืนยันตัวตนที่ระบบเปิดให้ (เช่น ส่งรหัสไปอีเมลสำรอง หรืออัปโหลดบัตรประชาชน/ใบขับขี่)",
        ],
        "checklist": [
            "รูปถ่ายบัตรต้องเห็น 4 มุมชัดเจน ไม่เบลอ ไม่สะท้อนแสง และชื่อ-วันเกิดตรงกับในเฟซบุ๊ก",
        ],
    },
    "two_factor": {
        "title": "4. ติดรหัส 2 ชั้น (2FA) / OTP ไม่เข้า / แอปยืนยันหาย",
        "primary_url": "https://m.facebook.com/login",
        "backup_url": "https://www.facebook.com/help/147926301947841",
        "steps": [
            "ในหน้ากรอกรหัส 6 หลัก ให้กดปุ่ม 'ลองวิธีอื่น' (Try another way) ด้านล่าง",
            "เลือก 'กู้คืนบัญชี' (Account Recovery) เพื่อเข้าสู่หน้าส่งเอกสารยืนยันตัวตนปลด 2FA",
            "หลังส่งบัตรประชาชน รออีเมลตอบกลับจาก Meta (ปกติ 24-48 ชม.) ซึ่งจะมีลิงก์เข้าสู่ระบบโดยข้าม 2FA ชั่วคราว",
        ],
        "checklist": [
            "หากยังมีเครื่องอื่นหรือเบราว์เซอร์ที่ล็อกอินค้างอยู่ ให้เข้าไปที่ การตั้งค่า > รหัสผ่านและความปลอดภัย > การยืนยันตัวตนแบบสองชั้น > รหัสกู้คืน (Recovery Codes)",
        ],
    },
    "disabled": {
        "title": "5. บัญชีถูกปิดใช้งาน (Disabled / Suspended) / ยื่นอุทธรณ์",
        "primary_url": "https://www.facebook.com/help/contact/260749603972907",
        "backup_url": "https://www.facebook.com/help/contact/179049432194862",
        "steps": [
            "ล็อกอินเข้าบัญชีที่ขึ้นแจ้งเตือนถูกระงับ แล้วกดปุ่ม 'คัดค้านคำตัดสิน' (Disagree with decision) ภายใน 180 วัน",
            "หากไม่มีปุ่มในหน้าแอป ให้เปิดลิงก์แบบฟอร์มอุทธรณ์ทางการด้านบนผ่านเบราว์เซอร์",
            "กรอกอีเมล/เบอร์ที่ผูกกับบัญชี ชื่อเต็มตามบัตร และแนบรูปเอกสารราชการเพื่อขอตรวจสอบใหม่",
        ],
        "checklist": [
            "ห้ามจ้างเพจหรือบุคคลที่อ้างว่า 'เจาะระบบปลดเฟซถาวร' เพราะเป็นมิจฉาชีพหลอกเอาเงินและข้อมูลบัตร",
        ],
    },
    "app_crash": {
        "title": "6. แอป Facebook ค้าง / เด้งหลุด / ล็อกอินวนลูป (Loop)",
        "primary_url": "https://m.facebook.com",
        "backup_url": "https://mbasic.facebook.com",
        "steps": [
            "กดปุ่ม 'หยุดแอป & ล้างแคช Facebook (ADB)' ด้านล่างเพื่อเคลียร์ Session ที่ค้างในตัวแอป",
            "ทดสอบล็อกอินผ่านเบราว์เซอร์ m.facebook.com หรือ mbasic.facebook.com ก่อน เพื่อแยกแยะว่าปัญหามาจากตัวแอปหรือบัญชี",
            "อัปเดตแอป Facebook ใน Play Store หรือสลับไปใช้ Facebook Lite ชั่วคราว",
        ],
        "checklist": [
            "ตรวจสอบวันที่และเวลาในเครื่องมือถือให้ตั้งเป็น 'อัตโนมัติ' (เวลาเพี้ยนจะทำให้ล็อกอินไม่ผ่าน)",
        ],
    },
}


def diagnose_facebook_issue(case_id: str) -> Dict[str, Any]:
    item = FB_SCENARIOS.get(case_id) or FB_SCENARIOS["hacked"]
    return {
        "case_id": case_id,
        "title": item["title"],
        "primary_url": item["primary_url"],
        "backup_url": item["backup_url"],
        "steps": item["steps"],
        "checklist": item["checklist"],
    }


def scan_fb_token_leaks(scan_dir: str = "/sdcard/Download") -> Dict[str, Any]:
    root = Path(scan_dir).expanduser().resolve()
    if not root.is_dir():
        return {"ok": False, "error": f"ไม่พบโฟลเดอร์ {scan_dir}", "hits": []}

    patterns = [
        ("Facebook Graph Token", re.compile(r"\b(EAA[A-Za-z0-9]{24,})\b")),
        ("Facebook Session Cookie (xs)", re.compile(r"\bxs=([A-Za-z0-9%_-]{16,})")),
        ("Facebook User ID Cookie", re.compile(r"\bc_user=(\d{6,20})\b")),
    ]
    allowed_ext = {".txt", ".json", ".log", ".html", ".env", ".py", ".js", ".csv", ".xml"}
    hits: List[Dict[str, str]] = []
    scanned = 0

    for fp in root.rglob("*"):
        if scanned >= 250 or len(hits) >= 30:
            break
        if not fp.is_file() or fp.suffix.lower() not in allowed_ext:
            continue
        try:
            if fp.stat().st_size > 2_000_000:
                continue
            text = fp.read_text(encoding="utf-8", errors="ignore")
            scanned += 1
            for label, rx in patterns:
                m = rx.search(text)
                if m:
                    raw = m.group(1)
                    masked = raw[:6] + "****" + raw[-3:] if len(raw) > 10 else "****"
                    hits.append({"file": str(fp), "type": label, "preview": masked})
        except Exception:
            continue

    return {"ok": True, "scanned_files": scanned, "hits": hits}


def repair_facebook_app_adb(serial: str, action: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP อุปกรณ์ไม่ถูกต้อง")

    fb_pkgs = ["com.facebook.katana", "com.facebook.lite", "com.facebook.orca"]

    if action == "check_fb":
        installed = []
        for pkg in fb_pkgs:
            rc, out = _adb_shell(serial, ["dumpsys", "package", pkg], timeout=8)
            if rc == 0 and "versionName=" in out:
                m = re.search(r"versionName=([^\s]+)", out)
                ver = m.group(1) if m else "-"
                installed.append(f"{pkg} (v{ver})")
        return {
            "ok": True,
            "message": f"ตรวจพบแอปตระกูล Meta ในเครื่อง: {', '.join(installed) if installed else 'ไม่พบแอป Facebook/Messenger'}",
        }

    if action == "force_stop_fb":
        for pkg in fb_pkgs:
            _adb_shell(serial, ["am", "force-stop", pkg], timeout=6)
        _adb_shell(serial, ["pm", "trim-caches", "999999999999"], timeout=10)
        return {"ok": True, "message": "🛑 สั่งหยุดแอป Facebook/Lite/Messenger และล้างแคชระบบเรียบร้อยแล้ว"}

    if action == "open_app_info":
        rc, out = _adb_shell(
            serial,
            ["am", "start", "-a", "android.settings.APPLICATION_DETAILS_SETTINGS", "-d", "package:com.facebook.katana"],
            timeout=8,
        )
        return {
            "ok": rc == 0,
            "message": "⚙️ เปิดหน้าข้อมูลแอป Facebook บนเครื่องเป้าหมายแล้ว (กด 'ที่เก็บข้อมูล > ล้างแคช' ได้ทันที)" if rc == 0 else out,
        }

    if action == "open_hacked_url":
        rc, out = _adb_shell(
            serial,
            ["am", "start", "-a", "android.intent.action.VIEW", "-d", "https://m.facebook.com/hacked"],
            timeout=8,
        )
        return {
            "ok": rc == 0,
            "message": "🌐 เปิดศูนย์กู้คืนบัญชีทางการ m.facebook.com/hacked บนเครื่องเป้าหมายเรียบร้อย" if rc == 0 else out,
        }

    raise ValueError(f"ไม่รู้จักคำสั่ง Facebook ADB: {action}")
