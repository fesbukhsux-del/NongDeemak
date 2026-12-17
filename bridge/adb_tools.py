"""NongDeemak v5.0 Wireless ADB & Fastboot OTG Toolkit (Strict Validation, No shell=True)."""

import re
import shutil
import subprocess
from typing import Any, Dict, List, Tuple

SAFE_ADDR_RE = re.compile(r"^[a-zA-Z0-9._:-]{3,64}$")
SAFE_PKG_RE = re.compile(r"^[a-zA-Z0-9._]{2,120}$")
SAFE_CODE_RE = re.compile(r"^\d{6}$")

TRUSTED_INSTALLERS = {
    "com.android.vending",
    "com.sec.android.app.samsungapps",
    "com.xiaomi.market",
    "com.heytap.market",
    "com.vivo.appstore",
    "com.huawei.appmarket",
    "com.google.android.packageinstaller",
}
ADWARE_KW = (
    "cleaner", "booster", "antivirus", "flashlight", "batterysaver",
    "battery.saver", "junk", "speedup", "adpush", "popup", "optimizer", "ram.clean",
)


def _exec(tool: str, args: List[str], timeout: int = 12) -> Tuple[int, str]:
    path = shutil.which(tool)
    if not path:
        return 127, f"ไม่พบคำสั่ง {tool} (รันใน Termux: pkg install android-tools -y)"
    try:
        p = subprocess.run([path] + args, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, ((p.stdout or "") + ("\n" + p.stderr if p.stderr else "")).strip()
    except subprocess.TimeoutExpired:
        return 124, "หมดเวลาเชื่อมต่อ กรุณาตรวจ IP/Port และเครือข่าย Wi-Fi/Hotspot"
    except Exception as exc:
        return 1, str(exc)


def _shell(serial: str, args: List[str], timeout: int = 10) -> Tuple[int, str]:
    if not SAFE_ADDR_RE.match(serial):
        return 1, "Serial/IP ไม่ถูกต้อง"
    return _exec("adb", ["-s", serial, "shell"] + args, timeout)


def list_devices() -> Dict[str, Any]:
    rc, out = _exec("adb", ["devices", "-l"], 8)
    if rc == 127:
        return {"adb_ready": False, "error": out, "devices": []}
    devs = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta = dict(tok.split(":", 1) for tok in parts[2:] if ":" in tok)
        info = {
            "serial": serial,
            "state": state,
            "model": meta.get("model", serial),
            "dns": "default",
            "battery": "-",
        }
        if state == "device":
            _, bat = _shell(serial, ["dumpsys", "battery"], 5)
            m = re.search(r"level:\s*(\d+)", bat)
            if m:
                info["battery"] = f"{m.group(1)}%"
            _, dm = _shell(serial, ["settings", "get", "global", "private_dns_mode"], 5)
            _, dh = _shell(serial, ["settings", "get", "global", "private_dns_specifier"], 5)
            if dm.strip() == "hostname" and dh.strip() not in ("", "null"):
                info["dns"] = dh.strip()
        devs.append(info)
    return {"adb_ready": True, "devices": devs}


def pair_device(addr: str, code: str) -> Dict[str, Any]:
    a, c = addr.strip(), re.sub(r"\s+", "", code.strip())
    if not SAFE_ADDR_RE.match(a) or ":" not in a or not SAFE_CODE_RE.match(c):
        raise ValueError("กรอก IP:Port และรหัสจับคู่ 6 หลักให้ถูกต้อง")
    rc, out = _exec("adb", ["pair", a, c], 15)
    return {"ok": rc == 0 and "successfully" in out.lower(), "message": out or "จับคู่ไม่สำเร็จ"}


def connect_device(addr: str) -> Dict[str, Any]:
    a = addr.strip()
    if not SAFE_ADDR_RE.match(a) or ":" not in a:
        raise ValueError("รูปแบบ IP:Port ไม่ถูกต้อง (ตัวอย่าง: 192.168.1.45:41235)")
    rc, out = _exec("adb", ["connect", a], 12)
    low = out.lower()
    return {"ok": rc == 0 and "connected" in low, "serial": a, "message": out}


def disconnect_device(serial: str = "") -> Dict[str, Any]:
    args = ["disconnect", serial.strip()] if (serial and SAFE_ADDR_RE.match(serial.strip())) else ["disconnect"]
    rc, out = _exec("adb", args, 8)
    return {"ok": rc == 0, "message": out or "ตัดการเชื่อมต่อแล้ว"}


def _get_overlay_packages(serial: str) -> set:
    _, ov_out = _shell(serial, ["cmd", "appops", "query-op", "--user", "0", "SYSTEM_ALERT_WINDOW", "allow"], 10)
    overlays = {x.strip() for x in ov_out.splitlines() if SAFE_PKG_RE.match(x.strip())}
    if not overlays:
        _, dump = _shell(serial, ["dumpsys", "appops"], 12)
        cur_pkg = ""
        for ln in dump.splitlines():
            m = re.match(r"^\s*Package\s+([a-zA-Z0-9._]+):", ln)
            if m:
                cur_pkg = m.group(1)
            elif cur_pkg and "SYSTEM_ALERT_WINDOW" in ln and "allow" in ln.lower():
                overlays.add(cur_pkg)
    return overlays


def audit_device(serial: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP ไม่ถูกต้อง")
    rc, pkg_out = _shell(serial, ["pm", "list", "packages", "-3", "-i"], 15)
    if rc != 0:
        raise ValueError(f"เข้าถึงเครื่องไม่ได้: {pkg_out}")
    pkgs: Dict[str, str] = {}
    for line in pkg_out.splitlines():
        m = re.match(r"^package:([a-zA-Z0-9._]+)(?:\s+installer=(\S+))?", line.strip())
        if m:
            pkgs[m.group(1)] = m.group(2) or "null"

    overlays = _get_overlay_packages(serial)
    _, adm_out = _shell(serial, ["dumpsys", "devicepolicymanager"], 10)
    admins = set(re.findall(r"([a-zA-Z0-9._]+)/\.[a-zA-Z0-9._$]+", adm_out))
    _, acc_out = _shell(serial, ["settings", "get", "secure", "enabled_accessibility_services"], 6)
    acc_pkgs = set(re.findall(r"([a-zA-Z0-9._]+)/", acc_out))

    threats = []
    for pkg, inst in sorted(pkgs.items()):
        reasons, sev = [], "LOW"
        sideload = inst not in TRUSTED_INSTALLERS
        has_ov = pkg in overlays
        if pkg in admins:
            sev = "CRITICAL"
            reasons.append("ถือสิทธิ์ Device Admin (ป้องกันการกดลบปกติ)")
        if has_ov and sideload:
            sev = "CRITICAL"
            reasons.append("แอปนอกสโตร์เปิดสิทธิ์ทับหน้าจอ (ต้นตอโฆษณาเด้ง)")
        elif has_ov:
            sev = "HIGH" if sev != "CRITICAL" else sev
            reasons.append("เปิดสิทธิ์แสดงทับหน้าจอ (SYSTEM_ALERT_WINDOW)")
        if pkg in acc_pkgs:
            sev = "CRITICAL" if sideload else ("HIGH" if sev != "CRITICAL" else sev)
            reasons.append("เปิดสิทธิ์ Accessibility Service (ควบคุมหน้าจอ)")
        if sideload:
            sev = "HIGH" if sev == "LOW" else sev
            reasons.append(f"ติดตั้งนอกสโตร์ ({inst})")
        if any(k in pkg.lower() for k in ADWARE_KW):
            sev = "MEDIUM" if sev == "LOW" else sev
            reasons.append("ชื่อคล้ายแอป Cleaner/Adware")
        if reasons:
            threats.append({
                "package": pkg,
                "severity": sev,
                "installer": inst,
                "has_overlay": has_ov,
                "reasons": reasons,
            })

    rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
    threats.sort(key=lambda x: (-rank[x["severity"]], x["package"]))
    return {
        "serial": serial,
        "total_apps": len(pkgs),
        "overlay_count": len(overlays & set(pkgs)),
        "threats": threats,
    }


def remediate_device(serial: str, action: str, package: str = "") -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP ไม่ถูกต้อง")
    if action == "enable_adguard_dns":
        _shell(serial, ["settings", "put", "global", "private_dns_mode", "hostname"])
        rc, _ = _shell(serial, ["settings", "put", "global", "private_dns_specifier", "dns.adguard-dns.com"])
        return {"ok": rc == 0, "message": "เปิด AdGuard DNS (dns.adguard-dns.com) สำเร็จ"}
    if action == "disable_adguard_dns":
        rc, _ = _shell(serial, ["settings", "put", "global", "private_dns_mode", "opportunistic"])
        return {"ok": rc == 0, "message": "คืนค่า Private DNS เป็นอัตโนมัติแล้ว"}
    if action == "revoke_all_overlays":
        n = 0
        for t in audit_device(serial)["threats"]:
            if t["has_overlay"]:
                _shell(serial, ["cmd", "appops", "set", t["package"], "SYSTEM_ALERT_WINDOW", "ignore"])
                _shell(serial, ["am", "force-stop", t["package"]])
                n += 1
        return {"ok": True, "message": f"ปิดสิทธิ์เด้งทับหน้าจอและหยุดการทำงานแล้ว {n} แอป"}
    if action == "clean_cache":
        rc, _ = _shell(serial, ["pm", "trim-caches", "999999999999"], 15)
        return {"ok": rc == 0, "message": "ล้างไฟล์แคชระบบเรียบร้อย"}
    if action == "fb_stop":
        for p in ("com.facebook.katana", "com.facebook.lite", "com.facebook.orca"):
            _shell(serial, ["am", "force-stop", p], 6)
        return {"ok": True, "message": "หยุดแอป Facebook / Lite / Messenger แล้ว"}

    pkg = package.strip()
    if not SAFE_PKG_RE.match(pkg):
        raise ValueError("ชื่อแพ็กเกจไม่ถูกต้อง")
    if action == "revoke_overlay":
        rc, _ = _shell(serial, ["cmd", "appops", "set", pkg, "SYSTEM_ALERT_WINDOW", "ignore"])
        _shell(serial, ["am", "force-stop", pkg])
        return {"ok": rc == 0, "message": f"ปิดสิทธิ์ทับจอและหยุด {pkg} แล้ว"}
    if action == "uninstall_user":
        _shell(serial, ["cmd", "appops", "set", pkg, "SYSTEM_ALERT_WINDOW", "ignore"])
        _shell(serial, ["am", "force-stop", pkg])
        rc, out = _shell(serial, ["pm", "uninstall", "--user", "0", pkg], 15)
        if rc == 0 and "success" in out.lower():
            return {"ok": True, "message": f"ถอนการติดตั้ง {pkg} สำเร็จ"}
        rc2, _ = _shell(serial, ["pm", "disable-user", "--user", "0", pkg], 10)
        if rc2 == 0:
            return {"ok": True, "message": f"ปิดการใช้งานถาวร {pkg} แล้ว ({out})"}
        return {"ok": False, "message": f"ลบไม่สำเร็จ: {out} (หากติด Device Admin ให้ปิดสิทธิ์ในเครื่องเป้าหมายก่อน)"}
    raise ValueError(f"ไม่รู้จักคำสั่ง: {action}")


def device_system_info(serial: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP ไม่ถูกต้อง")
    keys = {
        "brand": "ro.product.brand",
        "model": "ro.product.model",
        "android": "ro.build.version.release",
        "patch": "ro.build.version.security_patch",
        "bootloader": "ro.boot.flash.locked",
        "knox": "ro.boot.kg.state",
    }
    res: Dict[str, Any] = {k: (_shell(serial, ["getprop", v], 5)[1].strip() or "-") for k, v in keys.items()}
    _, acc = _shell(serial, ["dumpsys", "account"], 8)
    res["accounts"] = [f"{a} ({t})" for a, t in re.findall(r"Account\s*\{name=([^,\s}]+),\s*type=([^}]+)\}", acc)[:8]]
    _, adm = _shell(serial, ["dumpsys", "devicepolicymanager"], 8)
    res["device_admins"] = sorted(set(re.findall(r"([a-zA-Z0-9._]+/\.[a-zA-Z0-9._$]+)", adm)))[:10]
    return res


def reboot_mode(serial: str, mode: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial) or mode not in ("normal", "recovery", "bootloader", "download"):
        raise ValueError("พารามิเตอร์ไม่ถูกต้อง")
    extra = [] if mode == "normal" else [mode]
    rc, out = _exec("adb", ["-s", serial, "reboot"] + extra, 10)
    return {"ok": rc == 0, "message": f"สั่งรีบูตเข้าโหมด {mode} เรียบร้อย" if rc == 0 else out}


def fastboot_list() -> Dict[str, Any]:
    rc, out = _exec("fastboot", ["devices"], 6)
    if rc == 127:
        return {"ready": False, "error": out, "devices": []}
    devs = [
        {"serial": p[0], "mode": p[1]}
        for ln in out.splitlines()
        if len(p := ln.split()) >= 2 and SAFE_ADDR_RE.match(p[0])
    ]
    return {"ready": True, "devices": devs}


def fastboot_action(serial: str, action: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial ไม่ถูกต้อง")
    if action == "oem_unlock":
        rc, out = _exec("fastboot", ["-s", serial, "flashing", "unlock"], 20)
        if rc != 0:
            rc, out = _exec("fastboot", ["-s", serial, "oem", "unlock"], 20)
        return {"ok": rc == 0, "message": out or "ส่งคำสั่งปลดล็อค Bootloader แล้ว (ยืนยันบนหน้าจอเครื่องเป้าหมาย)"}
    cmds = {"wipe_data": ["-w"], "reboot": ["reboot"]}
    if action not in cmds:
        raise ValueError("คำสั่ง Fastboot ไม่ถูกต้อง")
    rc, out = _exec("fastboot", ["-s", serial] + cmds[action], 20)
    return {"ok": rc == 0, "message": out or f"ส่งคำสั่ง {action} สำเร็จ"}
