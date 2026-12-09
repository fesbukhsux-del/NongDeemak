"""
น้องDeemak v4.5 Sovereign Remote Device Shield
100% Real Wireless ADB Adware, Overlay Hijack & Malware Removal Engine
Zero-Dependency Python 3.10+ (Strict Argument Validation, No shell=True)
"""

import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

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

ADWARE_KEYWORDS = (
    "cleaner", "booster", "antivirus", "flashlight", "battery.saver",
    "batterysaver", "ram.clean", "junk", "speedup", "adpush", "popup",
    "wifi.master", "applock", "wallpaper.live", "weather.widget",
    "phone.cool", "super.clean", "virus.remove", "optimizer", "file.master",
)


def _run_adb(args: List[str], timeout: int = 12) -> Tuple[int, str]:
    adb_bin = shutil.which("adb")
    if not adb_bin:
        return 127, "ไม่พบคำสั่ง adb กรุณารัน: pkg install android-tools -y ใน Termux"
    try:
        proc = subprocess.run(
            [adb_bin] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return proc.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return 124, "หมดเวลาการเชื่อมต่อ (Timeout) กรุณาตรวจสอบ IP, พอร์ต และเครือข่าย Wi-Fi"
    except Exception as exc:
        return 1, str(exc)


def _adb_shell(serial: str, shell_args: List[str], timeout: int = 12) -> Tuple[int, str]:
    if not SAFE_ADDR_RE.match(serial):
        return 1, "Serial/IP ของอุปกรณ์ไม่ถูกต้อง"
    return _run_adb(["-s", serial, "shell"] + shell_args, timeout=timeout)


def pair_wireless_device(ip_port: str, pairing_code: str) -> Dict[str, Any]:
    addr = ip_port.strip()
    code = re.sub(r"\s+", "", pairing_code.strip())
    if not SAFE_ADDR_RE.match(addr) or ":" not in addr:
        raise ValueError("รูปแบบ IP:Port สำหรับจับคู่ไม่ถูกต้อง (ตัวอย่าง: 192.168.1.45:37891)")
    if not SAFE_CODE_RE.match(code):
        raise ValueError("รหัสจับคู่ (Pairing Code) ต้องเป็นตัวเลข 6 หลัก")
    rc, out = _run_adb(["pair", addr, code], timeout=15)
    ok = rc == 0 and "successfully paired" in out.lower()
    return {"ok": ok, "message": out or ("จับคู่สำเร็จ" if ok else "จับคู่ไม่สำเร็จ")}


def connect_wireless_device(ip_port: str) -> Dict[str, Any]:
    addr = ip_port.strip()
    if not SAFE_ADDR_RE.match(addr) or ":" not in addr:
        raise ValueError("รูปแบบ IP:Port ไม่ถูกต้อง (ตัวอย่าง: 192.168.1.45:41235)")
    rc, out = _run_adb(["connect", addr], timeout=12)
    low = out.lower()
    ok = rc == 0 and ("connected to" in low or "already connected" in low)
    return {"ok": ok, "serial": addr, "message": out}


def disconnect_wireless_device(serial: Optional[str] = None) -> Dict[str, Any]:
    if serial and SAFE_ADDR_RE.match(serial.strip()):
        rc, out = _run_adb(["disconnect", serial.strip()], timeout=8)
    else:
        rc, out = _run_adb(["disconnect"], timeout=8)
    return {"ok": rc == 0, "message": out or "ตัดการเชื่อมต่อเรียบร้อย"}


def list_connected_devices() -> Dict[str, Any]:
    rc, out = _run_adb(["devices", "-l"], timeout=8)
    if rc == 127:
        return {"adb_ready": False, "error": out, "devices": []}

    devices: List[Dict[str, Any]] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta = {}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                meta[k] = v

        info: Dict[str, Any] = {
            "serial": serial,
            "state": state,
            "model": meta.get("model", serial),
            "device": meta.get("device", "-"),
            "android_version": "-",
            "battery": "-",
            "private_dns": "off",
        }
        if state == "device":
            _, ver = _adb_shell(serial, ["getprop", "ro.build.version.release"], timeout=5)
            _, bat = _adb_shell(serial, ["dumpsys", "battery"], timeout=5)
            _, dns_mode = _adb_shell(serial, ["settings", "get", "global", "private_dns_mode"], timeout=5)
            _, dns_host = _adb_shell(serial, ["settings", "get", "global", "private_dns_specifier"], timeout=5)
            info["android_version"] = ver.strip() or "-"
            m_bat = re.search(r"level:\s*(\d+)", bat)
            if m_bat:
                info["battery"] = f"{m_bat.group(1)}%"
            if dns_mode.strip() == "hostname" and dns_host.strip() not in ("", "null"):
                info["private_dns"] = dns_host.strip()
        devices.append(info)

    return {"adb_ready": True, "devices": devices}


def audit_remote_device(serial: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP อุปกรณ์ไม่ถูกต้อง")

    rc, pkg_out = _adb_shell(serial, ["pm", "list", "packages", "-3", "-i"], timeout=15)
    if rc != 0:
        raise ValueError(f"ไม่สามารถเข้าถึงอุปกรณ์ {serial} ได้ ({pkg_out})")

    third_party_pkgs: Dict[str, str] = {}
    for line in pkg_out.splitlines():
        m = re.match(r"^package:([a-zA-Z0-9._]+)(?:\s+installer=(\S+))?", line.strip())
        if m:
            third_party_pkgs[m.group(1)] = m.group(2) or "null"

    _, overlay_out = _adb_shell(serial, ["cmd", "appops", "query-op", "--user", "0", "SYSTEM_ALERT_WINDOW", "allow"], timeout=10)
    overlay_pkgs = {ln.strip() for ln in overlay_out.splitlines() if SAFE_PKG_RE.match(ln.strip())}
    if not overlay_pkgs:
        _, appops_dump = _adb_shell(serial, ["dumpsys", "appops"], timeout=12)
        cur_pkg = ""
        for ln in appops_dump.splitlines():
            pm_m = re.match(r"^\s*Package\s+([a-zA-Z0-9._]+):", ln)
            if pm_m:
                cur_pkg = pm_m.group(1)
            elif cur_pkg and "SYSTEM_ALERT_WINDOW" in ln and "allow" in ln.lower():
                overlay_pkgs.add(cur_pkg)

    _, admin_out = _adb_shell(serial, ["dumpsys", "devicepolicymanager"], timeout=10)
    admin_pkgs = set(re.findall(r"([a-zA-Z0-9._]+)/\.[a-zA-Z0-9._$]+", admin_out))

    _, acc_out = _adb_shell(serial, ["settings", "get", "secure", "enabled_accessibility_services"], timeout=6)
    acc_pkgs = set(re.findall(r"([a-zA-Z0-9._]+)/", acc_out))

    _, dns_mode = _adb_shell(serial, ["settings", "get", "global", "private_dns_mode"], timeout=5)
    _, dns_host = _adb_shell(serial, ["settings", "get", "global", "private_dns_specifier"], timeout=5)
    adblock_active = (dns_mode.strip() == "hostname" and "adguard" in dns_host.lower())

    threats: List[Dict[str, Any]] = []
    for pkg, installer in sorted(third_party_pkgs.items()):
        low = pkg.lower()
        reasons: List[str] = []
        severity = "LOW"
        is_sideload = installer not in TRUSTED_INSTALLERS
        has_overlay = pkg in overlay_pkgs
        is_admin = pkg in admin_pkgs
        has_acc = pkg in acc_pkgs
        has_ad_kw = any(kw in low for kw in ADWARE_KEYWORDS)

        if is_admin:
            severity = "CRITICAL"
            reasons.append("ถือสิทธิ์ Device Administrator (ป้องกันการกดลบปกติ — พฤติกรรมมัลแวร์/แอปดูดเงิน)")
        if has_overlay and is_sideload:
            severity = "CRITICAL"
            reasons.append("ติดตั้งจากนอก Play Store และเปิดสิทธิ์แสดงทับหน้าจอ (ตัวการโฆษณาเด้งเต็มจอ)")
        elif has_overlay and has_ad_kw:
            severity = "CRITICAL"
            reasons.append("แอปกลุ่ม Cleaner/Booster ที่เปิดสิทธิ์แสดงโฆษณาทับหน้าจอ")
        elif has_overlay:
            if severity != "CRITICAL":
                severity = "HIGH"
            reasons.append("เปิดสิทธิ์แสดงทับหน้าจอ (SYSTEM_ALERT_WINDOW) สามารถเด้งหน้าต่างโฆษณาได้")

        if has_acc:
            severity = "CRITICAL" if is_sideload else "HIGH"
            reasons.append("เปิดสิทธิ์ Accessibility Service (ควบคุมหน้าจอ/กดปุ่มอัตโนมัติ)")
        if is_sideload:
            if severity == "LOW":
                severity = "HIGH"
            reasons.append(f"ติดตั้งจากแหล่งภายนอก (installer={installer})")
        if has_ad_kw:
            if severity == "LOW":
                severity = "MEDIUM"
            reasons.append("ชื่อแพ็กเกจตรงกับกลุ่มแอปแฝงโฆษณา/ตัวล้างเครื่องปลอม")

        if reasons:
            threats.append({
                "package": pkg,
                "severity": severity,
                "installer": installer,
                "has_overlay": has_overlay,
                "is_admin": is_admin,
                "reasons": reasons,
            })

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    threats.sort(key=lambda x: (-sev_rank.get(x["severity"], 0), x["package"]))

    crit = sum(1 for t in threats if t["severity"] == "CRITICAL")
    high = sum(1 for t in threats if t["severity"] == "HIGH")
    med = sum(1 for t in threats if t["severity"] == "MEDIUM")
    health_score = max(0, 100 - (crit * 25 + high * 12 + med * 5) - (0 if adblock_active else 10))

    return {
        "serial": serial,
        "health_score": health_score,
        "total_user_apps": len(third_party_pkgs),
        "overlay_allowed_count": len(overlay_pkgs & set(third_party_pkgs.keys())),
        "adguard_dns_active": adblock_active,
        "current_dns": dns_host.strip() if dns_mode.strip() == "hostname" else "ปิดอยู่ (Default)",
        "summary": {"CRITICAL": crit, "HIGH": high, "MEDIUM": med},
        "threats": threats,
    }


def remediate_remote_device(serial: str, action: str, package: str = "") -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP อุปกรณ์ไม่ถูกต้อง")

    if action == "enable_adguard_dns":
        _adb_shell(serial, ["settings", "put", "global", "private_dns_mode", "hostname"])
        rc, _ = _adb_shell(serial, ["settings", "put", "global", "private_dns_specifier", "dns.adguard-dns.com"])
        return {"ok": rc == 0, "message": "🛡️ เปิดระบบบล็อกโฆษณา AdGuard DNS (dns.adguard-dns.com) บนเครื่องเป้าหมายสำเร็จ!"}

    if action == "disable_adguard_dns":
        rc, _ = _adb_shell(serial, ["settings", "put", "global", "private_dns_mode", "opportunistic"])
        return {"ok": rc == 0, "message": "คืนค่า Private DNS เป็นอัตโนมัติเรียบร้อย"}

    if action == "revoke_all_overlays":
        audit = audit_remote_device(serial)
        revoked = 0
        for t in audit["threats"]:
            if t["has_overlay"]:
                _adb_shell(serial, ["cmd", "appops", "set", t["package"], "SYSTEM_ALERT_WINDOW", "ignore"])
                _adb_shell(serial, ["am", "force-stop", t["package"]])
                revoked += 1
        return {"ok": True, "message": f"🚫 ปิดสิทธิ์เด้งโฆษณาทับหน้าจอและหยุดการทำงานไปทั้งหมด {revoked} แอป!"}

    if action == "clean_junk_cache":
        rc, _ = _adb_shell(serial, ["pm", "trim-caches", "999999999999"], timeout=15)
        return {"ok": rc == 0, "message": "🧹 ล้างไฟล์ขยะแคชทั่วทั้งระบบของเครื่องเป้าหมายเรียบร้อยแล้ว!"}

    pkg = package.strip()
    if not SAFE_PKG_RE.match(pkg):
        raise ValueError("ชื่อแพ็กเกจแอปไม่ถูกต้อง")

    if action == "revoke_overlay":
        rc, _ = _adb_shell(serial, ["cmd", "appops", "set", pkg, "SYSTEM_ALERT_WINDOW", "ignore"])
        _adb_shell(serial, ["am", "force-stop", pkg])
        return {"ok": rc == 0, "message": f"🚫 ปิดสิทธิ์แสดงทับหน้าจอของ {pkg} เรียบร้อย"}

    if action == "force_stop":
        rc, _ = _adb_shell(serial, ["am", "force-stop", pkg])
        return {"ok": rc == 0, "message": f"⏹️ สั่งหยุดการทำงานเบื้องหลัง {pkg} ทันที"}

    if action == "uninstall_user":
        _adb_shell(serial, ["cmd", "appops", "set", pkg, "SYSTEM_ALERT_WINDOW", "ignore"])
        _adb_shell(serial, ["am", "force-stop", pkg])
        rc, out = _adb_shell(serial, ["pm", "uninstall", "--user", "0", pkg], timeout=15)
        if rc == 0 and "success" in out.lower():
            return {"ok": True, "message": f"🗑️ ถอนการติดตั้ง {pkg} ออกจากเครื่องเป้าหมายสำเร็จ 100%!"}
        rc2, _ = _adb_shell(serial, ["pm", "disable-user", "--user", "0", pkg], timeout=10)
        if rc2 == 0:
            return {"ok": True, "message": f"🔒 ปิดการใช้งานถาวร (Disable) {pkg} สำเร็จ ({out})"}
        return {"ok": False, "message": f"ไม่สามารถลบได้: {out} (หากแอปถือสิทธิ์ Device Admin ให้ปิดสิทธิ์ผู้ดูแลอุปกรณ์ในตั้งค่าเครื่องเป้าหมายก่อนแล้วกดลบอีกครั้ง)"}

    raise ValueError(f"ไม่รู้จักคำสั่ง: {action}")


def inspect_device_system(serial: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP อุปกรณ์ไม่ถูกต้อง")

    props = {
        "brand": ["getprop", "ro.product.brand"],
        "model": ["getprop", "ro.product.model"],
        "android": ["getprop", "ro.build.version.release"],
        "security_patch": ["getprop", "ro.build.version.security_patch"],
        "bootloader": ["getprop", "ro.boot.flash.locked"],
        "verified_boot": ["getprop", "ro.boot.verifiedbootstate"],
        "knox_guard": ["getprop", "ro.boot.kg.state"],
        "oem_unlock_allowed": ["getprop", "sys.oem_unlock_allowed"],
    }
    info: Dict[str, str] = {}
    for key, cmd in props.items():
        _, val = _adb_shell(serial, cmd, timeout=5)
        info[key] = val.strip() or "-"

    _, acc_dump = _adb_shell(serial, ["dumpsys", "account"], timeout=8)
    accounts = re.findall(r"Account\s*\{name=([^,\s}]+),\s*type=([^}]+)\}", acc_dump)
    formatted_accounts = [f"{name} ({atype})" for name, atype in accounts[:10]]

    _, admin_dump = _adb_shell(serial, ["dumpsys", "devicepolicymanager"], timeout=8)
    admins = sorted(set(re.findall(r"([a-zA-Z0-9._]+/\.[a-zA-Z0-9._$]+)", admin_dump)))

    bl_status = "Locked (ล็อคปกติ)" if info["bootloader"] == "1" else ("Unlocked (ปลดล็อคแล้ว)" if info["bootloader"] == "0" else info["bootloader"])
    kg_raw = info["knox_guard"]
    kg_status = "ปกติ (ไม่ติดล็อค KG)" if kg_raw in ("-", "Completed", "Checking") else f"ตรวจพบสถานะ: {kg_raw}"

    return {
        "serial": serial,
        "brand": info["brand"],
        "model": info["model"],
        "android": info["android"],
        "security_patch": info["security_patch"],
        "bootloader_status": bl_status,
        "verified_boot": info["verified_boot"],
        "knox_guard_status": kg_status,
        "accounts": formatted_accounts,
        "device_admins": admins,
    }


def reboot_device_mode(serial: str, mode: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP อุปกรณ์ไม่ถูกต้อง")
    allowed_modes = {
        "normal": ([], "สั่งรีสตาร์ทเครื่องตามปกติเรียบร้อย"),
        "recovery": (["recovery"], "สั่งรีบูตเข้าสู่ Recovery Mode (สำหรับล้างเครื่อง/Factory Reset) เรียบร้อย"),
        "bootloader": (["bootloader"], "สั่งรีบูตเข้าสู่ Bootloader / Fastboot Mode เรียบร้อย"),
        "download": (["download"], "สั่งรีบูตเข้าสู่ Download Mode (Samsung Odin) เรียบร้อย"),
    }
    if mode not in allowed_modes:
        raise ValueError("โหมดรีบูตไม่ถูกต้อง")
    extra_args, msg = allowed_modes[mode]
    rc, out = _run_adb(["-s", serial, "reboot"] + extra_args, timeout=10)
    return {"ok": rc == 0, "message": msg if rc == 0 else f"คำสั่งไม่สำเร็จ: {out}"}


def _run_fastboot(args: List[str], timeout: int = 15) -> Tuple[int, str]:
    fb_bin = shutil.which("fastboot")
    if not fb_bin:
        return 127, "ไม่พบคำสั่ง fastboot (ติดตั้งผ่าน: pkg install android-tools -y)"
    try:
        proc = subprocess.run(
            [fb_bin] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return proc.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return 124, "หมดเวลาเชื่อมต่อ Fastboot กรุณาตรวจสอบสาย USB OTG"
    except Exception as exc:
        return 1, str(exc)


def list_fastboot_devices() -> Dict[str, Any]:
    rc, out = _run_fastboot(["devices"], timeout=6)
    if rc == 127:
        return {"fastboot_ready": False, "error": out, "devices": []}
    devs: List[Dict[str, str]] = []
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and SAFE_ADDR_RE.match(parts[0]):
            devs.append({"serial": parts[0], "mode": parts[1]})
    return {"fastboot_ready": True, "devices": devs}


def inspect_fastboot_device(serial: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial Fastboot ไม่ถูกต้อง")
    rc, out = _run_fastboot(["-s", serial, "getvar", "all"], timeout=10)
    if rc != 0 and not out:
        raise ValueError("ไม่สามารถอ่านค่าจากโหมด Fastboot ได้")
    vars_map: Dict[str, str] = {}
    for line in out.splitlines():
        m = re.search(r"\(bootloader\)\s*([^:]+):\s*(.+)$", line.strip())
        if m:
            vars_map[m.group(1).strip()] = m.group(2).strip()
    return {
        "serial": serial,
        "product": vars_map.get("product", "-"),
        "unlocked": vars_map.get("unlocked", "-"),
        "secure": vars_map.get("secure", "-"),
        "bootloader_version": vars_map.get("version-bootloader", "-"),
        "frp_partition": vars_map.get("partition-type:frp", vars_map.get("frp-state", "-")),
        "raw": "\n".join(out.splitlines()[:35]),
    }


def execute_fastboot_action(serial: str, action: str) -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial Fastboot ไม่ถูกต้อง")
    if action == "oem_unlock":
        rc, out = _run_fastboot(["-s", serial, "flashing", "unlock"], timeout=20)
        if rc != 0:
            rc, out = _run_fastboot(["-s", serial, "oem", "unlock"], timeout=20)
        return {
            "ok": rc == 0,
            "message": out or "ส่งคำสั่งปลดล็อค Bootloader แล้ว (กรุณากดปุ่มเพิ่มเสียง/ปุ่มพาวเวอร์บนหน้าจอมือถือเป้าหมายเพื่อยืนยัน)",
        }
    if action == "wipe_data":
        rc, out = _run_fastboot(["-s", serial, "-w"], timeout=25)
        return {
            "ok": rc == 0,
            "message": "ล้างข้อมูลเครื่อง (Factory Reset) ผ่าน Fastboot สำเร็จ" if rc == 0 else f"ไม่สำเร็จ (เครื่องอาจล็อค Bootloader อยู่): {out}",
        }
    if action == "reboot_system":
        rc, out = _run_fastboot(["-s", serial, "reboot"], timeout=10)
        return {"ok": rc == 0, "message": "สั่งรีบูตออกจาก Fastboot เรียบร้อย" if rc == 0 else out}
    raise ValueError(f"ไม่รู้จักคำสั่ง Fastboot: {action}")


def execute_adb_unlock_tools(serial: str, action: str, target: str = "") -> Dict[str, Any]:
    if not SAFE_ADDR_RE.match(serial):
        raise ValueError("Serial/IP อุปกรณ์ไม่ถูกต้อง")

    intent_map = {
        "open_accounts": ("android.settings.SYNC_SETTINGS", "เปิดหน้าจัดการบัญชี Google / ลบอีเมลบนเครื่องเป้าหมายแล้ว"),
        "open_security": ("android.settings.SECURITY_SETTINGS", "เปิดหน้าตั้งค่าความปลอดภัยและรหัสล็อคหน้าจอแล้ว"),
        "open_factory_reset": ("android.settings.PRIVACY_SETTINGS", "เปิดหน้าสำรองข้อมูลและรีเซ็ตเครื่อง (Factory Reset) แล้ว"),
        "open_device_admin": ("android.settings.SETTINGS", "เปิดหน้าตั้งค่าหลักบนเครื่องเป้าหมายแล้ว"),
    }
    if action in intent_map:
        intent_act, msg = intent_map[action]
        rc, out = _adb_shell(serial, ["am", "start", "-a", intent_act], timeout=8)
        return {"ok": rc == 0, "message": msg if rc == 0 else f"ไม่สามารถเปิดหน้าตั้งค่าได้: {out}"}

    if action == "remove_admin":
        comp = target.strip()
        if not re.match(r"^[a-zA-Z0-9._/$]{3,160}$", comp):
            raise ValueError("ชื่อ Component ของ Device Admin ไม่ถูกต้อง")
        rc, out = _adb_shell(serial, ["dpm", "remove-active-admin", comp], timeout=10)
        if rc == 0:
            return {"ok": True, "message": f"ปลดสิทธิ์ Device Admin ({comp}) สำเร็จ! สามารถกดถอนการติดตั้งแอปได้ทันที"}
        return {"ok": False, "message": f"ปลดสิทธิ์ไม่สำเร็จ (อาจเป็น Device Owner ระดับองค์กร): {out}"}

    raise ValueError(f"ไม่รู้จักคำสั่งปลดล็อค: {action}")
