# NongDeemak v5.0 — Mobile Security & Device Toolkit

แอปความปลอดภัยโค้ด, ตรวจจับคีย์หลุด/PDPA, AI Guardrails, เครื่องมือ Wireless ADB ล้างโฆษณาเด้ง/แอปแฝง และศูนย์กู้คืน Facebook แบบเป็นระเบียบ 100% พัฒนาและอัปโหลดขึ้น GitHub ได้จาก Termux พร้อมสร้างไฟล์ `NongDeemak.apk` อัตโนมัติผ่าน GitHub Actions

## โครงสร้างโปรเจกต์
```text
NongDeemak/
├── app/index.html                         # หน้าแอปหลัก (Obsidian Gold UI, ทำงานออฟไลน์ได้ 100%)
├── android/                               # Native Android WebView Wrapper สำหรับ Build เป็น APK
│   ├── AndroidManifest.xml
│   ├── res/
│   │   ├── drawable/ic_launcher.xml
│   │   ├── values/strings.xml
│   │   └── xml/network_security_config.xml
│   └── src/com/nongdeemak/app/MainActivity.java
├── bridge/                                # Termux Local Bridge Server (127.0.0.1:8765 + PIN 6 หลัก)
│   ├── __init__.py
│   ├── core.py                            # Rule Scanner, PDPA, Entropy, JWT & AI Guardrails
│   ├── adb_tools.py                       # Wireless ADB Adware/Overlay Killer & Fastboot OTG
│   └── server.py                          # Multi-Threaded HTTP Bridge Server
├── tests/test_core.py                     # ชุดทดสอบอัตโนมัติ (unittest)
├── .github/workflows/build-apk.yml        # ทดสอบโค้ด + Build & Sign APK อัตโนมัติ
├── deploy_termux.sh                       # สคริปต์จัดระเบียบไฟล์ ทดสอบ และ Push ขึ้น GitHub
├── .gitignore
└── .env.example
```

## วิธีติดตั้งและอัปขึ้น GitHub จาก Termux (ครั้งเดียวจบ)
```bash
bash deploy_termux.sh
```

## วิธีเปิดใช้งาน Termux Bridge (โหมดเสริมสำหรับสแกนโฟลเดอร์ & Wireless ADB)
```bash
cd ~/NongDeemak/NongDeemak
pkg install python git android-tools -y
python3 -m bridge.server
```
จากนั้นนำ **PIN 6 หลัก** ที่ขึ้นบนหน้าจอ Termux ไปกรอกในแท็บ **มือถือ** ของแอป `NongDeemak.apk` หรือเปิด `http://127.0.0.1:8765` ใน Chrome (กรอก PIN ให้อัตโนมัติ)

## วิธีดาวน์โหลดไฟล์ APK หลัง Push
1. เปิดแท็บ **Actions** บน GitHub Repository ของคุณ
2. รอให้งาน **Test and Build NongDeemak APK** ขึ้นเครื่องหมายสีเขียว
3. เลื่อนลงไปที่ **Artifacts** แล้วดาวน์โหลด `NongDeemak-APK` -> แตกไฟล์จะได้ `NongDeemak.apk`

## ข้อจำกัดทางเทคนิคตามจริง
- **ทำงานได้จริง 100%:** สแกนคีย์หลุด/PDPA/ช่องโหว่โค้ด, AI Guardrails, Entropy/JWT ออฟไลน์, ลบแอปโฆษณาเด้งและปิดสิทธิ์แสดงทับหน้าจอ (`SYSTEM_ALERT_WINDOW`) ผ่าน Wireless ADB, เปิด AdGuard Private DNS (`dns.adguard-dns.com`), เช็กสถานะ Bootloader/Knox/บัญชี และรีบูตเข้าโหมดช่าง (`recovery`, `bootloader`, `download`)
- **หมายเหตุ Fastboot OTG:** การสั่ง `fastboot` จากมือถือ Android ที่ไม่ได้รูทอาจต้องใช้สิทธิ์ USB ผ่านคอมพิวเตอร์หรือ `termux-usb` ตามข้อจำกัดของ Android
- **ไม่สามารถข้ามได้ด้วยสคริปต์:** การปลดล็อคเครื่องติดสัญญาผ่อนรายเดือน (Knox Guard/MDM), ข้ามรหัสหน้าจอ FBE, ข้าม FRP หรือเจาะ 2FA ของ Meta เพราะล็อคเหล่านั้นอยู่ที่ชิปฮาร์ดแวร์และเซิร์ฟเวอร์ผู้ให้บริการ
