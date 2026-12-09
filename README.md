# 🛡️ น้องDeemak (NongDeemak) v3.0.0 — Pre-Launch Security Gate & AI Guardrails

**น้องDeemak** คือเครื่องมือตรวจสอบความปลอดภัยของโค้ด ความลับรั่วไหล (Secrets/PDPA) และระบบกรอง AI Guardrails แบบ **Open-Source (MIT License)** พัฒนาด้วย **Python 3.10+ ล้วน (Zero-Dependency)** ทำงานในเครื่อง 100% แบบ **Read-Only** และใช้งานได้บน **มือถือทุกรุ่น (Android / iOS)** รวมถึง Windows, macOS และ Linux

## ✨ ความสามารถหลัก (5-Layer Deep Analysis)
- **Secrets, PDPA & PCI-DSS:** ตรวจจับ API Key (AWS, OpenAI, Anthropic, Gemini, Stripe, Omise, GitHub, Supabase, Firebase, กระเป๋าคริปโต/บอทเทรด), ไฟล์ `.env` ที่ไม่มีใน `.gitignore`, เลขบัตรประชาชนไทย 13 หลัก (Checksum) และเลขบัตรเครดิต (Luhn)
- **Deep Python AST & Code Vulns:** วิเคราะห์โครงสร้าง AST ตรวจจับตัวแปรอันตรายที่ไหลเข้า SQL Injection, Command Injection, SSRF, Path Traversal, XSS, JWT ไม่ปลอดภัย และ `assert` เช็กสิทธิ์
- **Mobile, Cloud/IaC & Web3:** ตรวจ `AndroidManifest.xml`, `Info.plist`, Flutter/React Native, Supabase RLS, Firebase Rules, Dockerfile, Kubernetes, Terraform และ Solidity Smart Contracts
- **AI Agent & Supply Chain:** ตรวจไฟล์คำสั่ง AI (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`) ที่ถูกวางยา, อักขระ Unicode ล่องหน, MCP Server, GitHub Actions และประวัติ `git log` ย้อนหลัง
- **Dependency CVE & CycloneDX SBOM:** เช็กช่องโหว่จาก `requirements.txt`, `package-lock.json`, `pubspec.lock`, `uv.lock`, `Cargo.lock`, `go.sum` พร้อมส่งออก SBOM v1.5 และ SARIF v2.1.0
- **Universal Mobile Ready:** มีตัวเลือกโฟลเดอร์แบบจิ้มเลือกในตัว (Visual Browser), รองรับอัปโหลด `.zip` / โฟลเดอร์จากแอป Files บน iOS/Android และมีหน้าเว็บ `docs/index.html` สำหรับ GitHub Pages

## 🚀 วิธีติดตั้งและใช้งาน

| รูปแบบการใช้งาน | คำสั่ง / วิธีเปิด |
| :--- | :--- |
| **เปิด Web Dashboard บนมือถือ / PC** | `python3 nong_deemak.py --ui` (หรือเพิ่ม `--no-browser` แล้วเข้า `http://127.0.0.1:8765`) |
| **สแกนผ่าน CLI และบล็อกระดับ HIGH+** | `python3 nong_deemak.py . --fail-on HIGH` |
| **สแกนแบบ Offline 100%** | `python3 nong_deemak.py . --offline` |
| **บันทึก Baseline และเช็กเฉพาะแผลใหม่** | `python3 nong_deemak.py . --save-baseline` และ `python3 nong_deemak.py . --fail-on HIGH --fail-on-new` |
| **ส่งออกรายงาน SARIF / SBOM / HTML** | `python3 nong_deemak.py . --format sarif -o report.sarif` |
| **ติดตั้ง Git Pre-Commit Hook** | `bash install_hook.sh` |
