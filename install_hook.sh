#!/usr/bin/env bash
set -e

HOOK_PATH=".git/hooks/pre-commit"
SCRIPT_PATH="$(realpath nong_deemak.py)"

if [ ! -d ".git" ]; then
  echo "❌ ไม่พบโฟลเดอร์ .git กรุณารันคำสั่งนี้ในโฟลเดอร์หลักของ Repository"
  exit 1
fi

cat > "$HOOK_PATH" <<HOOK_EOF
#!/usr/bin/env bash
echo "🛡️ น้องDeemak v3.0 กำลังตรวจสอบความปลอดภัยก่อน Commit..."
python3 "$SCRIPT_PATH" . --fail-on HIGH --offline
HOOK_EOF

chmod +x "$HOOK_PATH"
echo "✅ ติดตั้ง Git Pre-Commit Hook ของ น้องDeemak สำเร็จแล้ว"
