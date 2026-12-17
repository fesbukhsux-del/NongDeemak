#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET_DIR="${1:-$HOME/NongDeemak/NongDeemak}"

echo "=== NongDeemak v5.0 Clean Deploy ==="
echo "Source: $SRC_DIR"
echo "Target: $TARGET_DIR"

mkdir -p "$TARGET_DIR"

# 1. Backup old project files (skip .git to keep history lightweight)
if [ -d "$TARGET_DIR" ] && [ "$(ls -A "$TARGET_DIR" 2>/dev/null)" ]; then
  BACKUP_DIR="$HOME/NongDeemak_backup_$(date +%Y%m%d_%H%M%S)"
  mkdir -p "$BACKUP_DIR"
  (cd "$TARGET_DIR" && find . -maxdepth 1 ! -name '.' ! -name '.git' -exec cp -r {} "$BACKUP_DIR/" \;)
  echo "✅ สำรองไฟล์เก่าไว้ที่: $BACKUP_DIR"
fi

# 2. Remove old scattered files while preserving .git, .env, and LICENSE
rm -rf "$TARGET_DIR"/_patch_*.py "$TARGET_DIR"/deemak_*.py        "$TARGET_DIR"/nong_deemak.py "$TARGET_DIR"/install_hook.sh        "$TARGET_DIR"/pyproject.toml "$TARGET_DIR"/docs        "$TARGET_DIR"/app "$TARGET_DIR"/android "$TARGET_DIR"/bridge "$TARGET_DIR"/tests        "$TARGET_DIR"/.github/workflows/nong-deemak-security.yml        "$TARGET_DIR"/.github/workflows/build-apk.yml

# 3. Copy clean v5.0 files into target repo
mkdir -p "$TARGET_DIR/.github/workflows"
cp "$SRC_DIR/.gitignore" "$SRC_DIR/.env.example" "$SRC_DIR/README.md" "$SRC_DIR/deploy_termux.sh" "$TARGET_DIR/"
cp -r "$SRC_DIR/app" "$SRC_DIR/android" "$SRC_DIR/bridge" "$SRC_DIR/tests" "$TARGET_DIR/"
cp "$SRC_DIR/.github/workflows/build-apk.yml" "$TARGET_DIR/.github/workflows/"
chmod +x "$TARGET_DIR/deploy_termux.sh"

# 4. Run syntax check & unit tests before touching Git
cd "$TARGET_DIR"
python3 -m py_compile bridge/__init__.py bridge/core.py bridge/adb_tools.py bridge/server.py tests/test_core.py
python3 -m unittest discover -s tests -v
echo "✅ ตรวจสอบโค้ดและ Unit Tests ผ่านครบ 100%"

# 5. Stage, verify no secrets, commit & push to GitHub
if [ ! -d ".git" ]; then
  echo "⚠️ ไม่พบ .git ใน $TARGET_DIR (ยังไม่ได้ผูกกับ GitHub Repo)"
  echo "   สามารถผูกเองด้วย: git init && git branch -M main && git remote add origin https://github.com/fesbukhsux-del/NongDeemak.git"
  exit 0
fi

git add -A
if git diff --cached --name-only | grep -v '^\.env\.example$' | grep -E '(^|/)\.env($|\.)|\.(apk|aab|keystore|jks|pem|key)$'; then
  echo "❌ ตรวจพบไฟล์ความลับ/ไฟล์ build ในรายการเตรียม Commit! ยกเลิกการ Push"
  exit 1
fi

if git diff --cached --quiet; then
  echo "ℹ️ ไม่มีไฟล์ที่เปลี่ยนแปลงจากเวอร์ชันล่าสุด"
  exit 0
fi

git status
git commit -m "feat: clean rebuild NongDeemak v5.0 with standalone Android APK CI"
git push origin main
echo "🚀 อัปโหลดขึ้น GitHub สำเร็จ! เปิดดูการสร้าง APK ได้ที่: https://github.com/fesbukhsux-del/NongDeemak/actions"
