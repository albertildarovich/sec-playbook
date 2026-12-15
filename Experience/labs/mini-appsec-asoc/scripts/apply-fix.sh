#!/usr/bin/env bash
set -Eeuo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JUICE_SHOP_DIR="${LAB_DIR}/.runtime/juice-shop"
PATCH_FILE="${LAB_DIR}/fixes/fix-selected-finding.patch"
ORIGINAL_JS="${LAB_DIR}/.runtime/login.original.js"
BUILD_DIR="${LAB_DIR}/.runtime/fix-build"

if git -C "${JUICE_SHOP_DIR}" apply --reverse --check "${PATCH_FILE}" 2>/dev/null; then
    echo "Source patch is already applied"
else
    git -C "${JUICE_SHOP_DIR}" apply --check "${PATCH_FILE}"
    git -C "${JUICE_SHOP_DIR}" apply "${PATCH_FILE}"
fi

if [[ ! -f "${ORIGINAL_JS}" ]]; then
    docker cp mini-appsec-asoc-juice-shop-1:/juice-shop/build/routes/login.js "${ORIGINAL_JS}"
fi

mkdir -p "${BUILD_DIR}"
python3 - "${ORIGINAL_JS}" "${BUILD_DIR}/login.js" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
old = "        models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: user_1.UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge"
new = """        models.sequelize.query(`SELECT * FROM Users WHERE email = $1 AND password = $2 AND deletedAt IS NULL`,
            { bind: [ req.body.email || '', security.hash(req.body.password || '') ], model: user_1.UserModel, plain: true })"""
if source.count(old) != 1:
    raise SystemExit("Expected vulnerable compiled query was not found exactly once")
pathlib.Path(sys.argv[2]).write_text(source.replace(old, new), encoding="utf-8")
PY

docker compose \
    --file "${LAB_DIR}/compose.yaml" \
    --file "${LAB_DIR}/compose.fixed.yaml" \
    up --detach --build juice-shop

for attempt in $(seq 1 60); do
    if curl -fsS --max-time 5 http://127.0.0.1:3000/ >/dev/null; then
        echo "Patched Juice Shop is ready"
        exit 0
    fi
    sleep 2
done

echo "Patched Juice Shop did not become ready" >&2
exit 1
