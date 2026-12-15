#!/usr/bin/env bash
set -Eeuo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${LAB_DIR}/.runtime"
JUICE_SHOP_DIR="${RUNTIME_DIR}/juice-shop"
RUN_NAME="${1:-baseline}"

if [[ ! "${RUN_NAME}" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
    echo "Run name must contain only lowercase letters, digits and hyphens" >&2
    exit 1
fi
if [[ ! -d "${JUICE_SHOP_DIR}/.git" ]]; then
    echo "Run scripts/bootstrap.sh first" >&2
    exit 1
fi

source "${LAB_DIR}/scripts/versions.sh"

REPORT_DIR="${LAB_DIR}/reports/${RUN_NAME}"
CACHE_DIR="${RUNTIME_DIR}/cache"
mkdir -p "${REPORT_DIR}" "${CACHE_DIR}/trivy"

curl -fsS --retry 10 --retry-delay 3 --retry-connrefused \
    http://127.0.0.1:3000/ >/dev/null

if [[ -s "${REPORT_DIR}/semgrep.json" ]]; then
    echo "[1/5] Semgrep (existing report)"
else
    echo "[1/5] Semgrep"
    docker run --rm \
        --volume "${JUICE_SHOP_DIR}:/src:ro" \
        --volume "${REPORT_DIR}:/report" \
        "semgrep/semgrep:${SEMGREP_VERSION}" \
        semgrep scan \
        --config=p/javascript \
        --config=p/typescript \
        --config=p/owasp-top-ten \
        --metrics=off \
        --exclude='.git' \
        --json \
        --output=/report/semgrep.json \
        /src
fi

if [[ -s "${REPORT_DIR}/zap.xml" && -s "${REPORT_DIR}/zap.json" ]]; then
    echo "[2/5] OWASP ZAP (existing reports)"
else
    echo "[2/5] OWASP ZAP"
    set +e
    docker run --rm \
        --network mini-appsec-asoc-lab \
        --volume "${REPORT_DIR}:/zap/wrk:rw" \
        "ghcr.io/zaproxy/zaproxy:${ZAP_VERSION}" \
        zap-baseline.py \
        -t http://juice-shop:3000 \
        -x zap.xml \
        -J zap.json \
        -I
    zap_status=$?
    set -e
    if [[ ${zap_status} -ne 0 && ${zap_status} -ne 1 && ${zap_status} -ne 2 ]]; then
        exit "${zap_status}"
    fi
fi

if [[ -s "${REPORT_DIR}/trivy-fs.json" ]]; then
    echo "[3/5] Trivy filesystem (existing report)"
else
    echo "[3/5] Trivy filesystem"
    docker run --rm \
        --volume "${JUICE_SHOP_DIR}:/src:ro" \
        --volume "${REPORT_DIR}:/report" \
        --volume "${CACHE_DIR}/trivy:/root/.cache/trivy" \
        "aquasec/trivy:${TRIVY_VERSION}" \
        filesystem \
        --scanners vuln \
        --skip-dirs /src/.git \
        --format json \
        --output /report/trivy-fs.json \
        /src
fi

if [[ -s "${REPORT_DIR}/trivy-image.json" ]]; then
    echo "[4/5] Trivy image (existing report)"
else
    echo "[4/5] Trivy image"
    docker run --rm \
        --volume "${REPORT_DIR}:/report" \
        --volume "${CACHE_DIR}/trivy:/root/.cache/trivy" \
        "aquasec/trivy:${TRIVY_VERSION}" \
        image \
        --scanners vuln \
        --format json \
        --output /report/trivy-image.json \
        "bkimminich/juice-shop:${JUICE_SHOP_VERSION}"
fi

if [[ -s "${REPORT_DIR}/gitleaks.json" ]]; then
    echo "[5/5] Gitleaks (existing report)"
else
    echo "[5/5] Gitleaks"
    docker run --rm \
        --volume "${JUICE_SHOP_DIR}:/src:ro" \
        --volume "${REPORT_DIR}:/report" \
        "ghcr.io/gitleaks/gitleaks:${GITLEAKS_VERSION}" \
        git /src \
        --redact \
        --report-format=json \
        --report-path=/report/gitleaks.json \
        --exit-code=0
fi

python3 - "${REPORT_DIR}" <<'PY'
import json
import pathlib
import sys

report_dir = pathlib.Path(sys.argv[1])
for name in ("semgrep", "zap", "trivy-fs", "trivy-image", "gitleaks"):
    path = report_dir / f"{name}.json"
    with path.open(encoding="utf-8") as handle:
        json.load(handle)
for name in ("semgrep", "zap", "trivy-fs", "trivy-image", "gitleaks"):
    path = report_dir / (f"{name}.xml" if name == "zap" else f"{name}.json")
    if path.stat().st_size == 0:
        raise SystemExit(f"Empty report: {path}")
PY

echo "Reports are ready: ${REPORT_DIR}"
