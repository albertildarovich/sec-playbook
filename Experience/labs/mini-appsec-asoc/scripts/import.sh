#!/usr/bin/env bash
set -Eeuo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_NAME="${1:-baseline}"
REPORT_DIR="${LAB_DIR}/reports/${RUN_NAME}"
CREDENTIALS_FILE="${LAB_DIR}/.runtime/credentials.env"
JUICE_SHOP_DIR="${LAB_DIR}/.runtime/juice-shop"

if [[ -f "${CREDENTIALS_FILE}" ]]; then
    set -a
    source "${CREDENTIALS_FILE}"
    set +a
fi

: "${DD_API_KEY:?Set DD_API_KEY or run scripts/bootstrap.sh}"
DD_URL="${DD_URL:-http://127.0.0.1:8080}"

if [[ ! -d "${REPORT_DIR}" ]]; then
    echo "Report directory does not exist: ${REPORT_DIR}" >&2
    exit 1
fi

commit_hash="$(git -C "${JUICE_SHOP_DIR}" rev-parse HEAD)"
branch_tag="$(git -C "${JUICE_SHOP_DIR}" describe --tags --always)"
build_id="${RUN_NAME}-$(date -u +%Y%m%dT%H%M%SZ)"

import_report() {
    local file_name="$1"
    local scan_type="$2"
    local test_title="$3"
    local report_path="${REPORT_DIR}/${file_name}"
    local response_path="${REPORT_DIR}/${file_name}.import-response.json"
    local http_status

    if [[ ! -s "${report_path}" ]]; then
        echo "Missing or empty report: ${report_path}" >&2
        exit 1
    fi

    echo "Importing ${file_name} into ${test_title}"
    http_status="$(curl -sS \
        --output "${response_path}" \
        --write-out '%{http_code}' \
        --request POST "${DD_URL}/api/v2/reimport-scan/" \
        --header "Authorization: Token ${DD_API_KEY}" \
        --form "scan_type=${scan_type}" \
        --form "file=@${report_path}" \
        --form "product_type_name=Training" \
        --form "product_name=OWASP Juice Shop" \
        --form "engagement_name=Mini AppSec ASOC" \
        --form "test_title=${test_title}" \
        --form "auto_create_context=true" \
        --form "deduplication_on_engagement=true" \
        --form "deduplication_execution_mode=sync" \
        --form "close_old_findings=true" \
        --form "minimum_severity=Info" \
        --form "branch_tag=${branch_tag}" \
        --form "commit_hash=${commit_hash}" \
        --form "build_id=${build_id}")"

    if [[ "${http_status}" != "201" ]]; then
        cat "${response_path}" >&2
        echo "Import failed with HTTP ${http_status}: ${file_name}" >&2
        exit 1
    fi
}

import_report semgrep.json "Semgrep JSON Report" "Semgrep"
import_report zap.xml "ZAP Scan" "OWASP ZAP"
import_report trivy-fs.json "Trivy Scan" "Trivy Filesystem"
import_report trivy-image.json "Trivy Scan" "Trivy Image"
import_report gitleaks.json "Gitleaks Scan" "Gitleaks"

echo "All reports imported from ${REPORT_DIR}"
