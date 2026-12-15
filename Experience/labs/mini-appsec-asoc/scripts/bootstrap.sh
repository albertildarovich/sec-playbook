#!/usr/bin/env bash
set -Eeuo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${LAB_DIR}/.runtime"
DEFECTDOJO_DIR="${RUNTIME_DIR}/defectdojo"
JUICE_SHOP_DIR="${RUNTIME_DIR}/juice-shop"
ENV_FILE="${RUNTIME_DIR}/defectdojo.env"
CREDENTIALS_FILE="${RUNTIME_DIR}/credentials.env"

source "${LAB_DIR}/scripts/versions.sh"

for command in docker git curl python3; do
    command -v "${command}" >/dev/null || {
        echo "Required command is missing: ${command}" >&2
        exit 1
    }
done

docker info >/dev/null
docker compose version >/dev/null
mkdir -p "${RUNTIME_DIR}"
chmod 700 "${RUNTIME_DIR}"

if [[ ! -d "${DEFECTDOJO_DIR}/.git" ]]; then
    git clone --depth 1 --branch "${DEFECTDOJO_VERSION}" \
        https://github.com/DefectDojo/django-DefectDojo.git "${DEFECTDOJO_DIR}"
fi

if [[ ! -d "${JUICE_SHOP_DIR}/.git" ]]; then
    git clone --depth 1 --branch "${JUICE_SHOP_VERSION}" \
        https://github.com/juice-shop/juice-shop.git "${JUICE_SHOP_DIR}"
fi

if [[ ! -f "${ENV_FILE}" ]]; then
    umask 077
    {
        echo "DD_IMAGE_REGISTRY=docker.io"
        echo "DJANGO_VERSION=${DEFECTDOJO_VERSION}"
        echo "NGINX_VERSION=${DEFECTDOJO_VERSION}"
        echo "DD_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
        echo "DD_CREDENTIAL_AES_256_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
    } >"${ENV_FILE}"
fi
chmod 600 "${ENV_FILE}"

dd_compose() {
    docker compose \
        --project-name mini-appsec-asoc-dojo \
        --env-file "${ENV_FILE}" \
        --file "${DEFECTDOJO_DIR}/docker-compose.yml" \
        --file "${LAB_DIR}/defectdojo-compose.override.yaml" \
        "$@"
}

(
    cd "${DEFECTDOJO_DIR}"
    ./docker/setEnv.sh release
)

dd_compose up --detach
docker compose --file "${LAB_DIR}/compose.yaml" up --detach

for attempt in $(seq 1 90); do
    if curl -fsS --max-time 5 http://127.0.0.1:8080/login >/dev/null \
        && curl -fsS --max-time 5 http://127.0.0.1:3000/ >/dev/null; then
        break
    fi
    if [[ "${attempt}" == "90" ]]; then
        dd_compose ps
        echo "Services did not become ready" >&2
        exit 1
    fi
    sleep 5
done

if [[ ! -f "${CREDENTIALS_FILE}" ]]; then
    umask 077
    ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
    dd_compose exec -T uwsgi ./manage.py shell -c \
        "from django.contrib.auth.models import User; u = User.objects.get(username='admin'); u.set_password('${ADMIN_PASSWORD}'); u.save()"
    API_TOKEN="$(dd_compose exec -T uwsgi ./manage.py shell -c \
        "from django.contrib.auth.models import User; from rest_framework.authtoken.models import Token; t, _ = Token.objects.get_or_create(user=User.objects.get(username='admin')); print(t.key)" \
        | tail -n 1 | tr -d '\r')"
    {
        echo "DD_URL=http://127.0.0.1:8080"
        echo "DD_ADMIN_USER=admin"
        echo "DD_ADMIN_PASSWORD=${ADMIN_PASSWORD}"
        echo "DD_API_KEY=${API_TOKEN}"
    } >"${CREDENTIALS_FILE}"
fi
chmod 600 "${CREDENTIALS_FILE}"

curl -fsS --max-time 10 http://127.0.0.1:8080/api/v2/test_types/ \
    -H "Authorization: Token $(grep '^DD_API_KEY=' "${CREDENTIALS_FILE}" | cut -d= -f2-)" \
    -o /dev/null

echo "DefectDojo: http://127.0.0.1:8080"
echo "Juice Shop: http://127.0.0.1:3000"
echo "Local credentials: ${CREDENTIALS_FILE}"
