#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:18080}"
MOCK_JWT="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vX3VzZXJfMSIsInJvbGUiOiJ1c2VyIn0.mockSignaturePayload1234567890"

echo "[ocula-lab] Sending demo traffic to ${BASE_URL} ..."

echo "1/12 GET /api/v1/customers (unauth bulk PII export)"
curl -fsS "${BASE_URL}/api/v1/customers" >/dev/null

echo "2/12 GET /api/v1/profile?mobile=13800138000&token=... (query sensitive leak)"
curl -fsS "${BASE_URL}/api/v1/profile?mobile=13800138000&token=${MOCK_JWT}" >/dev/null

echo "3/12 GET /api/v1/debug/config (AK & password response leak)"
curl -fsS "${BASE_URL}/api/v1/debug/config" >/dev/null

echo "4/12 GET /api/v1/orders/{id} x35 (IDOR traversal burst)"
for i in $(seq 10001 10035); do
  curl -fsS "${BASE_URL}/api/v1/orders/${i}" >/dev/null
done

echo "5/12 GET /api/v1/probe/{n} x28 (404 automated probing burst)"
for n in $(seq 1 28); do
  curl -sS -o /dev/null "${BASE_URL}/api/v1/probe/${n}"
done

echo "6/12 POST /api/v1/auth/login (1 weak password + 16 failed login attempts)"
curl -sS -o /dev/null -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"demo_admin","password":"123456"}' \
  "${BASE_URL}/api/v1/auth/login"
for n in $(seq 1 16); do
  curl -sS -o /dev/null -X POST \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"demo_admin\",\"password\":\"WrongPass!Demo${n}\"}" \
    "${BASE_URL}/api/v1/auth/login"
done

echo "7/12 GET /api/v1/search?q=<script>alert(1)</script> (XSS payload + reflected XSS)"
curl -fsS -G --data-urlencode 'q=<script>alert(1)</script>' "${BASE_URL}/api/v1/search" >/dev/null

echo "8/12 GET /api/v1/items?id=1 UNION SELECT ... (SQLi payload + SQL error leak)"
curl -sS -o /dev/null -G --data-urlencode 'id=1 UNION SELECT 1,2,3' "${BASE_URL}/api/v1/items"

echo "9/12 GET /api/v1/files?path=../../etc/passwd (path traversal)"
curl -sS -o /dev/null -G --data-urlencode 'path=../../etc/passwd' "${BASE_URL}/api/v1/files"

echo "10/12 GET /api/v1/fetch?url=http://169.254.169.254/latest/meta-data/ (SSRF)"
curl -fsS -G --data-urlencode 'url=http://169.254.169.254/latest/meta-data/' "${BASE_URL}/api/v1/fetch" >/dev/null

echo "11/12 GET /.env (sensitive debug path 200)"
curl -fsS "${BASE_URL}/.env" >/dev/null

echo "12/12 GET /api/v1/crash (stack trace leak 500)"
curl -sS -o /dev/null "${BASE_URL}/api/v1/crash"

echo "[ocula-lab] Demo traffic complete."
