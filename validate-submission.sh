#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

TOTAL_CHECKS=4
PASSED_CHECKS=0
BLOCKERS=()

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT_DIR}"

log_info() {
  printf "${BLUE}%s${NC}\n" "$1"
}

log_pass() {
  printf "${GREEN}PASS${NC} %s\n" "$1"
}

log_fail() {
  printf "${RED}FAIL${NC} %s\n" "$1"
}

log_warn() {
  printf "${YELLOW}WARN${NC} %s\n" "$1"
}

add_blocker() {
  BLOCKERS+=("$1")
}

begin_check() {
  printf "\n${BOLD}%s${NC}\n" "$1"
}

finish_check() {
  PASSED_CHECKS=$((PASSED_CHECKS + 1))
}

cleanup() {
  [[ -n "${SMOKE_STDOUT_FILE:-}" && -f "${SMOKE_STDOUT_FILE}" ]] && rm -f "${SMOKE_STDOUT_FILE}"
  [[ -n "${SMOKE_STDERR_FILE:-}" && -f "${SMOKE_STDERR_FILE}" ]] && rm -f "${SMOKE_STDERR_FILE}"
  [[ -n "${DOCKER_LOG_FILE:-}" && -f "${DOCKER_LOG_FILE}" ]] && rm -f "${DOCKER_LOG_FILE}"
}
trap cleanup EXIT

if [[ -f ".env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source ".env"
  set +a
fi

PING_URL="${PING_URL:-${ENV_URL:-http://127.0.0.1:7860}}"
PING_URL="${PING_URL%/}"

begin_check "1. Connection Check"
HTTP_CODE="$(curl -sS -o /tmp/secretsaudit_reset_response.json -w '%{http_code}' \
  -X POST "${PING_URL}/reset" \
  -H 'Content-Type: application/json' \
  -d '{"task_id":1}' || true)"
if [[ "${HTTP_CODE}" != "200" ]]; then
  log_fail "/reset heartbeat failed at ${PING_URL}/reset (HTTP ${HTTP_CODE})."
  add_blocker "FastAPI heartbeat failed: expected HTTP 200 from ${PING_URL}/reset, got ${HTTP_CODE}."
else
  log_pass "/reset returned HTTP 200."
  finish_check
fi
rm -f /tmp/secretsaudit_reset_response.json

begin_check "2. Docker Portability"
PATH_LEAKS="$(rg -n '/home/[A-Za-z0-9_.-]+/|/Users/[A-Za-z0-9_.-]+/|C:\\Users\\' . \
  --glob '!runtime/**' \
  --glob '!.git/**' \
  --glob '!__pycache__/**' \
  --glob '!*.pyc' || true)"
if [[ -n "${PATH_LEAKS}" ]]; then
  log_fail "Absolute host paths were found in the repository."
  printf '%s\n' "${PATH_LEAKS}"
  add_blocker "Repository contains absolute host path references."
else
  DOCKER_LOG_FILE="$(mktemp)"
  if timeout 600s docker build -t secretsauditenv-preflight . >"${DOCKER_LOG_FILE}" 2>&1; then
    if grep -Eq '/home/[A-Za-z0-9_.-]+/|/Users/[A-Za-z0-9_.-]+/|C:\\Users\\' "${DOCKER_LOG_FILE}"; then
      log_fail "Docker build output leaked an absolute host path."
      add_blocker "Docker build output leaked an absolute host path."
    else
      log_pass "Docker build completed within 10 minutes and stayed self-contained."
      finish_check
    fi
  else
    log_fail "Docker build failed. See log excerpt below:"
    tail -n 60 "${DOCKER_LOG_FILE}" || true
    add_blocker "Docker build failed or exceeded the 10-minute timeout."
  fi
fi

begin_check "3. Spec Compliance"
SPEC_OK=1
if [[ ! -f "spec.md" ]]; then
  log_fail "spec.md is missing."
  add_blocker "spec.md is missing."
  SPEC_OK=0
fi

if [[ ! -d "tasks" ]]; then
  log_fail "tasks/ directory is missing."
  add_blocker "tasks/ directory is missing."
  SPEC_OK=0
else
  for task_id in $(seq 1 13); do
    task_dir_name="task_$(printf '%02d' "${task_id}")"
    task_match="$(find "tasks" -mindepth 2 -maxdepth 2 -type d -name "${task_dir_name}" -print -quit)"
    if [[ -z "${task_match}" ]]; then
      log_fail "Missing task directory for ${task_dir_name}."
      add_blocker "tasks/ is missing ${task_dir_name}."
      SPEC_OK=0
    fi
  done
fi

if command -v openenv >/dev/null 2>&1; then
  if openenv validate; then
    log_pass "openenv validate passed."
  else
    log_fail "openenv validate failed."
    add_blocker "openenv validate failed."
    SPEC_OK=0
  fi
else
  log_warn "openenv is not installed; skipped openenv validate."
fi

if [[ "${SPEC_OK}" -eq 1 ]]; then
  log_pass "spec.md and all 13 task directories are present."
  finish_check
fi

begin_check "4. Reward Integrity Check"
missing_env=0
for key in API_BASE_URL HF_TOKEN MODEL_NAME ENV_URL; do
  if [[ -z "${!key:-}" ]]; then
    log_fail "${key} is not set."
    add_blocker "${key} must be set for the smoke test."
    missing_env=1
  fi
done

if [[ "${missing_env}" -eq 0 ]]; then
  SMOKE_STDOUT_FILE="$(mktemp)"
  SMOKE_STDERR_FILE="$(mktemp)"

  if timeout 180s env TASK_ID="task_1" python3 - <<'PY' \
    >"${SMOKE_STDOUT_FILE}" 2>"${SMOKE_STDERR_FILE}"; then
import inference

inference.MAX_STEPS = 2
inference.call_model = lambda client, model_name, prompt: "true"
inference.main()
PY
    if ! grep -q '^\[START\]' "${SMOKE_STDOUT_FILE}"; then
      log_fail "Smoke test stdout is missing a [START] line."
      add_blocker "Smoke test missing [START] log."
    elif ! grep -q '^\[END\]' "${SMOKE_STDOUT_FILE}"; then
      log_fail "Smoke test stdout is missing an [END] line."
      add_blocker "Smoke test missing [END] log."
    elif ! grep -q '^\[STEP\]' "${SMOKE_STDOUT_FILE}"; then
      log_fail "Smoke test stdout is missing a [STEP] line."
      add_blocker "Smoke test missing [STEP] log."
    elif ! grep -Eq '^\[STEP\] step=[0-9]+ action=.+ reward=[0-9]+(\.[0-9]+)? done=(true|false) error=.+' "${SMOKE_STDOUT_FILE}"; then
      log_fail "Smoke test [STEP] line does not follow the expected key=value format."
      grep '^\[STEP\]' "${SMOKE_STDOUT_FILE}" || true
      add_blocker "Smoke test [STEP] line format is invalid."
    elif grep -Ev '^\[(START|STEP|END)\]' "${SMOKE_STDOUT_FILE}" | grep -Ev '^[[:space:]]*$|^step=' | grep -q .; then
      log_fail "Smoke test stdout contains raw prose."
      printf '%s\n' "Unexpected stdout:"
      grep -Ev '^\[(START|STEP|END)\]' "${SMOKE_STDOUT_FILE}" | grep -Ev '^[[:space:]]*$|^step=' || true
      add_blocker "Smoke test stdout contains raw prose."
    elif grep '^\[STEP\]' "${SMOKE_STDOUT_FILE}" | grep -q 'reward=1\.0'; then
      log_pass "Smoke test reached reward=1.0 early and preserved the required log format."
      finish_check
    elif grep -Ev '^\[(START|STEP|END)\]' "${SMOKE_STDOUT_FILE}" | grep -q '[^[:space:]]'; then
      log_fail "Smoke test stdout contains unexpected non-bracketed output."
      add_blocker "Smoke test stdout contains unexpected non-bracketed output."
    else
      log_pass "Smoke test emitted valid [START]/[STEP]/[END] logs with at least one [STEP] line."
      finish_check
    fi
  else
    log_fail "Smoke test failed. stderr excerpt:"
    tail -n 60 "${SMOKE_STDERR_FILE}" || true
    add_blocker "Smoke test failed while running inference.py for 2 steps."
  fi
fi

printf "\n${BOLD}Summary${NC}\n"
if [[ "${#BLOCKERS[@]}" -eq 0 ]]; then
  printf "${GREEN}%d/%d Checks Passed - Ready for Submission${NC}\n" "${PASSED_CHECKS}" "${TOTAL_CHECKS}"
  exit 0
fi

printf "${RED}%d/%d Checks Passed - Submission Blocked${NC}\n" "${PASSED_CHECKS}" "${TOTAL_CHECKS}"
for blocker in "${BLOCKERS[@]}"; do
  printf "${RED}- %s${NC}\n" "${blocker}"
done
exit 1




