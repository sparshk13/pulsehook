#!/usr/bin/env bash
set -euo pipefail

echo "Running database migrations..."
alembic upgrade head

WORKER_PID=""
API_PID=""

cleanup() {
    local sig="${1:-SIGTERM}"
    if [[ -n "$API_PID" ]] && kill -0 "$API_PID" 2>/dev/null; then
        kill "-$sig" "$API_PID" 2>/dev/null || true
    fi
    if [[ -n "$WORKER_PID" ]] && kill -0 "$WORKER_PID" 2>/dev/null; then
        kill "-$sig" "$WORKER_PID" 2>/dev/null || true
    fi
}

trap 'cleanup SIGTERM; wait || true; exit 0' SIGTERM SIGINT

echo "Starting PulseHook worker..."
python -m server.worker &
WORKER_PID=$!

echo "Starting PulseHook API on port ${PORT:-8000}..."
uvicorn server.main:app --host 0.0.0.0 --port "${PORT:-8000}" &
API_PID=$!

# Wait for either process to exit; if one dies, shut down the other and fail.
while kill -0 "$WORKER_PID" 2>/dev/null && kill -0 "$API_PID" 2>/dev/null; do
    sleep 1
done

EXIT_CODE=1
if ! kill -0 "$WORKER_PID" 2>/dev/null; then
    wait "$WORKER_PID" || EXIT_CODE=$?
elif ! kill -0 "$API_PID" 2>/dev/null; then
    wait "$API_PID" || EXIT_CODE=$?
fi

echo "A process exited with status $EXIT_CODE; shutting down remaining process..."
cleanup SIGTERM
wait "$WORKER_PID" 2>/dev/null || true
wait "$API_PID" 2>/dev/null || true

if [[ "$EXIT_CODE" -eq 0 ]]; then
    exit 1
fi
exit "$EXIT_CODE"
