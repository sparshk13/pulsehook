FROM python:3.12-slim AS builder

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md ./
COPY pulsehook ./pulsehook
COPY server ./server

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[server]"


FROM python:3.12-slim AS runtime

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY server ./server
COPY pulsehook ./pulsehook
COPY alembic.ini ./
COPY alembic ./alembic
COPY start.sh ./

RUN chmod +x ./start.sh

EXPOSE 8000

CMD ["./start.sh"]
