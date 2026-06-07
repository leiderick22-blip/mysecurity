FROM python:3.12-slim AS builder

WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY src/ src/

RUN pip install uv && uv sync --frozen --no-dev

FROM python:3.12-slim

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src

ENV PATH="/app/.venv/bin:$PATH"
ENV SECHUNTER_KNOWLEDGE_DIR=/data/knowledge
ENV SECHUNTER_DATA_DIR=/data/findings

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')" || exit 1

ENTRYPOINT ["sechunter-mcp", "--sse"]
