# Governed Physical AI Platform — Zero-GPU Live Sandbox Container (v5.0.0)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc make libc6-dev curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml Makefile README.md LICENSE ./
COPY src ./src
COPY native ./native
COPY site ./site
COPY artifacts ./artifacts

# Compile C99 real-time safety kernel (Rust optional; Python fallback always available)
RUN make -C native/gpai_rt_core && pip install --no-cache-dir -e .

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

CMD ["gpai", "sandbox", "--host", "0.0.0.0", "--port", "8080"]
