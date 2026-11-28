FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN useradd --create-home --uid 10001 gpai
WORKDIR /app

COPY pyproject.toml LICENSE README.md Makefile ./
COPY src ./src
COPY factory ./factory
COPY docs ./docs
COPY site ./site
COPY artifacts ./artifacts

RUN pip install --no-cache-dir --no-deps . && chown -R gpai:gpai /app

USER gpai
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"

CMD ["gpai", "serve", "--host", "0.0.0.0", "--port", "8080"]
