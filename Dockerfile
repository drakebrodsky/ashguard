FROM python:3.12-slim

LABEL org.opencontainers.image.title="ashguard" \
      org.opencontainers.image.description="Zero-API-cost offline static security auditor & NIST AI RMF governance card generator" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir .

WORKDIR /workspace

ENTRYPOINT ["ashguard"]
CMD ["scan", "."]
