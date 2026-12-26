FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml .
COPY aegis_scanner aegis_scanner
RUN pip install --no-cache-dir . && useradd --system --uid 10001 scanner
USER scanner
CMD ["python", "-m", "aegis_scanner.worker"]
