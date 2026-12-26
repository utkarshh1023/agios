FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml .
COPY aegis aegis
RUN pip install --no-cache-dir . && useradd --system --uid 10001 aegis
USER aegis
# Detection worker. The analyst uses the same image with: uvicorn aegis.analyst:app --host 0.0.0.0 --port 8000
CMD ["python", "-m", "aegis.worker"]
