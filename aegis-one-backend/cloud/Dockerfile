FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml .
COPY aegis_cloud aegis_cloud
RUN pip install --no-cache-dir . && useradd --system --uid 10001 cloud
USER cloud
CMD ["python", "-m", "aegis_cloud.worker"]
