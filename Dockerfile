FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements-api.txt .
RUN pip install --no-cache-dir -r requirements-api.txt
COPY backend ./backend
COPY frontend ./frontend
COPY fraud_detection ./fraud_detection
COPY rag ./rag
COPY compliance ./compliance
COPY ml ./ml
COPY streaming ./streaming
COPY configs/hybrid_risk_config_v2.json ./configs/hybrid_risk_config_v2.json
RUN useradd --create-home --uid 10001 guard \
    && mkdir -p /app/instance \
    && chown -R guard:guard /app/instance
USER guard
EXPOSE 8000
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
