FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py quiz_core.py ./
COPY data ./data
COPY assets ./assets
COPY static ./static
COPY templates ./templates

EXPOSE 8601

# Render/Koyeb/Railway inject $PORT; 8601 for local docker run.
CMD ["sh", "-c", "uvicorn server:app --host 0.0.0.0 --port ${PORT:-8601} --workers 1 --proxy-headers --forwarded-allow-ips=*"]
