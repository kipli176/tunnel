FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.34.0 asyncpg==0.30.0
WORKDIR /app
COPY . .
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--ssl-certfile", "/certs/server.pem", "--ssl-keyfile", "/certs/server.key"]
