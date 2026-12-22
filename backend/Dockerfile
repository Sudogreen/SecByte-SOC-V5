FROM python:3.12-slim
WORKDIR /srv
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt asyncpg==0.32.0
COPY backend/app backend/app
COPY frontend/out frontend/out
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["uvicorn","app.main:app","--app-dir","backend","--host","0.0.0.0","--port","3100","--no-proxy-headers"]
