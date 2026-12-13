# Context-nya root repo, karena image ini juga menyajikan source agent untuk installer node:
#   docker build -f server/Dockerfile .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/server
COPY server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent /srv/agent
COPY deploy/node /srv/deploy/node
COPY server/app ./app
RUN useradd -r -u 10001 cp && mkdir -p /srv/data && chown cp /srv/data
USER cp
ENV CP_DATABASE_URL=sqlite:////srv/data/control-plane.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
