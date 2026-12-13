FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY cp_agent ./cp_agent
VOLUME ["/var/lib/cp-agent"]
CMD ["python", "-m", "cp_agent"]
