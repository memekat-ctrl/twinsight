# TwinSight backend — FastAPI + pybatfish. Python 3.14 (the version the project is developed on).
FROM python:3.14.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Dependencies first so code changes do not re-install them
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

# Application code (tests, tools and local data are excluded by .dockerignore)
COPY app ./app

# Data lives on the volume mounted at /data (see docker-compose.yml)
RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
