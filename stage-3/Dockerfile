FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    EXPOSURE_DB=/var/lib/exposure/state.sqlite3

WORKDIR /app
COPY validation.py versions.py dependencies.py planner.py fleet.py journal.py service.py ./
COPY dashboard/ ./dashboard/
RUN mkdir -p /var/lib/exposure && chown 65532:65532 /var/lib/exposure
USER 65532:65532

EXPOSE 8080
CMD ["python", "service.py"]
