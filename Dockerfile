FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY bit2.py ./
COPY bit2/ ./bit2/

USER nobody

ENTRYPOINT ["python3", "/app/bit2.py"]
CMD ["--help"]
