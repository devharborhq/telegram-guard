# Telegram Guard in a container. See "Run with Docker" in README.md.
#   docker compose up -d
# The config is mounted read-only at /app/config.json; everything the bot writes
# (guard.db, events.jsonl, heartbeat.json, guard.log) goes to the /app/data volume.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    GUARD_DATA_DIR=/app/data

# Color emoji font for the picture check, DejaVu for the digest image, time zones for TZ=...
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-noto-color-emoji fonts-dejavu-core tzdata \
    && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user (uid 10001)
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin guard

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY guard.py release_digest.py ardupilot_params.py ./
# Seed examples for the learning filter (only read on the first run, when guard.db has no samples)
COPY samples/ samples/
RUN mkdir -p /app/data && chown guard:guard /app/data

USER guard
VOLUME ["/app/data"]
CMD ["python", "guard.py"]
