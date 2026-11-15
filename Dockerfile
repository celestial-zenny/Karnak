# Karnak's hosted scanner (`karnak web`). Python plus git, nothing else: the scanner has
# no third-party dependencies. Runs as an unprivileged user; clones go to /tmp and are
# deleted after each scan.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 karnak

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY karnak_scan ./karnak_scan
RUN pip install --no-cache-dir . && rm -rf /app/build

USER karnak
ENV PYTHONUNBUFFERED=1 \
    KARNAK_WORKDIR=/tmp
EXPOSE 8080
CMD ["karnak", "web", "--host", "0.0.0.0", "--port", "8080"]
