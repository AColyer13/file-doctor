FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8847 \
    PATH="/opt/venv/bin:$PATH"

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 \
      python3-pip \
      python3-venv \
      python3-dev \
      gcc \
      ca-certificates \
      yara \
      libyara-dev \
      clamav \
      clamav-daemon \
      clamdscan \
    && rm -rf /var/lib/apt/lists/* \
    && freshclam || true \
    && chmod -R a+rX /var/lib/clamav

RUN python3 -m venv /opt/venv

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY filedoctor ./filedoctor
COPY config ./config
COPY third_party ./third_party

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin filedoctor \
    && chmod -R a+rX /opt/venv /app

COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh

EXPOSE 8847
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD python3 -m filedoctor health

ENTRYPOINT ["/entrypoint.sh"]
CMD ["serve", "--host", "0.0.0.0"]
