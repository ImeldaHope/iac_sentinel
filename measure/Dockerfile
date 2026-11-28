# Measurement environment: iac-sentinel plus Checkov as the reference scanner.
FROM python:3.13-slim
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Checkov ships its own fork of the hcl2 module, so it gets a separate virtualenv.
RUN python -m venv /opt/checkov && /opt/checkov/bin/pip install --no-cache-dir checkov \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 measure
USER measure
WORKDIR /data
