FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 sentinel
USER sentinel
WORKDIR /work
ENTRYPOINT ["iac-sentinel"]

FROM runtime AS test
USER root
WORKDIR /app
RUN pip install --no-cache-dir ".[dev]"
COPY tests ./tests
COPY examples ./examples
RUN chown -R sentinel /app
USER sentinel
ENTRYPOINT ["pytest"]
CMD ["-q"]
