# All-in-one reproducible SecAudit container image.
#
# Packages the pinned Python runtime, OpenJDK 21, and the SHA-256-verified
# analyzer toolchain (apktool, jadx, dependency-check, zap) fetched via
# scripts/fetch_tools.py so operators and CI runners can execute static scans
# without manual host setup.
#
# Build:
#   docker build -t secaudit:local .
#
# Build with strict pip hash verification (requires a CPython 3.13 Linux x86_64
# base matching requirements-hashes.txt, pinned by index digest):
#   docker build \
#     --build-arg BASE_IMAGE=python:3.13-slim \
#     --build-arg BASE_IMAGE_DIGEST=sha256:<index-digest> \
#     --build-arg PIP_REQUIRE_HASHES=1 \
#     -t secaudit:local .
#
# Run:
#   docker run --rm \
#     -v "$PWD/apks:/data/apks:ro" \
#     -v "$PWD/work:/data/work" \
#     -v "$PWD/reports:/data/reports" \
#     secaudit:local preflight
#
# The base image is digest-pinned so every rebuild starts from byte-exact
# layers. Bump BASE_IMAGE and BASE_IMAGE_DIGEST together (resolve with
# `docker buildx imagetools inspect <tag>`). An override that changes the tag
# without the digest fails the build rather than pulling a floating base.
ARG BASE_IMAGE=python:3.12-slim
ARG BASE_IMAGE_DIGEST=sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# ---------------------------------------------------------------------------
# Stage 1: Build the pinned Python virtual environment
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE}@${BASE_IMAGE_DIGEST} AS python-builder

ARG PIP_REQUIRE_HASHES=0

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt constraints.txt requirements-hashes.txt /tmp/

RUN python -m venv /app/.venv \
    && if [ "${PIP_REQUIRE_HASHES}" = "1" ]; then \
        /app/.venv/bin/pip install --no-cache-dir --require-hashes \
            -r /tmp/requirements-hashes.txt; \
    else \
        /app/.venv/bin/pip install --no-cache-dir \
            -r /tmp/requirements.txt -c /tmp/constraints.txt; \
    fi \
    && rm -f /tmp/requirements.txt /tmp/constraints.txt /tmp/requirements-hashes.txt

# ---------------------------------------------------------------------------
# Stage 2: Fetch and SHA-256-verify the pinned CLI toolchain
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE}@${BASE_IMAGE_DIGEST} AS toolchain-builder

COPY scripts/fetch_tools.py /src/scripts/fetch_tools.py
COPY audit/toolchain.json /src/audit/toolchain.json

# Pass SECAUDIT_TOOLCHAIN_TOKEN via a BuildKit secret mount when the release
# asset lives in a private repository so credentials never enter image layers.
RUN --mount=type=secret,id=toolchain_token,required=false \
    mkdir -p /out \
    && if [ -f /run/secrets/toolchain_token ]; then \
        SECAUDIT_TOOLCHAIN_TOKEN="$(cat /run/secrets/toolchain_token)" \
            python /src/scripts/fetch_tools.py \
                --manifest /src/audit/toolchain.json --dest /out; \
    else \
        python /src/scripts/fetch_tools.py \
            --manifest /src/audit/toolchain.json --dest /out; \
    fi

# ---------------------------------------------------------------------------
# Stage 3: Minimal non-root runtime image
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE}@${BASE_IMAGE_DIGEST} AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sfn "$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")" \
        /usr/lib/jvm/secaudit-java21

RUN groupadd --gid 1000 secaudit \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/sh secaudit \
    && mkdir -p /app /data/apks /data/work /data/reports \
    && chown secaudit:secaudit /data /data/apks /data/work /data/reports

COPY --from=python-builder /app/.venv /app/.venv
COPY --from=toolchain-builder /out/tools /app/tools
COPY sec-audit /app/sec-audit
COPY pyproject.toml /app/pyproject.toml
COPY audit /app/audit

RUN chmod 0755 /app/sec-audit \
    && ln -sfn /data/apks /app/apks \
    && chown -R root:root /app

ENV JAVA_HOME="/usr/lib/jvm/secaudit-java21" \
    PATH="/app/.venv/bin:/usr/lib/jvm/secaudit-java21/bin:${PATH}" \
    HOME="/home/secaudit" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SECAUDIT_WORK_DIR="/data/work" \
    SECAUDIT_REPORTS_DIR="/data/reports"

VOLUME ["/data/apks", "/data/work", "/data/reports"]
USER secaudit
WORKDIR /app

ENTRYPOINT ["/app/.venv/bin/python", "/app/audit/audit.py"]
CMD ["preflight"]
