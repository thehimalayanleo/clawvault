FROM nvcr.io/nvidia/base/ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    curl \
    ca-certificates \
  && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash sandbox \
  && mkdir -p /sandbox/vault-ro /sandbox/dropzone /sandbox/engine /sandbox/out

COPY mock-inbox/ /sandbox/vault-ro/
COPY engine/triage.py /sandbox/engine/triage.py

# Intentionally keep /sandbox/vault-ro writable by POSIX DAC (u+w owned by sandbox)
# so that Permission denied on writes proves Linux Landlock LSM enforcement from
# openshell/clawvault-policy.yaml (not standard chmod a-w file modes).
RUN chown -R sandbox:sandbox /sandbox \
  && chmod -R u+rwX /sandbox/vault-ro /sandbox/dropzone /sandbox/out \
  && chmod -R u+rX /sandbox/engine

WORKDIR /sandbox
USER sandbox
