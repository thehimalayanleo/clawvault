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

RUN chown -R sandbox:sandbox /sandbox \
  && chmod -R a-w /sandbox/vault-ro /sandbox/engine

WORKDIR /sandbox
USER sandbox
