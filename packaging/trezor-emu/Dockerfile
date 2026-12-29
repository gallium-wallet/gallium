# Runs Trezor's emulators (x86-64 Linux builds, see make trezor-sim)
# and, for the Safe 7, Tropic Square's model of its secure element.
FROM --platform=linux/amd64 debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      libsdl3-0 libsdl3-image0 libjpeg62-turbo \
      libsdl2-2.0-0 libsdl2-image-2.0-0 python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
COPY tvl-2.5-py3-none-any.whl /tmp/
RUN python3 -m venv /tvl && /tvl/bin/pip install --no-cache-dir /tmp/tvl-2.5-py3-none-any.whl \
    && rm /tmp/tvl-2.5-py3-none-any.whl
COPY run.sh /run.sh
ENTRYPOINT ["/bin/sh", "/run.sh"]
