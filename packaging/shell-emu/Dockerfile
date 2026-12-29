# Keycard Shell's own firmware built for this computer, for make
# shell-sim: its Bitcoin, UR and menu code as it is, at a pinned commit
# (version 1.5.4), over the stand-ins for its hardware that its own host
# tests use, driven by shell.c. The result is one static program.
FROM debian:bookworm-slim
RUN apt-get update -q && apt-get install -qy --no-install-recommends \
      ca-certificates gcc git libc6-dev >/dev/null
ARG SHELL_COMMIT=b7c6f25a932cc7b8826b92ed12d4f03e12ffc8a9
RUN git init -q /fw && cd /fw \
 && git fetch -q --depth 1 https://github.com/keycard-tech/keycard-shell "$SHELL_COMMIT" \
 && git checkout -q FETCH_HEAD && [ "$(git rev-parse HEAD)" = "$SHELL_COMMIT" ]
COPY build.sh shell.c /emu/
RUN sh -eu /emu/build.sh
