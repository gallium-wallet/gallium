# Coldcard's own firmware as Coinkite's simulator runs it on a computer
# (Mk5 or Q), without its window, for make coldcard-sim: at a pinned
# commit, its submodules at the commits it names. Built and run as it is.
FROM debian:bookworm-slim
RUN apt-get update -q && apt-get install -qy --no-install-recommends \
      autoconf automake build-essential ca-certificates git libffi-dev libtool \
      pkg-config python-is-python3 python3 >/dev/null
ARG COLDCARD_COMMIT=8ba875bd8c253572133be3b560c5309b1b1dcafc
COPY build.sh run.sh /emu/
RUN sh -eu /emu/build.sh "$COLDCARD_COMMIT"
ENTRYPOINT ["sh", "/emu/run.sh"]
