# Runs Coinkite's card emulator (emulator/ecard.py of coinkite-tap-proto,
# pinned by commit and checksum) for make cktap-sim. It listens on a Unix
# socket in /sock, a volume the build container shares.
FROM python:3.12-slim-bookworm
RUN pip install --no-cache-dir cbor2==5.4.6 hexdump==3.3 wallycore==1.4.0 \
      bech32==1.2.0 base58==2.1.1 click==8.1.7 cryptography==44.0.0
ARG ECARD_COMMIT=501445404dcbd998200f3485a973ee5dce046576
ARG ECARD_SHA256=e40ba379b59ccf92be2777e8dab5ccc419008b117abc86958a2a039eb2e6172e
ADD https://raw.githubusercontent.com/coinkite/coinkite-tap-proto/${ECARD_COMMIT}/emulator/ecard.py /ecard.py
RUN echo "${ECARD_SHA256}  /ecard.py" | sha256sum -c --quiet
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "/ecard.py", "--quiet"]
