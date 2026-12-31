# Bitcoin Core for `make backup-check`, on the base of the build image (so
# what was built there runs here), pinned by version and checksum (from
# bitcoincore.org's SHA256SUMS). It only ever runs on regtest and without a
# network: no chain is downloaded.
FROM ghcr.io/rust-cross/cargo-zigbuild@sha256:ea4ead607c097ff56803a672b2c6516ae231fa104fe75002b21c44865e4756b5
ARG VERSION=32.1
RUN set -eu; \
    case "$(uname -m)" in \
      aarch64) sum=7ed37c7373eb6aa3e3f72842596a1afeba1b223717033cade9842b25773e1922 ;; \
      x86_64) sum=61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963 ;; \
      *) echo "no Bitcoin Core for $(uname -m)" >&2; exit 1 ;; \
    esac; \
    f="bitcoin-$VERSION-$(uname -m)-linux-gnu.tar.gz"; \
    curl -fsSLo "/tmp/$f" "https://bitcoincore.org/bin/bitcoin-core-$VERSION/$f"; \
    echo "$sum  /tmp/$f" | sha256sum -c -; \
    tar -xzf "/tmp/$f" -C /usr/local/bin --strip-components=2 \
      "bitcoin-$VERSION/bin/bitcoind" "bitcoin-$VERSION/bin/bitcoin-cli"; \
    rm "/tmp/$f"
