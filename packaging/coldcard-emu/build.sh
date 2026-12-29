# In the simulator's image: fetches the firmware and builds its simulator
# as unix/README.md there says, but for the window's parts.
#
#     build.sh COMMIT
# Newer compilers warn of more than it was written with.
cc=-Wno-error
git init -q /fw && cd /fw
git fetch -q --depth 1 https://github.com/Coldcard/firmware "$1"
git checkout -q FETCH_HEAD
[ "$(git rev-parse HEAD)" = "$1" ]
git submodule -q update --init --depth 1 external/micropython external/ckcc-protocol \
  external/mpy-qr external/libngu
(cd external/micropython && git submodule -q update --init --depth 1 lib/berkeley-db-1.xx)
(cd external/libngu && git submodule -q update --init --depth 1)
(cd external/libngu/libs/cifra && git submodule -q update --init || true)
make -s -C external/micropython/mpy-cross CFLAGS_EXTRA="$cc" >/dev/null
cd unix
ln -s ../external/micropython/ports/unix l-port
ln -s ../external/micropython l-mpy
ln -s ../external/micropython/ports/unix/coldcard-mpy coldcard-mpy
(cd ../external/libngu && make -s min-one-time >/dev/null)
make -s CFLAGS_EXTRA="$cc" >/dev/null
