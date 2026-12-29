# Keycard's own card applet in a Java Card simulator, for make
# keycard-sim: three released versions at pinned commits, in jCardSim as
# its makers patched it for their own tests, behind a Unix socket
# (Bridge.java).
FROM eclipse-temurin:17-jdk@sha256:1d0ac6d98a063ae0e3971141faa815077dbf7a76aff7759fd1123d7256307ca9
RUN apt-get update -q && apt-get install -qy --no-install-recommends git >/dev/null
ARG JCARDSIM_COMMIT=e1e351a5adebf203e36eec57d608ebaa6a9c55fb
COPY build.sh Bridge.java BigNumberMath.java /emu/
RUN sh -eu /emu/build.sh "$JCARDSIM_COMMIT"
# -noverify: the simulator changes the applet's classes as it loads them.
ENTRYPOINT ["sh", "-c", "exec java -noverify -cp /emu/$0:/emu/jcardsim.jar im.status.keycard.Bridge \"$1\" 2>&1"]
