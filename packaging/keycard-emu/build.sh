# In the emulator's image: fetches the applet's versions and the
# simulator, and compiles each version with our own classes.
#
#     build.sh JCARDSIM_COMMIT
at() {
  git init -q "$2" && cd "$2"
  git fetch -q --depth 1 "https://github.com/$1" "$3"
  git checkout -q FETCH_HEAD
  [ "$(git rev-parse HEAD)" = "$3" ]
}
(at status-im/jcardsim /src/jcardsim "$1")
cp /src/jcardsim/jcardsim-3.0.5-SNAPSHOT.jar /emu/jcardsim.jar
while read -r version commit; do
  (at keycard-tech/status-keycard "/src/$version" "$commit")
  mkdir "/emu/$version"
  applet=/src/$version/src/main/java/im/status/keycard
  math=
  if [ "${version%%.*}" -ge 4 ]; then
    # It multiplies with a trick the simulator's RSA refuses.
    math=/emu/BigNumberMath.java
    # The simulator has no elliptic curve keys that are forgotten when the
    # card is put away: here they stay.
    sed -i 's/TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT/TYPE_EC_FP_PRIVATE/' "$applet"/*.java
  fi
  # shellcheck disable=SC2086
  javac -nowarn --release 8 -cp /emu/jcardsim.jar -d "/emu/$version" "$applet"/*.java $math
  javac -cp "/emu/$version:/emu/jcardsim.jar" -d "/emu/$version" /emu/Bridge.java
done <<'VERSIONS'
3.1.2 785c6164d4a810e2a89c24ee1bc31cc5c5acbd2d
3.2 731314fb92ab3a8da697bfdd7397950ed39c4da8
4.0.1 37393a2cbe9a54352cc8d69e97fc7ea08a840625
VERSIONS
rm -r /src
