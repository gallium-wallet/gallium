# Run by hand when dependencies change, in the build container:
#   sh packaging/build/in-docker.sh third-party.sh
# Writes THIRD-PARTY.md, the open source projects built into the released
# programs, and adds the texts missing in licenses/ (a file already there is
# left as it is). Lists only, checks nothing.
t=$(mktemp -d)
# tree <system> <target> <crates…>
tree() {
  system=$1 target=$2; shift 2
  CARGO_TERM_COLOR=never cargo tree --locked --target $target -e normal,no-proc-macro --prefix depth \
    --format '{p}|{l}|{r}' "$@" > "$t/$target"
  trees="${trees:-} $system=$t/$target"
}
tree macOS aarch64-apple-darwin -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth
tree Linux x86_64-unknown-linux-gnu -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth
tree Linux aarch64-unknown-linux-gnu -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth
tree Windows x86_64-pc-windows-gnu -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth
tree Windows aarch64-pc-windows-gnullvm -p gallium-launcher -p gallium-gui -p gallium-signer -p gallium-bluetooth
cargo metadata --locked --format-version 1 > "$t/metadata"
python3 packaging/build/third-party.py "$t/metadata" $trees > "$t/out"
cat "$t/out" > THIRD-PARTY.md
echo "wrote THIRD-PARTY.md"
