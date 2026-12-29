#!/bin/sh
# Runs inside the build container (see make fuzz): writes the seed
# corpus, then runs each fuzz target for FUZZ_SECONDS. Fails if a target
# found a crash (its input is in fuzz/artifacts/<target>/).
set -eu
cd "$(dirname "$0")"
export CARGO_TARGET_DIR=/target/fuzz
nightly=${FUZZ_NIGHTLY:?the build image sets it}
seconds=${FUZZ_SECONDS:-60}
cargo +"$nightly" run -q --release --bin seed_corpus
targets=${FUZZ_TARGET:-$(cargo +"$nightly" fuzz list | grep -v '^seed_corpus$')}
failed=
for t in $targets; do
  echo "== fuzz $t (${seconds}s)"
  mkdir -p "corpus/$t"
  cargo +"$nightly" fuzz run "$t" "corpus/$t" -- \
    -max_total_time="$seconds" -rss_limit_mb=4096 -timeout=20 -print_final_stats=1 \
    >"/tmp/fuzz-$t.log" 2>&1 || true
  grep -E '^Done|stat::number_of_executed_units|stat::peak_rss|ERROR|SUMMARY|panicked at|Test unit written' "/tmp/fuzz-$t.log" || tail -20 "/tmp/fuzz-$t.log"
  if [ -n "$(ls "artifacts/$t" 2>/dev/null)" ]; then
    echo "!! $t: crash inputs in fuzz/artifacts/$t"
    # The whole report: the log is gone with the container.
    grep -avE '(NEW|REDUCE|pulse) ' "/tmp/fuzz-$t.log" | tail -100
    failed="$failed $t"
  fi
done
[ -z "$failed" ] || { echo "crashes in:$failed"; exit 1; }
