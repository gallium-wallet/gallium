# Builds Gallium in Docker; nothing but Docker (and make) is needed on the
# host. The steps live in packaging/build/: *.sh run in the build
# container through in-docker.sh, the rest on the host.
#
#   make                  every platform: macos, linux and windows below
#   make macos            macOS (Apple Silicon): dist/Gallium.app, signed ad
#                         hoc with the hardened runtime (SIGN_IDENTITY and
#                         NOTARY_PROFILE: Developer ID and notarized, see
#                         packaging/build/sign-macos.sh)
#   make macos-dmg        the same, packed into dist/Gallium-<version>.dmg;
#                         for publishing pass both, e.g.
#                         SIGN_IDENTITY="Developer ID Application: … (TEAMID)"
#                         NOTARY_PROFILE=gallium. How to get the certificate
#                         and make the profile: packaging/build/dmg-macos.sh.
#                         With both, everything must be committed. It builds
#                         the version that is checked out and changes nothing
#   make version [V=X.Y.Z]
#                         prints the version, or sets it, also for the website's
#                         new items; commit it, then: make site (README.md),
#                         make release-sums, make tag
#                         Release builds (macos, macos-dmg, linux, windows) have
#                         no demo mode and no Ledger emulator; DEMO=1 adds
#                         them (make macos DEMO=1), never for macos-dmg
#   make demo             make macos DEMO=1, then starts it with --demo
#   make signer           the same, then opens the signer device preview
#   make macos-wall       on a Mac: tries what the app's and the signer's
#                         sandboxes allow and refuse (crates/harden/src/macos.rs)
#   make check            rustfmt check, clippy (deny warnings) and tests
#   make linux            Linux x86_64 + aarch64 (glibc 2.17+): dist/linux-*/gallium-launcher
#   make linux-deb        the same, packed for Debian and Ubuntu: dist/*.deb
#   make linux-rpm        the same, packed for Fedora and openSUSE: dist/*.rpm
#                         These two, macos-dmg and windows print each file and
#                         whether it is as in the known checksums of
#                         the release checked out (known.sh); if one is not,
#                         they stop, unless ANYWAY=1
#                         For a quick try: ARCHS=x86_64 (or aarch64) builds
#                         for one processor, PKG=2 makes the package <version>-2
#   make linux-snap, make linux-flatpak
#                         not made yet: they do nothing
#   make windows          Windows x86_64 + arm64: dist/windows-*/gallium-launcher.exe
#   make shots            render every window headlessly to dist/shots/*.png
#                         (and the signer's screens to dist/signer-shots/)
#   make sim              the BitBox02 driver against BitBox's firmware
#                         simulator (downloaded once to target/sim, checksum
#                         checked; runs as x86-64 in Docker)
#   make trezor-sim [MODELS="T2T1 T3W1"]
#                         the Trezor driver against Trezor's emulators
#                         (T1B1 T2T1 T3B1 T3T1 T3W1, default all)
#   make ledger-sim       the Ledger driver against Ledger's Speculos emulator
#   make cktap-sim        the TAPSIGNER and SATSCARD code against Coinkite's
#                         card emulator (ecard.py, pinned)
#   make shell-sim        the Keycard Shell code against the Shell's own
#                         firmware built for this computer (pinned)
#   make keycard-sim      the Keycard driver against Keycard's own card applet
#                         in a card simulator (three versions, pinned)
#   make coldcard-sim     the Coldcard driver against Coldcard's own firmware
#                         in Coinkite's simulator (Mk5 and Q, pinned)
#   make backup-check     Gallium's backups against Bitcoin Core on regtest (32.1,
#                         pinned), in a container without a network
#   make payments-check   payments that go wrong, with Bitcoin Core and electrs
#                         on regtest, in a container without a network
#   make ledger-emulator  starts Speculos with the Bitcoin app for demo mode
#                         (APDU port 9999, screen at http://127.0.0.1:5000);
#                         then, in a DEMO=1 build,
#                         dist/Gallium.app/Contents/MacOS/gallium-launcher --demo
#                         --ledger-emulator 9999
#   make ledger-emulator-stop
#   make fuzz [FUZZ=target] [FUZZ_SECONDS=60]
#                         run one fuzz target (default: all) for FUZZ_SECONDS
#                         each; crashes land in fuzz/artifacts/
#   make review [BASE=<commit>] [REV=<commit>]
#                         target/review/: what changed since BASE (default:
#                         the last tag), which issues, which tests, and a
#                         blank report on them (docs/reviews/README.md)
#   make verify BUILD=<Gallium.app | Gallium-*.dmg | build folder> [AGAINST=…]
#                         is it the same build as yours (default
#                         dist/Gallium.app, or dist/<folder>)? Build the
#                         same commit or tag first; signatures are left out
#   make repro-check [REV=HEAD]
#                         builds REV twice from nothing (fresh target
#                         volumes, target/repro/) for every platform and
#                         checks every file is the same
#   make verify-release [V=X.Y.Z] [ONLY="macos linux windows"]
#                         builds a release from its tag and compares it with
#                         its known checksums (checksums/, one list for x86
#                         and one for ARM build machines: release-sums.sh)
#   make release-sums [V=X.Y.Z]
#                         builds the commit that is to become a release and
#                         writes this machine's list of it; run it on one
#                         machine of each kind, commit both lists, then:
#   make tag              tags that commit as the release (local only); only
#                         if nothing but the lists changed since it was built
#   make icons            remakes the macOS, Windows and window icons from assets/*.svg
#   make site [OUT=../gallium-wallet.github.io]
#                         the website, from docs/site.json, the docs it cites,
#                         dist/shots (make shots first) and the release tags,
#                         written to OUT (outside this tree; python3 on the
#                         host, standard library only: site/generate.py)
#                         and README.md here from the same data
#   make all              check, then every platform
#   make shell            a shell in the build container
#
# Cargo registry, build output and zig cache live in Docker volumes
# (gallium-*), so rebuilds are incremental. Version: Cargo.toml.

SHELL := /bin/sh
B := packaging/build
IN_DOCKER := sh $(B)/in-docker.sh

MODELS ?=
FUZZ ?= all
FUZZ_SECONDS ?= 60
OUT ?= ../gallium-wallet.github.io
# For a quick try: one processor, and the package's number.
LINUX_ENV = $(if $(ARCHS),-e ARCHS=$(firstword $(ARCHS))) $(if $(PKG),-e PKG=$(PKG))

APP := dist/Gallium.app
SIGNER := $(APP)/Contents/Helpers/Gallium Signer.app/Contents/MacOS/gallium-signer

.DEFAULT_GOAL := build
.PHONY: build macos macos-wall macos-dmg version demo signer check linux linux-deb linux-rpm linux-snap linux-flatpak windows shots sim trezor-sim \
        cktap-sim shell-sim keycard-sim coldcard-sim ledger-sim ledger-emulator ledger-emulator-stop fuzz site verify verify-release release-sums tag review backup-check payments-check repro-check icons all shell

build: macos linux windows

macos:
	@RUN_ENV="$(if $(DEMO),-e DEMO=1)" $(IN_DOCKER) macos.sh
	@sh $(B)/sign-macos.sh

macos-wall:
	@sh $(B)/macos-wall.sh
	@sh $(B)/macos-signer-wall.sh

macos-dmg:
	@test -z "$(DEMO)" || { echo "make macos-dmg is a release: no DEMO"; exit 1; }
	@sh $(B)/version.sh clean
	@$(IN_DOCKER) macos.sh
	@sh $(B)/sign-macos.sh
	@sh $(B)/known.sh find
	@ANYWAY="$(ANYWAY)" sh $(B)/dmg-macos.sh

version:
	@sh $(B)/version.sh $(if $(V),set $(V))

demo:
	@$(MAKE) --no-print-directory macos DEMO=1
	"$(APP)/Contents/MacOS/gallium-launcher" --demo

signer: macos
	"$(SIGNER)" --preview

check:
	@$(IN_DOCKER) check.sh

linux:
	@RUN_ENV="$(if $(DEMO),-e DEMO=1) $(LINUX_ENV)" $(IN_DOCKER) linux.sh

linux-deb linux-rpm:
	@test -z "$(DEMO)" || { echo "$@ packs a release build: no DEMO"; exit 1; }
	@RUN_ENV="$(LINUX_ENV)" $(IN_DOCKER) linux.sh
	@sh $(B)/known.sh find
	@RUN_ENV="-e SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct $$(sh $(B)/version.sh built)) $(if $(ANYWAY),-e ANYWAY=1) $(LINUX_ENV)" $(IN_DOCKER) "linux-package.sh $(@:linux-%=%)"

linux-snap linux-flatpak:
	@echo "$@: not made yet, nothing done"

windows:
	@RUN_ENV="$(if $(DEMO),-e DEMO=1)" $(IN_DOCKER) windows.sh
ifndef DEMO
	@sh $(B)/known.sh find
	@RUN_ENV="$(if $(ANYWAY),-e ANYWAY=1)" $(IN_DOCKER) "known.sh folders windows-x86_64 windows-aarch64"
endif

shots:
	@$(IN_DOCKER) shots.sh

sim:
	@sh $(B)/bitbox-sim.sh

trezor-sim:
	@sh $(B)/trezor-sim.sh $(MODELS)

cktap-sim:
	@sh $(B)/cktap-sim.sh

shell-sim:
	@sh $(B)/shell-sim.sh

keycard-sim:
	@sh $(B)/keycard-sim.sh

coldcard-sim:
	@sh $(B)/coldcard-sim.sh

ledger-sim:
	@sh $(B)/ledger.sh sim

ledger-emulator:
	@sh $(B)/ledger.sh emulator

ledger-emulator-stop:
	@sh $(B)/ledger.sh stop

backup-check:
	@sh $(B)/backup-check.sh

payments-check:
	@sh $(B)/payments-check.sh

fuzz:
	@sh $(B)/fuzz.sh $(FUZZ) $(FUZZ_SECONDS)

verify:
	@sh $(B)/verify.sh "$(BUILD)" $(AGAINST)

verify-release:
	@ONLY="$(ONLY)" sh $(B)/release-sums.sh check $(V)

release-sums:
	@sh $(B)/release-sums.sh record $(V)

tag:
	@sh $(B)/version.sh tag

review:
	@sh $(B)/review.sh "$(BASE)" "$(REV)"

repro-check:
	@sh $(B)/repro-check.sh $(REV)

icons:
	@$(IN_DOCKER) icons.sh

site:
	@python3 site/test_generate.py
	@if command -v node >/dev/null; then node --test site/demo/test.js; \
	else echo "site: no node here, the demo's tests are skipped"; fi
	@python3 site/generate.py "$(OUT)"

all: check build

shell:
	@sh $(B)/shell.sh
