# Builds Gallium in Docker; nothing but Docker (and make) is needed on the
# host. The steps live in packaging/build/: *.sh run in the build
# container through in-docker.sh, the rest on the host.
#
#   make                  every platform: macos, linux and windows below
#   make macos            macOS (Apple Silicon): dist/Gallium.app, signed ad
#                         hoc with the hardened runtime (SIGN_IDENTITY and
#                         NOTARY_PROFILE: Developer ID and notarized, see
#                         packaging/build/sign-macos.sh)
#   make dmg              the same, packed into dist/Gallium-<version>.dmg;
#                         for publishing pass both, e.g.
#                         SIGN_IDENTITY="Developer ID Application: … (TEAMID)"
#                         NOTARY_PROFILE=gallium. How to get the certificate
#                         and make the profile: packaging/build/dmg-macos.sh.
#                         A release needs everything committed; it uses the
#                         next patch version if this one is tagged already,
#                         and tags v<version> when done (version.sh)
#   make version [V=X.Y.Z]
#                         prints the version, or sets it (a minor or major
#                         step; the next release uses it as it is)
#                         Release builds (macos, dmg, linux, windows) have
#                         no demo mode and no Ledger emulator; DEMO=1 adds
#                         them (make macos DEMO=1), never for make dmg
#   make demo             make macos DEMO=1, then starts it with --demo
#   make signer           the same, then opens the signer device preview
#   make check            rustfmt check, clippy (deny warnings) and tests
#   make linux            Linux x86_64 + aarch64 (glibc 2.17+): dist/linux-*/gallium
#   make linux-deb        the same, packed for Debian and Ubuntu: dist/*.deb
#   make linux-rpm        the same, packed for Fedora and openSUSE: dist/*.rpm
#   make linux-snap, make linux-flatpak
#                         not made yet: they do nothing
#   make windows          Windows x86_64 + arm64: dist/windows-*/gallium.exe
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
#   make ledger-emulator  starts Speculos with the Bitcoin app for demo mode
#                         (APDU port 9999, screen at http://127.0.0.1:5000);
#                         then, in a DEMO=1 build,
#                         dist/Gallium.app/Contents/MacOS/gallium --demo
#                         --ledger-emulator 9999
#   make ledger-emulator-stop
#   make fuzz [FUZZ=target] [FUZZ_SECONDS=60]
#                         run one fuzz target (default: all) for FUZZ_SECONDS
#                         each; crashes land in fuzz/artifacts/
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
#                         writes this machine's list of a release; run it on
#                         one machine of each kind after a release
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

APP := dist/Gallium.app
SIGNER := $(APP)/Contents/Helpers/Gallium Signer.app/Contents/MacOS/gallium-signer

.DEFAULT_GOAL := build
.PHONY: build macos dmg version demo signer check linux linux-deb linux-rpm linux-snap linux-flatpak windows shots sim trezor-sim \
        cktap-sim ledger-sim ledger-emulator ledger-emulator-stop fuzz site verify verify-release release-sums repro-check icons all shell

build: macos linux windows

macos:
	@RUN_ENV="$(if $(DEMO),-e DEMO=1)" $(IN_DOCKER) macos.sh
	@sh $(B)/sign-macos.sh

dmg:
	@test -z "$(DEMO)" || { echo "make dmg is a release: no DEMO"; exit 1; }
	@sh $(B)/version.sh prepare
	@$(IN_DOCKER) macos.sh
	@sh $(B)/sign-macos.sh
	@sh $(B)/dmg-macos.sh
	@sh $(B)/version.sh tag

version:
	@sh $(B)/version.sh $(if $(V),set $(V))

demo:
	@$(MAKE) --no-print-directory macos DEMO=1
	"$(APP)/Contents/MacOS/gallium" --demo

signer: macos
	"$(SIGNER)" --preview

check:
	@$(IN_DOCKER) check.sh

linux:
	@RUN_ENV="$(if $(DEMO),-e DEMO=1)" $(IN_DOCKER) linux.sh

linux-deb linux-rpm:
	@test -z "$(DEMO)" || { echo "$@ packs a release build: no DEMO"; exit 1; }
	@$(IN_DOCKER) linux.sh
	@RUN_ENV="-e SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct)" $(IN_DOCKER) "linux-package.sh $(@:linux-%=%)"

linux-snap linux-flatpak:
	@echo "$@: not made yet, nothing done"

windows:
	@RUN_ENV="$(if $(DEMO),-e DEMO=1)" $(IN_DOCKER) windows.sh

shots:
	@$(IN_DOCKER) shots.sh

sim:
	@sh $(B)/bitbox-sim.sh

trezor-sim:
	@sh $(B)/trezor-sim.sh $(MODELS)

cktap-sim:
	@sh $(B)/cktap-sim.sh

ledger-sim:
	@sh $(B)/ledger.sh sim

ledger-emulator:
	@sh $(B)/ledger.sh emulator

ledger-emulator-stop:
	@sh $(B)/ledger.sh stop

fuzz:
	@sh $(B)/fuzz.sh $(FUZZ) $(FUZZ_SECONDS)

verify:
	@sh $(B)/verify.sh "$(BUILD)" $(AGAINST)

verify-release:
	@ONLY="$(ONLY)" sh $(B)/release-sums.sh check $(V)

release-sums:
	@sh $(B)/release-sums.sh record $(V)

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
