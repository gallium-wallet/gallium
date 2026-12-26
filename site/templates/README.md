<!-- Written by `make site` (site/generate.py) from docs/site.json and the docs it reads: edit those, not this file. -->

# {{{title}}}

**{{{tagline}}}**

{{{lead}}}

**Website: [{{{url}}}]({{{url}}})**

![Gallium's history view]({{{screenshot}}})

## Features

{{{features}}}

Every detail, written from the source code: [FEATURES.md]({{{features_link}}}).

## Security

{{{protections}}}

Known security issues: {{{issues}}}, each with its source in the code, in [SECURITY.md]({{{security_link}}}); what they mean for users in [THREATS.md]({{{threats_link}}}). The design and its trust model: [ARCHITECTURE.md]({{{architecture_link}}}).

## Hardware wallets

| Device | Connection | Run on a real device | Emulator suite |
|---|---|---|---|
{{{hardware}}}

Real-device runs: [HARDWARE.md]({{{hardware_link}}}). Tests and emulators: [TESTS.md]({{{tests_link}}}).

## Platforms

{{{platforms}}}

## Build

Everything builds in Docker: the host needs only Docker, make and git.

```sh
{{{clone}}}
cd gallium
make            # every platform: all three below
make macos      # dist/Gallium.app, signed ad hoc for this Mac
make linux      # dist/linux-x86_64/ and dist/linux-aarch64/
make windows    # dist/windows-x86_64/ and dist/windows-aarch64/
make check      # formatting, clippy and the tests
```

Builds are reproducible on computers with the same kind of processor (Intel/AMD or ARM): `make verify-release V=<version>` builds a release and compares it with its known checksums (`checksums/`, where there is a list for it), and `make verify BUILD=<app, dmg or folder>` compares a build with your own of the same commit. More on the [website]({{{url}}}#verify).

## License

Free software under the {{{license}}} license ([LICENSE](LICENSE)). The user interface is made with [Slint](https://slint.dev).
