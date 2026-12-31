# Check of `gemini.md` (Claude, 2026-12-31)

- **C33** (the checkbox test under Cupertino): the failure is real, the
  explanation and the improvement were not. The "Max" checkbox itself is
  265 px wide there, so a click beside it does tick it. Clicking past the
  widget's width, as proposed, would make the test pass and keep the fault.
  Rewritten in `CODE.md`. It is older than the audited range.
- **S22, S29–S31, C27–C32** are entries that were already in the docs,
  restated; they are not further findings of this audit (S22, C27 and C28
  are not from the audited range).
- **Subsystem descriptions**, spot checks only, found not to be in the
  code: `clean_environment()` and an environment allowlist; job objects; a
  CRC32 check in the Coldcard's USB framing or in BBQr; SCP11 or AES-CMAC
  in `hw-keycard`; `0xcc10` as a magic word (it is the USB product id). The
  5 MB `MAX_MESSAGE` in `bbqr.rs` is 4 MiB, in `ur.rs`. The other
  descriptions were not checked.
- **Test results** it reports (all tests, the fuzz targets) were not
  checked, beyond the one test above.
