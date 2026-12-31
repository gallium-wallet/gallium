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

# Check of `astra.md` (Claude, 2026-12-31)

All eight findings hold, by reading the code; none was run.

| Astra | Logged as | Note |
|---|---|---|
| 1 export accounts hidden | `CODE.md` C34 | |
| 2 Taproot from a Coldcard file | `BITCOIN.md` B19 | the QR route does it too |
| 3 imported key beyond Keycard | `CODE.md` C35 | TAPSIGNER has the same gap |
| 4 Legacy not asked for | `CODE.md` C36 | older than 1.2.0, and not only the two new drivers |
| 5 failed file reread | `CODE.md` C37 | |
| 6 Coldcard Q's Next | `CODE.md` C31 | already logged |
| 7 key file shown as Coldcard Q | `CODE.md` C30 | already logged |
| 8 file window outlives review | `CODE.md` C38 | |

It says it did no security audit, so it says nothing about S29-S31.

Its follow-up on S29-S31: what it confirmed matches the code. Its note that
the signer's own Settings turns a switch on without ✓ is right; S31 is
reworded. It did not assess the attacks, so S30's (the relay on a version 3
Keycard) still rests on Claude's reading alone.

# Check of `astra-2.md` (Claude, 2026-12-31)

- **C40** holds, by reading the code (`ms_from_card`: a failed file search
  sets only the status; the row keeps its key); not run. It is left over
  from the C32 fix.
- **C41** holds, by reading the code (`wizards.slint`: no `k.status` on a
  row of source 2); not run. It is a fault of the C35 fix, whose test reads
  the Rust string only. `FEATURES.md` said the row gives the reason;
  corrected.
- The assessments of the fourteen issues and the test counts it reports
  were not checked again.
