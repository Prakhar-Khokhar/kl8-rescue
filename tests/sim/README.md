# Offline Unicorn simulations

These two harnesses verify the DA2 `SECURITY-SET-FLASH-POLICY` heap overflow
against your local stock `kl8rescue/assets/da2.bin` (not distributed in this
repository) before any of it is sent to hardware. They are not part of the
runtime tool; they are development / regression tests and require the optional
`unicorn` package (dev extra).

```
python -m pip install unicorn
cd tests\sim
python kl8_da2_exploit_sim.py stub
python kl8_da2_full_sim.py stage
```

## `kl8_da2_exploit_sim.py`

Calls the vulnerable handler directly (`0x4000868c`) with a scripted host
channel (`OK@0xffffffff`, `0x40`-byte crafted chunk, `NO` abort), then calls
the function pointer found at `0x400650ec` (the DPC callback) and shows the
overflowed chunk executing as ARM.

- `python kl8_da2_exploit_sim.py stub` -> 2-word `mov r0,#0x42 ; bx lr`
  payload, expects `R0=0x42` after the DPC call.
- `python kl8_da2_exploit_sim.py <path-to-payload.bin>` -> any payload up to
  the chunk size.
- `KL8_DA2=<path>` overrides the DA2 binary (defaults to
  `../../kl8rescue/assets/da2.bin`; required if your assets live in
  `KL8RESCUE_ASSETS_DIR`).

## `kl8_da2_full_sim.py`

Boots the DA2 image at `0x40000000`, runs the real main loop and feeds the
complete XML frame sequence over the stubbed USB channel. This is the
reference harness for the two-stage payload shipped in `kl8rescue`.

- `python kl8_da2_full_sim.py stage` -> uses `da2_bypass_stage1.bin` (in the
  crafted chunk) and `da2_bypass_stage2.bin` (at `cmdbuf+0x400`). Expected
  result: `HIT install_blockA`, `SLA_OK=00000001`, block-A handler table
  populated (`CMD:WRITE-FLASH`, `CMD:READ-FLASH`, `CMD:GET-HW-INFO`, ...),
  then the harness stops at the `GET-HW-INFO` handler.
- `python kl8_da2_full_sim.py stub` -> legacy single-stage sanity check
  (does not install block A).

Both scripts return 0 on completed runs and non-zero on an emulator fault.
They print a full event trace; check the `HIT` lines and final register dump
(especially `SLA_OK`), which is useful when re-deriving offsets for another
DA2 build (see `docs/PORTING.md`).
