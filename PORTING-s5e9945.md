# Porting SVE-2026-3546 to the Galaxy S24+ (Exynos 2400, SM-S926B / `s5e9945`)

## Target

- **SM-S926B / SM-S926B/DS** — Exynos 2400, SoC **`s5e9945`**, codename `e2s`. This is the only
  S24+ variant the exploit can target, because it is the one that runs Samsung **S-LK**.
- **SM-S926U / U1 / W** — Snapdragon 8 Gen 3 (SM8650). That boot chain is Qualcomm
  XBL/ABL, not S-LK. **Out of scope** for this PoC.

## Base branch

`master` only supports `s5e8825`. Use upstream **`Gabriel2392/SVE-2026-3546`, branch `wip`** as the
base: it already generalises the SoC profile (`signer/layout.py`: `SOCS`, `Layout`), adds
`loader.code_area` (`download` / `alias`), the MMU alias mapping, and the `preserve` image flag.
That is exactly the framework `s5e9945` needs.

```sh
git remote add upstream https://github.com/Gabriel2392/SVE-2026-3546.git
git fetch upstream wip
git checkout -b port/s5e9945 upstream/wip
```

## What a "port" actually is

Only part of it is configuration. Three device-specific layers:

| Layer | Files | Device-specific? |
|---|---|---|
| BL container layout | `s5e9945.json`, `SOCS` in `signer/layout.py` | **yes** — derived from stock BL |
| CodeSigner keys/type | `signer/cs.py`, `signing.codesigner_type` | maybe |
| In-LK symbol/memory resolution | `resolve.py` heuristics → `offsets.py`, `loader_profile.h`, `link.ld` | **yes** — validate on the target LK |
| USB + flashing | `flash_and_fuse.py`, `loader/*.c` | mostly generic; alias/PTE only if `code_area=alias` |

## Required inputs

1. `BL.tar.md5` for **SM-S926B** at the exact bootloader level installed on the device
   (level is enforced, e.g. `S926BXXSJEZK1` = level 19; level 19 refuses ≤ 18).
2. The device's **`device.pit`** (extracted with Odin / from the PIT partition).
3. Optional but helpful: the raw `sboot.bin` / `lk.bin` for `resolve.py --raw-lk`.

### Getting them

- **Model + region + build:** Settings → About phone → Software information.
  Note `Model` (`SM-S926B`), `Build number`, and the `Service provider software version`
  (the CSC, e.g. `XSP/XSP,XSP/XSP`). Firmware sites list the bootloader level for each build
  (e.g. `S926BXXSJEZK1` is level 19).
- **BL.tar.md5:** download the stock firmware ZIP for that exact model + CSC
  (SamFrew / SamMobile / Frija) and extract `BL_*.tar.md5` from it. Use a build at the
  same or a newer bootloader level than the phone; a lower level is refused.
- **device.pit:** run the included `dump_pit.py` with the phone in Download mode.
  It uses only the normal Odin PIT-read op (101), does not exploit or write anything:

  ```sh
  python3 dump_pit.py device.pit
  ```

  It also prints the partition table, which is useful to confirm the `UL_KEYS` / `BOOT`
  scratch partitions the loader expects.

## Procedure

1. Add `"s5e9945"` to `SOCS` in `signer/layout.py`.
2. Create `s5e9945.json`:
   - `signing.codesigner_type` — read from the stock BL CodeSigner metadata; **do not assume 4**.
   - `key_image`, `vbmeta_image`, `lk.image`, `lk.part`.
   - `images[]` — one entry per BL tar member (`*.lz4`), with each sub-part's
     `start` / `end` / `stage` (`st1` / `st2`) / `key` (`tee` / `ree`) / `header` / `avb_keys`,
     plus `bundle` / `version` / `preserve`.
   - `loader.code_area` — `download` if the download staging area is mapped executable,
     otherwise `alias` + `alias_base` (as `s5e9925.json` does).
   - Validate with `signer.check()`: it verifies ST1/ST2 signatures and that the layout
     covers every image exactly.
3. `resolve.py --soc s5e9945 BL_RESIGNED.tar.md5` — each failing heuristic raises a named
   `RuntimeError` (LK BSS/map, parallel/input layout, Odin setter, compressed output, screen
   functions, SHA-256, block-I/O vtable). Each is a small isolated adaptation.
4. `build_loader.sh --soc s5e9945 BL_RESIGNED.tar.md5 device_RESIGNED.pit`; confirm the
   `ASSERT`s in `link.ld` and `loader/check.py` pass.
5. `flash_and_fuse.py --soc s5e9945` — **only after** 1–4 validate.

## Gating checks before flashing

- The S24+ LK still contains `parallel_download_init` / `compressed_download_init` and the
  vulnerable compressed-download path. If it is patched, there is no port.
- `signing.codesigner_type` matches, or the re-signed BL will not verify.
- `loader.code_area` matches the LK memory map, or the payload is not executable.
- `RESULT_OK` / the trigger contract agrees between `loader/payload.c`, `offsets.py`
  and `flash_and_fuse.py`.

## Hard risks

- **Fusing KEY2 is a one-time e-fuse. It is irreversible.** It changes the device root of
  trust, trips Knox, and voids warranty.
- A wrong part offset or stage/key produces a BL that will not boot — **hard brick**. If the
  replaced LK itself is bad, download mode is gone and Odin cannot recover it.
- Bootloader rollback is enforced; after a failed attempt you cannot downgrade.
- Do not fuse until the flash path has been proven, ideally on sacrificial hardware.

## Environment on this PC (already set up)

- Windows 11 Pro (build 26300), WSL 3.0.5, Ubuntu 26.04 LTS, default version 2.
- Toolchain installed in Ubuntu: `clang` 21, `binutils-aarch64-linux-gnu` 2.46,
  `cargo`/`rustc` 1.93, `python3-usb`, `python3-lz4`, `python3-cryptography`, `build-essential`.
- `usbipd-win` 5.3.0 installed on Windows for USB passthrough.
- `android-resigner` builds, but this distro's `rustc` segfaults in LLVM on the default
  stack. Use:

  ```sh
  RUST_MIN_STACK=33554432 cargo build -j 2 --release \
    --manifest-path android-resigner/Cargo.toml
  ```

- To let WSL see the phone in Download mode:

  ```powershell
  # once, elevated: share the download-mode device (VID:PID 04E8:685D)
  usbipd list
  usbipd bind --busid <BUSID>

  # normal shell, each time it is re-plugged
  usbipd attach --wsl Ubuntu --busid <BUSID>
  ```

  Then in WSL:

  ```sh
  python3 dump_pit.py device.pit
  ```

## Status

Offsets resolved and validated against the stock BL (`BL_S926BXXUIEZJB`, level I/18):

- `signer.check` passes for all 13 images; part maps are cryptographically verified.
- `resolve.py --soc s5e9945` passes every heuristic and emits `offsets.py`,
  `loader_profile.h`, `link.ld`:
  - `LK_BASE=0xf4800000`, compressed output `0xc8000000`, block `0x100000`
  - Odin hijack slot `0xf4c798b8` (BSS `0x4798b8`, the small-send pointer)
  - split model: `write=reply=callback=slot`, `CB_OFF=0`, `CTL_LEN=8`,
    `WALK_LEN=0x2cc798b8`
  - `BLK_SHIFT=9`, `SHA256=0xf486ef98`, screen fns resolved
- The loader builds to exactly `0xee0` bytes (the `link.ld` ASSERT holds, no BSS).

### Offline checks already done

- **Send contract.** `0x17560` is a trampoline: `pacibsp; adrp; ldr x2,[0x4798b8];
  autibsp; br x2`. Every caller (`0xc9da8`, `0xc9e50`, `0xca5fc`, …) sets
  `x0=buffer, x1=8` before `bl 0x17560`, so overwriting `[0x4798b8]` runs the
  loader as the send function with Odin's real reply buffer. `0x175b4` is the
  default it restores. `0x17574` is the separate 1024-byte path and is left
  untouched.
- **Compressed output.** The `csel` at `0xcce04` selects `0xc8000000` on the
  `w24==0` path; `w24` is saved as `0` at `0xccb7c` (before the chunk loop
  recomputes it) and restored from `[sp,#12]` at `0xccc88`, so the base is always
  `0xc8000000`. `walk = 0xf4c798b8 - 0xc8000000`.
- **Accumulator persists across packets.** `x23` is the running total of
  decompressed bytes: zeroed once at function entry (`0xccad4`, before the outer
  ring loop), spilled to `[x29,#-8]` at the top of every packet (`0xccb0c`,
  where it holds the previous total), and recomputed as `size + [x29,#-8]` at
  `0xccd64` (send path) and `0xcce1c` (write path). It survives the loop because
  `x23` is callee-saved and only cleared when the packet flag `[x26+0x30]` is
  zero (`csel x23,x23,xzr,eq` at `0xccea4`); the flag is the PIT `device_type`
  (8), so it stays set.
- **Walk vs. write path.** The worker picks one of two paths by partition name
  (`strcmp` at `0xccc9c`..`0xccd38`): `RADIO/BOOT/RECOVERY/NAD_FW/NAD_CP/
  VENDOR_BOOT` (or `buf==0x800080010000`) take the write path `0xccda8`, which
  `memcpy`s the decompressed staging buffer to `0xc8000000 + total`; every other
  name takes the send path `0xccd3c`, which returns the data to the host and
  does **not** touch `0xc8000000`. So the walk targets `UL_KEYS` (send path):
  it only advances the accumulator and never overwrites LK code. The final
  8-byte control struct targets `BOOT` (write path), landing exactly on the
  send slot. This is why the walk does not corrupt LK, and it was the one
  semantic risk in the port; it checks out.
- **Block I/O.** `blk_bread(buf,lun,block,count)` (`0x51054`) and
  `blk_bwrite` (`0x51250`) forward to `device->read/write` at `+0xa8/+0xb0`;
  the loader's argument order matches.
- **SHA-256.** `0xf486ef98` takes `(data, size, digest)` and returns 0 on success,
  matching `hash_ok()`.
- **Fuse constants.** `OTP_KEY2_CRC=0x8C53BDC3` is plain CRC32 of the 32-byte
  key (SoC-independent). Upstream lists `s5e9945` as fuseable with this SVE.
- **Bundle size.** Estimated LZMA bundle is `~0x64f000` (~6.6 MB) against
  `PACK_MAX=0x1d00000` (29 MB), so it fits with ~22 MB spare.
- **Full offline pipeline.** `port_s5e9945.sh` runs end-to-end against
  `_synthetic.pit` (sign BL+PIT → resolve → bundle → loader). The resulting
  `loader/bundle.bin` is `0x6500d0` bytes and `_verify_bundle.py` decodes every
  entry with the loader's own LZMA decoder: `ALL OK`. `sign_bl.py` now accepts a
  stock PIT or one it already re-signed, so re-runs are idempotent.

### OTP KEY2 selectors (evidence)

The fuse is the only irreversible step, so the selector ids were checked
against shipped code rather than assumed:

- **LK's own OTP table** (`0xf48242a8`..`0xf4824bf0`) writes `0x1` (ROM key),
  `0x2` (USE_ROM key), `0x5`, `0x6`, `0x7`, `0x9`, `0xc`, `0xe`, `0xf`, `0x11`,
  `0xf000`, `0x1003`; reads are `0x100+id` (`0x101`, `0x106`, …). It never
  touches `0x16`/`0x17`, so they are free for KEY2/USE_KEY2.
- **`cm_otp_write_use_rom_sec_boot_key`** (`0xf4824790`) issues
  `smc(0xC2001014, 0x2, 0, 0)`; henr1kas's `patch_9840.py` rewrites that
  immediate to `0x17`, and the ROM-key programmer's to `0x16`. That is the
  cross-generation proof that `0x16`=program KEY2 and `0x17`=use KEY2.
- **Fused bitmap.** `otp_get_bit(id)` (`0xf48a2608`) indexes a flat 256-bit
  map at `0xf4ce16d0` (`bit = id`), copied at boot from the OTP info struct
  (`0xf48a2960`, 32 bytes from `struct+0x120`). `display_dmc_screen` itself
  calls `otp_get_bit(0x16)` to ask "is KEY2 fused?", so the map is authoritative
  and covers ids `0x16`/`0x17` even though LK never reads them per-id.

### Remaining before any flash

1. Confirm the device bootloader level is ≤ the BL level; a level-19 device
   refuses a level-18 BL. Before Download mode, read it with
   `adb shell getprop ro.boot.bootloader` (expect `S926BXXU…` with rollback
   ≤ 18) or check Settings → About phone → Software information → Build number.
   Our BL is `S926BXXUIEZJB` (level I = 18).
2. Run the **read-only OTP probe** (`loader/probe.c` → `loader_probe.bin`,
   `_run_probe.sh`). It hijacks the Odin send pointer exactly like the real
   payload but only reads: it prints the four KEY1/USE1/KEY2/USE2 fused bits
   and the whole 256-bit fused map, then returns `RESULT_OK` only when KEY2
   and USE_KEY2 are both clear. No flash, no fuse. A bad probe result is
   recoverable by rebooting.
3. Only if the probe says `KEY2 BLANK, SAFE TO FUSE`, run the real
   `flash_and_fuse.py --soc s5e9945` (payload fuses KEY2, sets USE_KEY2, then
   flashes the re-signed BL/PIT bundle).

### Probe run

```bash
# phone in Download mode, attached to WSL
python3 flash_and_fuse.py --soc s5e9945 loader_probe.bin --bundle loader/bundle.bin
```

Expected screen: `KEY1 bit 01 = 1`, `USE1 bit 02 = 1`, `KEY2 bit 16 = 0`,
`USE2 bit 17 = 0`, `VERDICT: KEY2 BLANK, SAFE TO FUSE`. The driver exits 0 on
`RESULT_OK`; any other verdict returns `0xE0000002`/`0xE0000003` and the driver
raises, leaving the device untouched.

### Optional risk reduction

Fuse in two stages instead of one: write KEY2 only (`0x16`), reboot and confirm
the stock BL still boots, then set USE_KEY2 (`0x17`) and flash the re-signed BL.
The upstream payload fuses both in one pass; the staged route costs one extra
exploit run but bounds the blast radius of a bad key.

Do **not** run the real `flash_and_fuse.py` until the probe reports KEY2 blank
and the bootloader level is ≤ 18.

