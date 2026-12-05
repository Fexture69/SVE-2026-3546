#!/usr/bin/env python3
"""Dump the PIT from a Samsung phone in Download (Odin) mode.

Read-only: it only uses the standard Odin PIT-read commands (op 101), the same
ones Odin itself uses. It does NOT exploit anything and does NOT write to the
device.

Requires:
  - pyusb              (pip install pyusb)
  - libusb access to the phone (VID:PID 04E8:685D)
    Linux: plain udev/libusb.
    Windows: install a WinUSB/libusb driver for the download-mode device with
             Zadig, or run this from WSL2 with usbipd-win.

Usage:
  python3 dump_pit.py [device.pit]
"""
import struct
import sys
from pathlib import Path

import usb.core
import usb.util

PIT_MAGIC = 0x12349876
PIT_ENT = 0x84


def pkt(op, sub=0, args=()):
    vals = [op, sub, *args]
    return struct.pack("<256I", *(vals + [0] * (256 - len(vals))))


def rx(dev, size, timeout=30000):
    data = bytes(dev.read(0x81, size, timeout=timeout))
    if len(data) != size:
        raise RuntimeError(f"short read {len(data):#x}/{size:#x}")
    return data


def tx(dev, data, timeout=30000):
    if dev.write(0x01, data, timeout=timeout) != len(data):
        raise RuntimeError("short write")


def cmd(dev, op, sub=0, args=(), timeout=30000):
    tx(dev, pkt(op, sub, args), timeout)
    req, ret = struct.unpack("<II", rx(dev, 8, timeout))
    if req != op:
        raise RuntimeError(f"odin {op}:{sub}")
    return ret


def open_usb():
    dev = usb.core.find(idVendor=0x04E8, idProduct=0x685D)
    if dev is None:
        raise RuntimeError(
            "device not found (need Download/Odin mode, VID:PID 04E8:685D)"
        )
    try:
        if dev.is_kernel_driver_active(1):
            dev.detach_kernel_driver(1)
    except (NotImplementedError, usb.core.USBError):
        pass
    usb.util.claim_interface(dev, 1)
    return dev


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "device.pit")
    dev = open_usb()
    try:
        tx(dev, b"ODIN")
        if rx(dev, 4) != b"LOKE":
            raise RuntimeError("handshake failed (not in Odin mode?)")
        if cmd(dev, 100, 0) != 0x00028000:
            raise RuntimeError("unexpected handshake mode")
        cmd(dev, 100, 2, (0x7FFFFFFF,))

        size = cmd(dev, 101, 1)
        if not 0x1C <= size <= 0x4000:
            raise RuntimeError(f"implausible PIT size {size:#x}")

        data = bytearray()
        for index, off in enumerate(range(0, size, 500)):
            tx(dev, pkt(101, 2, (index,)))
            data += rx(dev, min(500, size - off))

        if struct.unpack_from("<I", data)[0] != PIT_MAGIC:
            raise RuntimeError("bad PIT magic")
        out.write_bytes(data)

        count = struct.unpack_from("<I", data, 4)[0]
        print(f"wrote {out} ({len(data):#x} bytes, {count} entries)")
        print(f"{'name':16} {'file':16} {'start':>10} {'blocks':>10} {'lun':>3}")
        for index in range(count):
            ent = data[0x1C + index * PIT_ENT:0x1C + (index + 1) * PIT_ENT]
            words = struct.unpack_from("<9I", ent)
            name = ent[0x24:0x44].split(b"\0", 1)[0].decode("ascii", "replace")
            flash = ent[0x44:0x64].split(b"\0", 1)[0].decode("ascii", "replace")
            print(f"{name:16} {flash:16} {words[5]:>10#x} {words[6]:>10#x} {words[7]:>3}")
    finally:
        try:
            usb.util.dispose_resources(dev)
        except usb.core.USBError:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(f"error: {exc}")
