#!/usr/bin/env python3
"""Read ST10F269 internal flash over the ASC0 UART bootstrap loader.

Works independently of the ECU. The default is the complete 256 KiB flash;
--range selects individual regions. All output is raw binary, concatenated
in the order of the requested ranges. The loader only reads flash.
"""

from __future__ import annotations

import argparse
import math
import sys
import time
from dataclasses import dataclass
from pathlib import Path


BSL_BASE = 0xFA40
STAGE2_BASE = 0xFA60
STAGE2_LIMIT = 0xFE00

DEFAULT_BAUD = 19200
DEFAULT_MAGIC_TIMEOUT = 10.0

S0TBUF_MEM = 0xFEB0
S0RBUF_MEM = 0xFEB2
S0TIC_REG = 0xB6
S0RIC_REG = 0xB7
S0TIR_BIT = 7
S0RIR_BIT = 7
RL4 = 0x8
R0 = 0
R1 = 1
R8 = 8

MAGIC = b"ST10F269DUMP\n"
DONE = b"\nDONE\n"


@dataclass(frozen=True)
class FlashRange:
    start: int
    size: int

    @property
    def end(self) -> int:
        return self.start + self.size - 1


@dataclass(frozen=True)
class FlashLayout:
    # Each range stays within one 64 KiB segment for the loader's 16-bit pointer.
    ranges: tuple[FlashRange, ...]

    @property
    def size(self) -> int:
        return sum(region.size for region in self.ranges)

    @property
    def offsets(self) -> tuple[tuple[int, FlashRange], ...]:
        offset = 0
        result = []
        for region in self.ranges:
            result.append((offset, region))
            offset += region.size
        return tuple(result)

    def address_for_offset(self, offset: int) -> int:
        if offset >= self.size:
            return self.ranges[-1].end
        for file_offset, region in reversed(self.offsets):
            if offset >= file_offset:
                return region.start + offset - file_offset
        return self.ranges[0].start


DEFAULT_LAYOUT = FlashLayout((
    FlashRange(0x00000, 0x8000),
    FlashRange(0x18000, 0x8000),
    FlashRange(0x20000, 0x10000),
    FlashRange(0x30000, 0x10000),
    FlashRange(0x40000, 0x10000),
))


def parse_integer(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("use decimal or a 0x-prefixed hexadecimal number") from None


def positive_integer(value: str) -> int:
    number = parse_integer(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def positive_seconds(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return number


def parse_flash_range(value: str) -> FlashRange:
    parts = value.split(":")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError("expected START:SIZE, e.g. 0x20000:0x10000")
    start, size = map(parse_integer, parts)
    if start < 0 or size <= 0:
        raise argparse.ArgumentTypeError("START must be nonnegative and SIZE must be positive")
    # The gap 0x08000..0x17FFF is not internal user flash.
    if not (0 <= start < start + size <= 0x08000 or
            0x18000 <= start < start + size <= 0x50000):
        raise argparse.ArgumentTypeError(
            "range must lie entirely in flash: 0x00000..0x07FFF or 0x18000..0x4FFFF"
        )
    return FlashRange(start, size)


def make_layout(requested: list[FlashRange] | None) -> FlashLayout:
    if not requested:
        return DEFAULT_LAYOUT
    ordered = sorted(requested, key=lambda region: region.start)
    if any(left.end >= right.start for left, right in zip(ordered, ordered[1:])):
        raise ValueError("flash ranges must not overlap")
    ranges = []
    for region in requested:
        start = region.start
        while start <= region.end:
            size = min(region.end - start + 1, 0x10000 - (start & 0xFFFF))
            ranges.append(FlashRange(start, size))
            start += size
    return FlashLayout(tuple(ranges))


class AsmError(RuntimeError):
    pass


@dataclass
class Builder:
    base: int

    def __post_init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []

    @property
    def pc(self) -> int:
        return self.base + len(self.buf)

    def label(self, name: str) -> None:
        if name in self.labels:
            raise AsmError(f"duplicate label {name}")
        self.labels[name] = self.pc

    def emit(self, *values: int) -> None:
        self.buf.extend(v & 0xFF for v in values)

    def le16(self, value: int) -> tuple[int, int]:
        return value & 0xFF, (value >> 8) & 0xFF

    def rel8(self, at: int, target: int, instr_len: int) -> int:
        delta = target - (at + instr_len)
        if delta % 2:
            raise AsmError(f"unaligned branch from {at:04x} to {target:04x}")
        words = delta // 2
        if not -128 <= words <= 127:
            raise AsmError(f"branch out of range from {at:04x} to {target:04x}")
        return words & 0xFF

    def patch(self) -> None:
        for pos, label in self.fixups:
            if label not in self.labels:
                raise AsmError(f"missing label {label}")
            self.buf[pos] = self.rel8(self.base + pos - 2, self.labels[label], 4)

    def mov_reg_imm16(self, reg: int, value: int) -> None:
        lo, hi = self.le16(value)
        self.emit(0xE6, 0xF0 | reg, lo, hi)

    def movb_reg_imm8(self, reg: int, value: int) -> None:
        self.emit(0xE7, reg, value, 0x00)

    def movb_ind_mem(self, ptr_reg: int, mem: int) -> None:
        lo, hi = self.le16(mem)
        self.emit(0xA4, ptr_reg, lo, hi)

    def movb_mem_ind(self, mem: int, ptr_reg: int) -> None:
        lo, hi = self.le16(mem)
        self.emit(0xB4, ptr_reg, lo, hi)

    def movb_mem_reg(self, mem: int, reg: int) -> None:
        lo, hi = self.le16(mem)
        self.emit(0xF7, reg, lo, hi)

    def movb_rb_ind(self, byte_reg: int, ptr_reg: int) -> None:
        self.emit(0xA9, (byte_reg << 4) | ptr_reg)

    def bclr(self, reg: int, bit: int) -> None:
        self.emit((bit << 4) | 0x0E, reg)

    def jnb(self, reg: int, bit: int, label: str) -> None:
        self.emit(0x9A, reg, 0x00, bit << 4)
        self.fixups.append((len(self.buf) - 2, label))

    def cmpi1(self, reg: int, value: int) -> None:
        lo, hi = self.le16(value)
        self.emit(0x86, 0xF0 | reg, lo, hi)

    def jmpr_ne(self, label: str) -> None:
        if label not in self.labels:
            raise AsmError(f"backward JMPR target is not defined: {label}")
        at = self.pc
        self.emit(0x3D, 0x00)
        pos = len(self.buf) - 1
        self.buf[pos] = self.rel8(at, self.labels[label], 2)

    def exts_reg(self, reg: int, count: int = 1) -> None:
        if not 1 <= count <= 4:
            raise AsmError("EXTS count must be 1..4")
        self.emit(0xDC, ((count - 1) << 4) | reg)

    def nop(self) -> None:
        self.emit(0xCC, 0x00)


def tx_wait_clear(b: Builder, label_prefix: str) -> None:
    wait = f"{label_prefix}_tx_wait_{len(b.labels)}"
    b.label(wait)
    b.jnb(S0TIC_REG, S0TIR_BIT, wait)
    b.bclr(S0TIC_REG, S0TIR_BIT)


def send_imm8(b: Builder, value: int, label_prefix: str, wait: bool = True) -> None:
    # Load a GPR byte first, then write S0TBUF from that register. This avoids
    # relying on immediate writes to the write-only transmit buffer SFR.
    b.movb_reg_imm8(0xF0 | RL4, value)
    b.movb_mem_reg(S0TBUF_MEM, 0xF0 | RL4)
    if not wait:
        return
    tx_wait_clear(b, label_prefix)


def dump_range(b: Builder, seg: int, start: int, end: int, idx: int) -> None:
    b.mov_reg_imm16(R8, seg)
    b.mov_reg_imm16(R1, start)
    loop = f"dump_{idx}"
    b.label(loop)
    b.exts_reg(R8, 1)
    b.movb_rb_ind(RL4, R1)
    b.movb_mem_reg(S0TBUF_MEM, 0xF0 | RL4)
    tx_wait_clear(b, f"r{idx}")
    b.cmpi1(R1, end)
    b.jmpr_ne(loop)


def idle_forever(b: Builder) -> None:
    b.label("idle")
    b.emit(0x0D, b.rel8(b.pc, b.pc, 2))


def build_stage2(mode: str = "dump", layout: FlashLayout = DEFAULT_LAYOUT) -> bytes:
    b = Builder(STAGE2_BASE)
    if mode == "ping":
        send_imm8(b, ord("K"), "ping", wait=False)
        idle_forever(b)
        return bytes(b.buf)

    for ch in MAGIC:
        send_imm8(b, ch, "magic")
    if mode in ("magic", "bigmagic"):
        idle_forever(b)
        b.patch()
        if mode == "bigmagic":
            target_len = len(build_stage2("dump", layout))
            while len(b.buf) < target_len:
                b.nop()
        return bytes(b.buf)

    for idx, region in enumerate(layout.ranges):
        dump_range(b, region.start >> 16, region.start & 0xFFFF, region.end & 0xFFFF, idx)
    for ch in DONE:
        send_imm8(b, ch, "done")
    b.patch()
    if len(b.buf) > STAGE2_LIMIT - STAGE2_BASE:
        raise AsmError(
            f"stage2 too large: {len(b.buf)} bytes, max {STAGE2_LIMIT - STAGE2_BASE}"
        )
    return bytes(b.buf)


def build_stage1(stage2_size: int) -> bytes:
    if stage2_size <= 0:
        raise AsmError("stage2 must not be empty")
    end_addr = STAGE2_BASE + stage2_size - 1
    if end_addr >= STAGE2_LIMIT:
        raise AsmError(f"stage2 ends too high: {end_addr:04x}")

    b = Builder(BSL_BASE)
    b.mov_reg_imm16(R0, STAGE2_BASE)
    b.label("rx_loop")
    b.jnb(S0RIC_REG, S0RIR_BIT, "rx_loop")
    b.movb_ind_mem(R0, S0RBUF_MEM)
    b.bclr(S0RIC_REG, S0RIR_BIT)
    b.movb_mem_ind(S0TBUF_MEM, R0)
    b.label("tx_wait")
    b.jnb(S0TIC_REG, S0TIR_BIT, "tx_wait")
    b.bclr(S0TIC_REG, S0TIR_BIT)
    b.cmpi1(R0, end_addr)
    b.jmpr_ne("rx_loop")
    b.nop()
    b.patch()

    if len(b.buf) != 32:
        raise AsmError(f"stage1 is {len(b.buf)} bytes, expected exactly 32")
    return bytes(b.buf)


def hexdump(data: bytes) -> str:
    return " ".join(f"{x:02X}" for x in data)


def flash_addr_for_offset(offset: int, layout: FlashLayout = DEFAULT_LAYOUT) -> tuple[int, int]:
    address = layout.address_for_offset(offset)
    return address >> 16, address & 0xFFFF


def format_eta(seconds: float) -> str:
    if seconds < 0 or seconds == float("inf"):
        return "--:--"
    seconds = int(seconds + 0.5)
    minutes, sec = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{sec:02d}"
    return f"{minutes:02d}:{sec:02d}"


def format_rate(rate: float) -> str:
    if rate >= 1024:
        return f"{rate / 1024:.1f} KiB/s"
    return f"{rate:.0f} B/s"


def print_dump_progress(
    done: int, started: float, layout: FlashLayout, final: bool = False,
) -> None:
    elapsed = max(time.monotonic() - started, 0.001)
    rate = done / elapsed
    remaining = layout.size - done
    eta = remaining / rate if rate > 0 else float("inf")
    seg, addr = flash_addr_for_offset(done, layout)
    pct = done * 100.0 / layout.size
    end = "\n" if final else ""
    print(
        f"\rDump: {done:6d}/{layout.size} bytes ({pct:5.1f}%) "
        f"next={seg:02X}'{addr:04X} rate={format_rate(rate)} eta={format_eta(eta)}",
        end=end,
    )
    sys.stdout.flush()


def build_artifacts(
    out_dir: Path | None, mode: str = "dump", layout: FlashLayout = DEFAULT_LAYOUT,
) -> tuple[bytes, bytes]:
    stage2 = build_stage2(mode, layout)
    stage1 = build_stage1(len(stage2))
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "stage1.bin").write_bytes(stage1)
        (out_dir / "stage2.bin").write_bytes(stage2)
    return stage1, stage2


def open_serial(port: str, baud: int, dtr: bool, rts: bool, timeout: float):
    try:
        import serial
    except ImportError as exc:
        raise SystemExit("pyserial is missing: python3 -m pip install pyserial") from exc

    ser = serial.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.bytesize = serial.EIGHTBITS
    ser.parity = serial.PARITY_NONE
    ser.stopbits = serial.STOPBITS_ONE
    ser.timeout = timeout
    ser.write_timeout = timeout
    ser.dtr = dtr
    ser.rts = rts
    ser.open()
    ser.reset_input_buffer()
    ser.reset_output_buffer()
    return ser


def read_chunk(ser, length: int, timeout: float) -> bytes:
    original_timeout = ser.timeout
    timeout = max(timeout, 0.0)
    if original_timeout is not None and original_timeout <= timeout:
        return ser.read(length)
    ser.timeout = timeout
    try:
        return ser.read(length)
    finally:
        ser.timeout = original_timeout


def read_exact(ser, length: int, timeout: float, label: str, progress: bool = False) -> bytes:
    deadline = time.monotonic() + timeout
    out = bytearray()
    last_report = 0
    while len(out) < length:
        if time.monotonic() > deadline:
            raise TimeoutError(f"timeout while reading {label}: {len(out)}/{length}")
        chunk = read_chunk(ser, min(4096, length - len(out)), deadline - time.monotonic())
        if chunk:
            out.extend(chunk)
            if progress and len(out) != last_report:
                last_report = len(out)
                print(
                    f"\r{label}: {len(out)}/{length} bytes, last={chunk[-1]:02X}",
                    end="",
                )
                sys.stdout.flush()
    if progress:
        print()
    return bytes(out)


def upload_stage2(ser, stage2: bytes, echo_timeout: float) -> None:
    print(f"Stage 2 upload: 0/{len(stage2)} bytes", end="")
    sys.stdout.flush()
    for i, byte in enumerate(stage2):
        ser.write(bytes((byte,)))
        echo = read_exact(ser, 1, echo_timeout, f"stage2 echo byte {i}")
        if echo[0] != byte:
            raise RuntimeError(
                f"stage2 echo mismatch at {i}: sent {byte:02x}, got {echo[0]:02x}"
            )
        done = i + 1
        if done == len(stage2) or done % 32 == 0:
            print(f"\rStage 2 upload: {done}/{len(stage2)} bytes", end="")
            sys.stdout.flush()
    print()


def read_magic(ser, timeout: float, trace_path: Path | None = None) -> bytes:
    deadline = time.monotonic() + timeout
    out = bytearray()
    last_len = -1
    while len(out) < len(MAGIC):
        if time.monotonic() > deadline:
            if trace_path is not None and out:
                trace_path.parent.mkdir(parents=True, exist_ok=True)
                trace_path.write_bytes(out)
                print(f"\nRX trace written: {trace_path} ({len(out)} bytes)")
            raise TimeoutError(
                f"timeout while reading stage2 magic: {len(out)}/{len(MAGIC)}, "
                f"received={out.hex(' ') or '<none>'}"
            )
        chunk = read_chunk(ser, len(MAGIC) - len(out), deadline - time.monotonic())
        if chunk:
            out.extend(chunk)
            last = " ".join(f"{x:02x}" for x in out[-min(8, len(out)) :])
            print(
                f"\rMagic: {len(out)}/{len(MAGIC)} bytes, tail={last:<23}",
                end="",
            )
            sys.stdout.flush()
        elif len(out) != last_len:
            last_len = len(out)
            print(f"\rMagic: {len(out)}/{len(MAGIC)} bytes", end="")
            sys.stdout.flush()
    print()
    if trace_path is not None:
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        trace_path.write_bytes(out)
    return bytes(out)


def read_trailer(ser, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    out = bytearray()
    while len(out) < len(DONE):
        if time.monotonic() > deadline:
            return bytes(out)
        chunk = read_chunk(ser, len(DONE) - len(out), deadline - time.monotonic())
        if chunk:
            out.extend(chunk)
    return bytes(out)


def run_dump(
    args: argparse.Namespace, stage1: bytes, stage2: bytes, layout: FlashLayout,
) -> None:
    print(f"Port: {args.port} @ {args.baud} 8N1")
    print(f"Stage 1: {len(stage1)} bytes, Stage 2: {len(stage2)} bytes")
    with open_serial(args.port, args.baud, args.dtr, args.rts, args.timeout) as ser:
        if not args.no_prompt:
            print()
            input("Reset into BSL, then press Enter... ")

        ser.reset_input_buffer()
        ser.reset_output_buffer()
        ser.write(b"\x00")
        ack = read_exact(ser, 1, args.ack_timeout, "BSL acknowledge")
        if ack != b"\xD5":
            raise RuntimeError(f"expected BSL ACK D5, got {ack.hex() or '<none>'}")
        print("BSL ACK D5 received, uploading stage 1/2...")

        ser.write(stage1)
        print(f"Stage 1 sent: {len(stage1)} bytes")
        upload_stage2(ser, stage2, args.echo_timeout)
        if args.mode == "ping":
            print("Stage 2 uploaded, waiting for ping byte...")
            ping = read_exact(ser, 1, args.magic_timeout, "stage2 ping")
            if ping != b"K":
                raise RuntimeError(f"bad stage2 ping: {ping!r}")
            print("Success: ping OK, stage 2 starts and can transmit on ASC0.")
            return

        print("Stage 2 uploaded, waiting for magic...")

        magic = read_magic(ser, args.magic_timeout, args.rx_trace)
        if magic != MAGIC:
            raise RuntimeError(f"bad stage2 magic: {magic!r}")
        if args.mode in ("magic", "bigmagic"):
            print("Success: magic OK, stage 2 starts and UART wait works.")
            return

        out_path = args.output
        out_path.parent.mkdir(parents=True, exist_ok=True)
        remaining = layout.size
        started = time.monotonic()
        last_progress = 0.0
        last_reported_dump_bytes = 0
        next_range_idx = 0
        print("Dump started:")
        for range_offset, region in layout.offsets:
            print(f"  +0x{range_offset:05X}: 0x{region.start:05X}-0x{region.end:05X}")
        print_dump_progress(0, started, layout)
        with out_path.open("wb" if args.overwrite else "xb") as f:
            while remaining:
                chunk = ser.read(min(args.chunk_size, remaining))
                if not chunk:
                    done = layout.size - remaining
                    seg, addr = flash_addr_for_offset(done, layout)
                    raise TimeoutError(
                        f"timeout while dumping flash at {seg:02X}'{addr:04X}: "
                        f"{done}/{layout.size} bytes done, {remaining} bytes left"
                    )
                f.write(chunk)
                remaining -= len(chunk)
                done = layout.size - remaining
                now = time.monotonic()
                while (
                    next_range_idx + 1 < len(layout.offsets)
                    and done >= layout.offsets[next_range_idx + 1][0]
                ):
                    next_range_idx += 1
                    _, region = layout.offsets[next_range_idx]
                    print()
                    print(f"Range: 0x{region.start:05X}-0x{region.end:05X}")
                if (done == layout.size or done - last_reported_dump_bytes >= args.progress_bytes
                        or now - last_progress >= args.progress_interval):
                    print_dump_progress(done, started, layout, final=done == layout.size)
                    last_progress = now
                    last_reported_dump_bytes = done

        read_trailer(ser, 0.25)

    elapsed = max(time.monotonic() - started, 0.001)
    print(f"Success: dump written to {out_path} ({layout.size} bytes, {layout.size / elapsed:.0f} B/s)")
    if looks_code_protected(out_path.read_bytes()):
        print("Warning: dump looks code-protected (dominant 00 9B/9B 00 pattern).")


def looks_code_protected(data: bytes) -> bool:
    if len(data) < 0x1000:
        return False
    pairs = [data[i : i + 2] for i in range(0, min(len(data), 0x8000), 2)]
    trap_pairs = sum(1 for p in pairs if p in (b"\x00\x9B", b"\x9B\x00"))
    return trap_pairs > len(pairs) * 0.90


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  %(prog)s -p /dev/ttyUSB0 -o ccc.bin
  %(prog)s -p COM3 -b 9600 -o flash.bin
  %(prog)s -p /dev/ttyACM0 --range 0x20000:0x10000 -o segment2.bin
  %(prog)s -p /dev/ttyUSB0 --range 0:0x8000 --range 0x18000:0x8000
  %(prog)s --build-only --artifacts build

START:SIZE accepts decimal or 0x-prefixed hex CPU addresses and byte counts.
Valid flash: 0x00000..0x07FFF and 0x18000..0x4FFFF. Repeat --range to
concatenate regions; segment boundaries are split automatically.
This loader targets ST10F269; other ST10 derivatives are not implied.
Reset into BSL (P0L.4 low during hardware reset), then press Enter.
Interrupted dumps remain in the output file for inspection.
""",
    )
    parser.add_argument("-p", "--port", help="serial port, e.g. /dev/ttyUSB0 or COM3; required for UART")
    parser.add_argument("-b", "--baud", type=positive_integer, default=DEFAULT_BAUD,
                        help="UART baud rate (default: %(default)s), 8N1")
    parser.add_argument("-o", "--output", type=Path, default=Path("st10f269_flash.bin"),
                        help="raw dump file (default: %(default)s)")
    parser.add_argument("--range", dest="ranges", action="append", type=parse_flash_range,
                        metavar="START:SIZE", help="flash region; repeatable (default: all 256 KiB)")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing dump file")
    parser.add_argument("--artifacts", type=Path,
                        help="also save stage1.bin/stage2.bin here (default: build only with --build-only)")
    parser.add_argument("--build-only", action="store_true", help="generate loaders without opening UART")
    parser.add_argument(
        "--mode",
        choices=("dump", "magic", "bigmagic", "ping"),
        default="dump",
        help="diagnostic payload: ping sends one byte, magic sends only the banner, bigmagic pads to dump size",
    )
    parser.add_argument("--no-prompt", action="store_true", help="do not stop for manual reset")
    parser.add_argument("--dtr", action="store_true", help="assert serial DTR while port is open")
    parser.add_argument("--rts", action="store_true", help="assert serial RTS while port is open")
    parser.add_argument("--timeout", type=positive_seconds, default=1.0,
                        help="UART read/write timeout in seconds (default: %(default)s)")
    parser.add_argument("--ack-timeout", type=positive_seconds, default=2.0,
                        help="BSL acknowledge timeout in seconds (default: %(default)s)")
    parser.add_argument("--echo-timeout", type=positive_seconds, default=2.0,
                        help="timeout for each stage 2 echo in seconds (default: %(default)s)")
    parser.add_argument("--chunk-size", type=positive_integer, default=4096,
                        help="maximum dump read size in bytes (default: %(default)s)")
    parser.add_argument(
        "--magic-timeout",
        type=positive_seconds,
        default=DEFAULT_MAGIC_TIMEOUT,
        help="seconds to wait for the stage2 banner before failing",
    )
    parser.add_argument(
        "--rx-trace",
        type=Path,
        help="write bytes received while waiting for Magic to this file",
    )
    parser.add_argument(
        "--progress-interval",
        type=positive_seconds,
        default=1.0,
        help="seconds between dump progress updates",
    )
    parser.add_argument(
        "--progress-bytes",
        type=positive_integer,
        default=4096,
        help="minimum received bytes between dump progress updates",
    )
    args = parser.parse_args(argv)
    if not args.build_only and not args.port:
        parser.error("--port is required unless --build-only is used")
    if args.build_only and args.artifacts is None:
        args.artifacts = Path("build")
    try:
        args.layout = make_layout(args.ranges)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def validate_output_paths(args: argparse.Namespace) -> None:
    outputs = []
    if not args.build_only and args.mode == "dump":
        if args.output.exists() and not args.overwrite:
            raise FileExistsError(f"{args.output} already exists; choose another --output or use --overwrite")
        if args.output.exists() and not args.output.is_file():
            raise ValueError(f"output is not a regular file: {args.output}")
        outputs.append(args.output)
    if not args.build_only and args.rx_trace is not None and args.mode != "ping":
        if args.rx_trace.exists():
            raise FileExistsError(f"RX trace file already exists: {args.rx_trace}")
        outputs.append(args.rx_trace)
    if args.artifacts is not None:
        outputs.extend(args.artifacts / name for name in ("stage1.bin", "stage2.bin"))
    resolved = [path.resolve() for path in outputs]
    if len(set(resolved)) != len(resolved):
        raise ValueError("dump, RX trace and loader artifact paths must be different")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        validate_output_paths(args)
        stage1, stage2 = build_artifacts(args.artifacts, args.mode, args.layout)
        if args.build_only:
            print(f"Stage 1: {len(stage1)} bytes")
            print(hexdump(stage1))
            print(f"Stage 2: {len(stage2)} bytes")
            print(f"Artifacts: {args.artifacts}")
            return 0
        run_dump(args, stage1, stage2, args.layout)
        return 0
    except KeyboardInterrupt:
        print("\nAborted", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"\nError: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
