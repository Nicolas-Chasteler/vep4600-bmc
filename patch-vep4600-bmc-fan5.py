#!/usr/bin/env python3

import argparse
import hashlib
import stat
import struct
import sys
import zlib
from pathlib import Path


MODULE_MAGIC = b"$MODULE$"
CRAMFS_MAGIC = 0x28CD3D45
LIB_PATH = "/usr/local/lib/libipmipdk.so.2.26.0"

# SHA-256 of Dell's VEP4600-BMC-v2.30.ima as shipped in vep4600_ufw_4.3.zip
# (zip SHA-256 437944884ad859e40c9994374ce3687cc507378981627094f428899e3a4be17c,
# published on Dell's driver page HFPX5).
STOCK_IMA_SHA256 = "12ee276625d343299d114ea835c766a0417d97ca4abcaecdc60f4a21f293c333"

# FMH 1.8 header layout: byte +0x17 is the additive header checksum; bytes
# +0x2e..+0x31 are the module load address. Every header in the stock image
# balances to zero with +0x17. The original version of this script balanced
# the root header through +0x31, which rewrote the top byte of the load
# address (0x81 -> 0x56 for the default patch) and left +0x17 alone.
FMH_HEADER_CHECKSUM = 0x17

# The inlet sensor's own upper non-critical threshold is 59 C; a curve that is
# not at 100 % well before that offers no protection. Stock reaches it at 40 C.
MAX_INLET_FULL_SPEED_C = 46
FMH_LEGACY_ROOT_BALANCE = 0x31


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def p32(buf, off, val):
    struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)


def parse_ladder(text, name):
    try:
        vals = [int(x, 0) for x in text.replace(",", " ").split()]
    except ValueError:
        raise SystemExit(f"{name} must contain exactly 5 integers")
    if len(vals) != 5:
        raise SystemExit(f"{name} must contain exactly 5 values")
    if any(v < 0 or v > 255 for v in vals):
        raise SystemExit(f"{name} values must fit in one byte")
    return bytes(vals)


def validate_ladder(rise, decline, pwm, floor):
    """Reject curves the firmware would run in a surprising or unsafe way.

    Firmware semantics (GetPWMValue_Ladder): on a rising reading the band is
    the first i with rise[i] > T, on a falling one the first i with
    decline[i] >= T; both tables need a 255 terminator. pwm[0] is overwritten
    at runtime with the platform floor.
    """
    errors = []
    for name, table in (("--rise", rise), ("--decline", decline)):
        if table[4] != 255:
            errors.append(f"{name} must end in 255")
        if any(table[i] >= table[i + 1] for i in range(4)):
            errors.append(f"{name} must increase strictly")
    if any(decline[i] >= rise[i] for i in range(4)):
        errors.append("each --decline threshold must be below its --rise threshold")
    if rise[3] > MAX_INLET_FULL_SPEED_C:
        errors.append(
            f"--rise must reach 100 % by {MAX_INLET_FULL_SPEED_C} C (fourth threshold)"
        )
    if pwm[4] != 100:
        errors.append("--pwm must end in 100")
    if any(pwm[i] > pwm[i + 1] for i in range(4)):
        errors.append("--pwm must not decrease")
    if pwm[0] != floor:
        errors.append(f"--pwm must start at the runtime floor ({floor}); the firmware overwrites it")
    if any(v < floor or v > 100 for v in pwm):
        errors.append(f"--pwm values must be within {floor}..100")
    if errors:
        raise SystemExit("invalid ladder: " + "; ".join(errors))


def inode(buf, p):
    a, b, c = struct.unpack_from("<III", buf, p)
    return {
        "mode": a & 0xFFFF,
        "uid": a >> 16,
        "size": b & 0x00FFFFFF,
        "gid": b >> 24,
        "namelen": c & 0x3F,
        "offset": c >> 6,
        "pos": p,
    }


def name_at(buf, p, words):
    raw = buf[p : p + words * 4]
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace"), words * 4


class Cramfs:
    def __init__(self, image, base, alloc_size):
        self.image = image
        self.base = base
        self.alloc_size = alloc_size
        self.buf = image[base : base + alloc_size]
        if u32(self.buf, 0) != CRAMFS_MAGIC:
            raise SystemExit(f"no little-endian cramfs at 0x{base:x}")
        self.size = u32(self.buf, 4)
        if self.size > alloc_size:
            raise SystemExit(
                f"cramfs used size 0x{self.size:x} exceeds allocation 0x{alloc_size:x}"
            )
        self.root = inode(self.buf, 64)

    def walk_dir(self, node=None, prefix=""):
        if node is None:
            node = self.root
        p = node["offset"] << 2
        end = p + node["size"]
        while p < end:
            child = inode(self.buf, p)
            p += 12
            name, n = name_at(self.buf, p, child["namelen"])
            p += n
            path = prefix + "/" + name
            yield path, child
            if stat.S_ISDIR(child["mode"]):
                yield from self.walk_dir(child, path)

    def find(self, wanted):
        wanted = "/" + wanted.strip("/")
        for path, node in self.walk_dir():
            if path == wanted:
                return node
        return None

    def read_file(self, node):
        if not stat.S_ISREG(node["mode"]):
            raise SystemExit(f"{LIB_PATH} is not a regular file")
        if node["size"] == 0:
            return b""
        table = node["offset"] << 2
        blocks = (node["size"] + 4095) // 4096
        ends = list(struct.unpack_from("<" + "I" * blocks, self.buf, table))
        out = bytearray()
        start = table + blocks * 4
        remaining = node["size"]
        for end in ends:
            if not start < end <= self.size:
                raise SystemExit("cramfs block pointer out of range")
            d = zlib.decompressobj()
            block = d.decompress(self.buf[start:end])
            want = min(4096, remaining)
            if not d.eof or d.unused_data or len(block) != want:
                raise SystemExit("cramfs block does not decompress to exactly its expected size")
            out.extend(block)
            remaining -= want
            start = end
        return bytes(out)

    @staticmethod
    def _tuned(chunk):
        for level in (9, 8, 7, 6, 5, 4, 3, 2, 1):
            for mem_level in (9, 8):
                for strategy in (zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED):
                    c = zlib.compressobj(level, zlib.DEFLATED, 15, mem_level, strategy)
                    yield c.compress(chunk) + c.flush()

    def replace_file_same_size(self, node, data):
        if len(data) != node["size"]:
            raise SystemExit("replacement file size changed; cramfs inode update not implemented")

        table = node["offset"] << 2
        blocks = (node["size"] + 4095) // 4096
        old_ends = list(struct.unpack_from("<" + "I" * blocks, self.buf, table))
        data_start = table + blocks * 4
        data_end = old_ends[-1]
        old_span = data_end - data_start

        chunks = [data[i : i + 4096] for i in range(0, len(data), 4096)]
        best = None
        best_level = None
        # Prefer level 9 because it reproduced the known patched image exactly.
        for level in (9, 8, 7, 6, 5, 4, 3, 2, 1):
            compressed = [zlib.compress(chunk, level) for chunk in chunks]
            total = sum(len(c) for c in compressed)
            if total <= old_span:
                best = compressed
                best_level = level
                break
        if best is None:
            # Plain zlib levels did not fit. Pick the smallest stream per block
            # from a few standard compressor settings; the result is ordinary
            # deflate data, only the encoder's choices differ.
            compressed = [min(self._tuned(chunk), key=len) for chunk in chunks]
            if sum(len(c) for c in compressed) <= old_span:
                best = compressed
                best_level = "tuned"
        if best is None:
            raise SystemExit(
                f"patched file compressed data does not fit: need > {old_span} bytes"
            )

        p = data_start
        new_ends = []
        for comp in best:
            self.buf[p : p + len(comp)] = comp
            p += len(comp)
            new_ends.append(p)
        if p < data_end:
            self.buf[p:data_end] = b"\0" * (data_end - p)
        struct.pack_into("<" + "I" * blocks, self.buf, table, *new_ends)
        return old_span, p - data_start, best_level

    def update_crc(self):
        used = self.size
        old = u32(self.buf, 0x20)
        p32(self.buf, 0x20, 0)
        crc = zlib.crc32(self.buf[:used]) & 0xFFFFFFFF
        p32(self.buf, 0x20, crc)
        self.image[self.base : self.base + self.alloc_size] = self.buf
        return old, crc


def find_fmh_headers(image):
    headers = []
    for off in range(0, len(image) - 64 + 1, 0x40):
        if image[off : off + 8] != MODULE_MAGIC:
            continue
        if image[off + 0x3E : off + 0x40] != b"\xaa\x55":
            continue
        hdr = image[off : off + 64]
        name = hdr[0x18:0x20].split(b"\0", 1)[0].decode("ascii", "replace")
        headers.append(
            {
                "off": off,
                "name": name,
                "type": u16(image, off + 0x22),
                "payload": u32(image, off + 0x24),
                "size": u32(image, off + 0x28),
                "crc": u32(image, off + 0x32),
            }
        )
    return headers


def rebalance_fmh_header(image, off, checksum_offset=FMH_HEADER_CHECKSUM):
    image[off + checksum_offset] = 0
    image[off + checksum_offset] = (-sum(image[off : off + 64])) & 0xFF
    if sum(image[off : off + 64]) & 0xFF:
        raise SystemExit(f"FMH checksum did not balance at 0x{off:x}")


def update_root_fmh(image, header, root_used_size, checksum_offset=FMH_HEADER_CHECKSUM):
    payload = header["payload"]
    old = u32(image, header["off"] + 0x32)
    crc = zlib.crc32(image[payload : payload + root_used_size]) & 0xFFFFFFFF
    p32(image, header["off"] + 0x32, crc)
    rebalance_fmh_header(image, header["off"], checksum_offset)
    return old, crc


def update_image_yafu_crc(image, headers):
    type2 = [h for h in headers if h["type"] == 2]
    if len(type2) != 1:
        raise SystemExit(f"expected one type-2/YAFU image checksum FMH, found {len(type2)}")
    h = type2[0]
    off = h["off"]
    old = u32(image, off + 0x32)
    crc_input = bytearray()
    for i, b in enumerate(image):
        if off + 0x32 <= i <= off + 0x35:
            continue
        if i == off + 0x17:
            continue
        crc_input.append(b)
    crc = zlib.crc32(crc_input) & 0xFFFFFFFF
    p32(image, off + 0x32, crc)
    # The type-2 ast2500e/YAFU checksum header uses byte +0x17 for its
    # additive header checksum. Yafuflash also excludes this byte from the
    # image-wide CRC.
    rebalance_fmh_header(image, off, FMH_HEADER_CHECKSUM)
    return h["name"], old, crc


def apply_patch(data, offset, old_hex, new_hex, label):
    old = bytes.fromhex(old_hex)
    new = bytes.fromhex(new_hex)
    cur = data[offset : offset + len(old)]
    if cur == new:
        return "already"
    if cur != old:
        raise SystemExit(
            f"{label}: unexpected bytes at 0x{offset:x}: got {cur.hex()} expected {old.hex()}"
        )
    data[offset : offset + len(old)] = new
    return "patched"


# "gates" is the original approach: gFanNum stays 4 and five checks are
# bypassed so that Fan5 is reported and driven. Fan5 is NOT counted in fan
# failure detection, because that loop is bounded by gFanNum.
GATE_PATCHES = [
    (0x0ABAC, "9a01001a", "0000a0e1", "Fan5_Status gate"),
    (0x0AE0C, "0201001a", "0000a0e1", "Fan5 RPM gate"),
    (0x12040, "0100000a", "010000ea", "all-fan PWM Fan5 branch"),
    (0x12B08, "8ed0ffeb", "0000a0e1", "Fan5 LED-off call"),
    (0x131D8, "98ceffeb", "0000a0e1", "Fan5 PWM-zero call"),
]

# "five-fan" makes the firmware run its own five-fan code path on a unit whose
# system EEPROM says four: gFanNum is forced to 5, so Fan5 status, RPM, PWM,
# LED and failure counting (one failed fan is flagged, two force 100 %) all
# follow the vendor's five-fan logic. The same value can be set at runtime,
# until the next BMC reset, with `ipmitool raw 0x3a 0x10 0x01 0x05`.
FIVE_FAN_PATCHES = [
    # CLS_ReadPN: ldrb r3,[sp,#0x17] -> mov r3,#5 (ignore the EEPROM byte)
    (0x110AC, "1730dde5", "0530a0e3", "fan count: use 5, not the EEPROM byte"),
    # CLS_ReadPN fallbacks: mov r3,#4 -> mov r3,#5
    (0x110C8, "0430a0e3", "0530a0e3", "fan count: bad-value fallback 5"),
    (0x1111C, "0430a0e3", "0530a0e3", "fan count: FRU-probe-failure fallback 5"),
    # .data gFanNum, the value in force before CLS_FSCInit has run
    (0x19804, "04", "05", "fan count: initial value 5"),
    # The five-fan path raises the floor to 30 %; keep the four-fan 20 %.
    (0x1317C, "1e30a003", "1430a003", "five-fan FSC_MinFanSpeed 30 -> 20"),
    (0x13A78, "1e30a003", "1430a003", "five-fan ladder floor 30 -> 20"),
]

# GetPWMValue_Ladder discards any reading that differs from the previous one
# by more than 3 C. After a BMC reset the previous reading is 0, so the ladder
# sits at the floor until the inlet happens to rise by 1-3 C between two
# cycles. bgt -> nop makes every valid reading select its band.
LADDER_HOLD_PATCH = (0x13B14, "5c0000ca", "0000a0e1", "ladder: drop the >3 C jump hold")

# Fan zone 1 (sensor 01h, CPU) uses algorithm 1, a PID whose setpoint is
# TjMax-8, so it never acts. Algorithm 3 is the firmware's unused linear
# curve with hysteresis; its six parameter bytes are rise head/tail C,
# fall head/tail C, PWM at head/tail. They replace the first six bytes of
# g_CPUPID, which the PID no longer reads.
CPU_ZONE_ALGORITHM = (0x198F5, "01", "03", "CPU zone: PID -> linear")
CPU_LINER_OFFSET = 0x1991C
CPU_LINER_STOCK = "000000400000"


def validate_cpu_liner(liner, floor):
    rise_head, rise_tail, fall_head, fall_tail, pwm_head, pwm_tail = liner
    errors = []
    if not rise_head < rise_tail:
        errors.append("rise head must be below rise tail")
    if not fall_head < fall_tail:
        errors.append("fall head must be below fall tail")
    if fall_head > rise_head or fall_tail > rise_tail:
        errors.append("fall temperatures must not exceed the rise temperatures")
    if rise_tail > 90:
        errors.append("rise tail above 90 C leaves no margin before throttling")
    if pwm_head < floor or pwm_head >= pwm_tail:
        errors.append(f"PWM at head must be within {floor}..PWM at tail")
    if pwm_tail != 100:
        errors.append("PWM at tail must be 100")
    if errors:
        raise SystemExit("invalid --cpu-liner: " + "; ".join(errors))


def patch_library(lib, rise, decline, pwm, mode="gates", cpu_liner=None):
    data = bytearray(lib)
    results = []
    if mode == "gates":
        patches = list(GATE_PATCHES)
    else:
        patches = list(FIVE_FAN_PATCHES) + [LADDER_HOLD_PATCH]
        if cpu_liner is not None:
            patches.append(CPU_ZONE_ALGORITHM)
            patches.append(
                (CPU_LINER_OFFSET, CPU_LINER_STOCK, cpu_liner.hex(), "CPU zone: linear parameters")
            )
    selected = {offset for offset, _, _, _ in patches}
    every = GATE_PATCHES + FIVE_FAN_PATCHES + [LADDER_HOLD_PATCH, CPU_ZONE_ALGORITHM]
    every.append((CPU_LINER_OFFSET, CPU_LINER_STOCK, CPU_LINER_STOCK, "CPU zone parameters"))
    for offset, old, _, label in every:
        stock_bytes = bytes.fromhex(old)
        if offset not in selected and data[offset : offset + len(stock_bytes)] != stock_bytes:
            raise SystemExit(
                f"{label}: input already carries a patch that this mode does not apply; "
                "start from the stock image"
            )
    for offset, old, new, label in patches:
        results.append((label, apply_patch(data, offset, old, new, label)))

    old_ladder = bytes.fromhex("1b202428ff181b2024ff1432415064")
    new_ladder = rise + decline + pwm
    cur = data[0x198FC : 0x198FC + len(old_ladder)]
    if cur == new_ladder:
        results.append(("FSC ladder", "already"))
    elif cur == old_ladder:
        data[0x198FC : 0x198FC + len(old_ladder)] = new_ladder
        results.append(("FSC ladder", "patched"))
    else:
        raise SystemExit(
            "FSC ladder: unexpected bytes at 0x198fc: "
            f"got {cur.hex()} expected {old_ladder.hex()}"
        )

    return bytes(data), results


def verify_output(stock, image, headers, root_h, lib_path, new_lib, root_balance):
    """Re-read the finished image and prove only the intended bytes changed."""
    if len(image) != len(stock):
        raise SystemExit("verify: image size changed")
    for h in find_fmh_headers(image):
        if sum(image[h["off"] : h["off"] + 64]) & 0xFF:
            raise SystemExit(f"verify: FMH {h['name']} does not balance")

    old_fs = Cramfs(bytearray(stock), root_h["payload"], root_h["size"])
    new_fs = Cramfs(image, root_h["payload"], root_h["size"])
    old_files = dict(old_fs.walk_dir())
    new_files = dict(new_fs.walk_dir())
    if old_files.keys() != new_files.keys():
        raise SystemExit("verify: cramfs directory tree changed")
    wanted = "/" + lib_path.strip("/")
    node = new_files[wanted]
    if new_fs.read_file(node) != new_lib:
        raise SystemExit("verify: library in output is not the patched library")
    crc_field = bytes(new_fs.buf[0x20:0x24])
    new_fs.buf[0x20:0x24] = bytes(4)
    if struct.pack("<I", zlib.crc32(new_fs.buf[: new_fs.size]) & 0xFFFFFFFF) != crc_field:
        raise SystemExit("verify: cramfs CRC does not match")

    payload = root_h["payload"]
    root_crc = zlib.crc32(image[payload : payload + new_fs.size]) & 0xFFFFFFFF
    if u32(image, root_h["off"] + 0x32) != root_crc:
        raise SystemExit("verify: root FMH CRC does not match its payload")
    for h in headers:
        if h["type"] != 2:
            continue
        skip = set(range(h["off"] + 0x32, h["off"] + 0x36)) | {h["off"] + 0x17}
        crc = zlib.crc32(bytes(b for i, b in enumerate(image) if i not in skip)) & 0xFFFFFFFF
        if u32(image, h["off"] + 0x32) != crc:
            raise SystemExit("verify: image CRC does not match")

    # Everything outside the library's data extent and the checksum fields
    # must be byte-identical to the input.
    blocks = (node["size"] + 4095) // 4096
    table = old_files[wanted]["offset"] << 2
    old_ends = struct.unpack_from("<" + "I" * blocks, old_fs.buf, table)
    base = root_h["payload"]
    allowed = [(base + table, base + old_ends[-1]), (base + 0x20, base + 0x24)]
    off = root_h["off"]
    allowed += [(off + 0x32, off + 0x36), (off + root_balance, off + root_balance + 1)]
    for h in headers:
        if h["type"] == 2:
            allowed += [(h["off"] + 0x32, h["off"] + 0x36), (h["off"] + 0x17, h["off"] + 0x18)]
    if len(image) != len(stock):
        raise SystemExit("verify: size mismatch")
    changed = [i for i in range(len(image)) if image[i] != stock[i]]
    for i in changed:
        if not any(a <= i < b for a, b in allowed):
            raise SystemExit(f"verify: unexpected change at 0x{i:x}")


def main():
    ap = argparse.ArgumentParser(
        description="Patch Dell VEP4600 BMC .ima for Fan5 support and FSC ladder changes."
    )
    ap.add_argument("input_ima", type=Path)
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("--rise", default="30 35 40 46 255")
    ap.add_argument("--decline", default="27 32 37 43 255")
    ap.add_argument("--pwm", default="20 30 45 65 100")
    ap.add_argument("--library", default=LIB_PATH)
    ap.add_argument(
        "--mode",
        choices=("five-fan", "gates"),
        default="five-fan",
        help="five-fan: run the vendor's five-fan path (Fan5 counted in failure "
        "detection), drop the ladder jump hold, linear CPU zone. "
        "gates: the original five gate bypasses only",
    )
    ap.add_argument(
        "--cpu-liner",
        default="60 85 55 80 20 100",
        help="five-fan mode: CPU zone as 'rise_head rise_tail fall_head fall_tail "
        "pwm_head pwm_tail' (C, C, C, C, %%, %%); 'off' keeps the stock PID",
    )
    ap.add_argument(
        "--legacy-root-checksum",
        action="store_true",
        help="balance the root FMH through byte +0x31 as the original script did "
        "(alters the load address field); only for reproducing its output",
    )
    ap.add_argument(
        "--allow-unknown-input",
        action="store_true",
        help="patch an input whose SHA-256 is not Dell's stock 2.30 image",
    )
    args = ap.parse_args()

    rise = parse_ladder(args.rise, "--rise")
    decline = parse_ladder(args.decline, "--decline")
    pwm = parse_ladder(args.pwm, "--pwm")
    validate_ladder(rise, decline, pwm, floor=20)
    cpu_liner = None
    if args.mode == "five-fan" and args.cpu_liner != "off":
        try:
            vals = [int(x, 0) for x in args.cpu_liner.replace(",", " ").split()]
        except ValueError:
            vals = []
        if len(vals) != 6 or any(v < 0 or v > 255 for v in vals):
            raise SystemExit("--cpu-liner needs six byte values or 'off'")
        validate_cpu_liner(vals, floor=20)
        cpu_liner = bytes(vals)

    if args.output.resolve() == args.input_ima.resolve() or (
        args.output.exists() and args.output.samefile(args.input_ima)
    ):
        raise SystemExit("output must not be the input file")
    stock = args.input_ima.read_bytes()
    in_sha = hashlib.sha256(stock).hexdigest()
    if in_sha != STOCK_IMA_SHA256 and not args.allow_unknown_input:
        raise SystemExit(
            f"input sha256 {in_sha} is not Dell's stock 2.30 image; "
            "pass --allow-unknown-input to patch it anyway"
        )
    image = bytearray(stock)
    headers = find_fmh_headers(image)
    root_headers = [h for h in headers if h["name"] == "root"]
    if len(root_headers) != 1:
        raise SystemExit(f"expected one root FMH, found {len(root_headers)}")
    root_h = root_headers[0]

    fs = Cramfs(image, root_h["payload"], root_h["size"])
    node = fs.find(args.library)
    if node is None:
        raise SystemExit(f"not found in cramfs: {args.library}")

    old_lib = fs.read_file(node)
    new_lib, patch_results = patch_library(old_lib, rise, decline, pwm, args.mode, cpu_liner)
    old_span, new_span, zlevel = fs.replace_file_same_size(node, new_lib)
    old_cramfs_crc, new_cramfs_crc = fs.update_crc()
    root_balance = FMH_LEGACY_ROOT_BALANCE if args.legacy_root_checksum else FMH_HEADER_CHECKSUM
    old_root_crc, new_root_crc = update_root_fmh(image, root_h, fs.size, root_balance)
    yafu_name, old_yafu_crc, new_yafu_crc = update_image_yafu_crc(image, headers)

    verify_output(stock, image, headers, root_h, args.library, new_lib, root_balance)
    args.output.write_bytes(image)

    print(f"input:  {args.input_ima}")
    print(f"output: {args.output}")
    print(f"sha256: {hashlib.sha256(image).hexdigest()}")
    print(f"root payload: 0x{root_h['payload']:x}, root used size: 0x{fs.size:x}")
    print(f"library: {args.library}, size: {len(new_lib)}")
    for label, status in patch_results:
        print(f"{label}: {status}")
    print(f"compressed library span: old={old_span} new={new_span} zlib_level={zlevel}")
    print(f"cramfs crc: 0x{old_cramfs_crc:08x} -> 0x{new_cramfs_crc:08x}")
    print(f"root FMH crc: 0x{old_root_crc:08x} -> 0x{new_root_crc:08x}")
    print(f"{yafu_name} image crc: 0x{old_yafu_crc:08x} -> 0x{new_yafu_crc:08x}")


if __name__ == "__main__":
    main()
