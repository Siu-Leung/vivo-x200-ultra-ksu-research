#!/usr/bin/env python3
"""解析 vendor_boot.img → 提取 vendor_ramdisk → 解 LZ4-legacy → 遍历 cpio → 定位 vr.ko → 读出 tagA/tagB。

实测对象：vivo X200 Ultra (PD2454 / V2454A)，vendor_boot v4，内核 6.6.89-android15-8。

用法：
    python3 vendor_boot_study.py <vendor_boot.img> [--save-vrko vr.ko]

依赖：仅标准库；可选 capstone（做反汇编校验，没有也能跑）。
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

LZ4_LEGACY_MAGIC = bytes.fromhex('02214c18')


def align_up(value: int, alignment: int) -> int:
    """向上对齐到 alignment。"""
    return (value + alignment - 1) // alignment * alignment


def parse_vendor_boot_header(img: bytes) -> dict:
    """解析 VNDRBOOT v3/v4 头字段（AOSP vendor_boot_img_hdr_v3/v4 布局）。"""
    if img[:8] != b'VNDRBOOT':
        raise ValueError(f'not a vendor_boot image: magic={img[:8]!r}')
    header_version, page_size = struct.unpack_from('<II', img, 8)
    kernel_addr, ramdisk_addr = struct.unpack_from('<II', img, 0x10)
    vendor_ramdisk_size = struct.unpack_from('<I', img, 0x18)[0]
    kernel_cmdline = img[0x1c:0x1c + 2048].split(b'\0', 1)[0]
    tags_addr = struct.unpack_from('<I', img, 0x81c)[0]
    header_size = struct.unpack_from('<I', img, 0x830)[0]
    dtb_size = struct.unpack_from('<I', img, 0x834)[0]
    dtb_addr = struct.unpack_from('<Q', img, 0x838)[0]
    table_size, table_num, entry_size, bootconfig_size = struct.unpack_from('<IIII', img, 0x840)
    return {
        'header_version': header_version,
        'page_size': page_size,
        'kernel_addr': kernel_addr,
        'ramdisk_addr': ramdisk_addr,
        'vendor_ramdisk_size': vendor_ramdisk_size,
        'tags_addr': tags_addr,
        'header_size': header_size,
        'dtb_size': dtb_size,
        'dtb_addr': dtb_addr,
        'table_size': table_size,
        'table_num': table_num,
        'entry_size': entry_size,
        'bootconfig_size': bootconfig_size,
        'kernel_cmdline': kernel_cmdline,
    }


def unpack_lz4_legacy(data: bytes) -> bytes:
    """解压 Android vendor_ramdisk 的 LZ4-legacy 多块格式（magic 0x184C2102）。"""
    if data[:4] != LZ4_LEGACY_MAGIC:
        return data  # 不是 LZ4，按原样返回（可能是未压缩 cpio）
    out = bytearray()
    pos = 4
    while pos + 4 <= len(data):
        block_size = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        if block_size == 0 or block_size > 8 * 1024 * 1024 or pos + block_size > len(data):
            break
        end = pos + block_size
        block = bytearray()
        while pos < end:
            token = data[pos]
            pos += 1
            literal_len = token >> 4
            if literal_len == 15:
                while True:
                    extra = data[pos]
                    pos += 1
                    literal_len += extra
                    if extra != 255:
                        break
            block.extend(data[pos:pos + literal_len])
            pos += literal_len
            if pos >= end:
                break
            match_offset = struct.unpack_from('<H', data, pos)[0]
            pos += 2
            match_len = (token & 0x0F) + 4
            if (token & 0x0F) == 15:
                while True:
                    extra = data[pos]
                    pos += 1
                    match_len += extra
                    if extra != 255:
                        break
            start = len(block) - match_offset
            for i in range(match_len):
                block.append(block[start + i])
        out.extend(block)
    return bytes(out)


def cpio_entries(data: bytes):
    """遍历 cpio newc (070701) 条目，产出 (name, data_offset, size)。"""
    pos = 0
    while pos + 110 <= len(data):
        if data[pos:pos + 6] != b'070701':
            break
        header = data[pos:pos + 110].decode('latin1')
        hex_at = lambda off: int(header[off:off + 8], 16)
        filesize = hex_at(6 + 6 * 8)
        namesize = hex_at(6 + 11 * 8)
        name_start = pos + 110
        if namesize <= 0 or namesize > 4096 or name_start + namesize > len(data):
            break
        name = data[name_start:name_start + namesize - 1].decode('utf8', 'ignore')
        data_off = (name_start + namesize + 3) & ~3
        next_off = (data_off + filesize + 3) & ~3
        if name == 'TRAILER!!!':
            break
        if data_off + filesize > len(data):
            break
        yield name, data_off, filesize
        pos = next_off


def executable_sections(elf: bytes):
    """产出 ELF64 的可执行 PROGBITS 节区间 (start, end)。"""
    e_shoff = struct.unpack_from('<Q', elf, 0x28)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from('<HHH', elf, 0x3A)
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_type, sh_flags = struct.unpack_from('<IQ', elf, base + 4)
        sh_offset, sh_size = struct.unpack_from('<QQ', elf, base + 24)
        if sh_type == 1 and (sh_flags & 4) and sh_size >= 4:
            yield sh_offset, sh_offset + sh_size


def scan_tag_offsets(ko: bytes):
    """扫描 vr.ko：mrs xN, sp_el0 之后 8 条指令内 ldrb/strb [xN,#imm] 的字节偏移对。

    返回 (tagA, tagB, mrs_va) 或 None。实测 6.6 为 (6, 44)。
    """
    for start, end in executable_sections(ko):
        code = ko[start:end]
        n = len(code) // 4
        words = struct.unpack_from(f'<{n}I', code)
        for idx, insn in enumerate(words):
            if (insn & 0xFFFFFFE0) != 0xD5384100:  # mrs xN, sp_el0
                continue
            task_reg = insn & 0x1F
            tags = []
            for j in range(idx + 1, min(idx + 12, n)):
                x = words[j]
                op = x & 0xFFC00000
                if op not in (0x39000000, 0x39400000):  # ldrb/strb immediate
                    continue
                if ((x >> 5) & 0x1F) != task_reg:
                    continue
                imm = (x >> 10) & 0xFFF
                if 1 <= imm <= 255 and imm not in tags:
                    tags.append(imm)
            if len(tags) >= 2:
                return tags[0], tags[1], start + idx * 4
    return None


def describe(ko: bytes) -> dict:
    """提取 vr.ko 的 vermagic / srcversion / depends。"""
    out = {'vermagic': None, 'srcversion': None, 'depends': None}
    for field in ko.split(b'\0'):
        for key in out:
            if field.startswith(key.encode() + b'='):
                out[key] = field.split(b'=', 1)[1].decode('utf8', 'ignore')
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description='vendor_boot.img → vr.ko → tagA/tagB')
    ap.add_argument('image', help='vendor_boot.img 路径')
    ap.add_argument('--save-vrko', help='把找到的 vr.ko 保存到该路径')
    args = ap.parse_args()

    img = Path(args.image).read_bytes()
    info = parse_vendor_boot_header(img)
    print(f"VNDRBOOT v{info['header_version']} page_size={info['page_size']} "
          f"ramdisk_size={info['vendor_ramdisk_size']} header_size={info['header_size']}")

    start = align_up(info['header_size'], info['page_size'])
    ramdisk = img[start:start + info['vendor_ramdisk_size']]
    if not ramdisk:
        print('vendor_ramdisk empty', file=sys.stderr)
        return 2
    print(f"ramdisk @0x{start:x} len={len(ramdisk)} head={ramdisk[:16].hex()}")

    cpio = unpack_lz4_legacy(ramdisk)
    entries = list(cpio_entries(cpio))
    print(f'cpio entries={len(entries)} decoded={len(cpio)} bytes')

    found = 0
    for name, off, size in entries:
        if not name.endswith('vr.ko'):
            continue
        found += 1
        ko = cpio[off:off + size]
        meta = describe(ko)
        print(f'FOUND {name} size={size}')
        print(f'  vermagic  = {meta["vermagic"]}')
        print(f'  srcversion= {meta["srcversion"]}')
        print(f'  depends   = {meta["depends"]}')
        res = scan_tag_offsets(ko)
        if res:
            tag_a, tag_b, va = res
            print(f'  tagA={tag_a} (0x{tag_a:02x})  tagB={tag_b} (0x{tag_b:02x})  mrs@0x{va:x}')
        else:
            print('  tag offsets: NOT FOUND')
        if args.save_vrko:
            Path(args.save_vrko).write_bytes(ko)
            print(f'  saved -> {args.save_vrko}')
    if not found:
        print('vr.ko NOT FOUND')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
