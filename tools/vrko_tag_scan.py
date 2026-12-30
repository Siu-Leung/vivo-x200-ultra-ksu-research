#!/usr/bin/env python3
"""扫描 vivo vr.ko 的 tagA / tagB 字节偏移（只读，不修改文件）。

背景：vivo/iQOO 私有模块 vr.ko 会给每个来自 app 的 task 打两个标记字节
（实测 6.6 内核为 task+0x06 与 task+0x2c），持有 euid 0 的 task 退出时会被
sys_exit 探针杀掉。KSuRoot 等工具的载荷里把这组偏移当作编译期常量使用，
因此需要从本机 vendor_boot 里的 vr.ko 反推偏移。

判据（与 KSuRoot VrKoProbe 的 lead 相同）：
  找到 `mrs xN, sp_el0`（取当前 task），随后 8 条指令内出现对同一寄存器的
  `ldrb/strb Wt, [xN, #imm]` 立即数；前两个不同的字节偏移即 tagA / tagB。

用法：
    python3 vrko_tag_scan.py <vr.ko> [--disasm]
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path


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
    """按机器码特征扫描 vr.ko 的 (tagA, tagB, mrs 文件偏移)。找不到返回 None。"""
    for start, end in executable_sections(ko):
        code = ko[start:end]
        n = len(code) // 4
        words = struct.unpack_from(f'<{n}I', code)
        for idx, insn in enumerate(words):
            if (insn & 0xFFFFFFE0) != 0xD5384100:  # mrs xN, sp_el0
                continue
            task_reg = insn & 0x1F
            tags: list[int] = []
            for j in range(idx + 1, min(idx + 12, n)):
                x = words[j]
                op = x & 0xFFC00000
                if op not in (0x39000000, 0x39400000):  # ldrb/strb imm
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
    """提取 modinfo 中的 vermagic / srcversion / depends。"""
    out = {'vermagic': None, 'srcversion': None, 'depends': None}
    for field in ko.split(b'\0'):
        for key in out:
            if field.startswith(key.encode() + b'='):
                out[key] = field.split(b'=', 1)[1].decode('utf8', 'ignore')
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description='vivo vr.ko tagA/tagB offset scanner')
    ap.add_argument('ko', help='vr.ko path')
    ap.add_argument('--disasm', action='store_true', help='also disassemble around mrs (needs capstone)')
    args = ap.parse_args()

    ko = Path(args.ko).read_bytes()
    meta = describe(ko)
    print(f'vermagic  = {meta["vermagic"]}')
    print(f'srcversion= {meta["srcversion"]}')
    print(f'depends   = {meta["depends"]}')
    res = scan_tag_offsets(ko)
    if not res:
        print('tag offsets: NOT FOUND')
        return 1
    tag_a, tag_b, off = res
    print(f'tagA={tag_a} (0x{tag_a:02x})  tagB={tag_b} (0x{tag_b:02x})  mrs@0x{off:x}')
    if args.disasm:
        try:
            from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
        except ImportError:
            print('capstone not installed; skip disasm')
            return 0
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        md.skipdata = True
        for ins in md.disasm(ko[off:off + 48], off):
            print(f'  {ins.address:#06x}: {ins.mnemonic} {ins.op_str}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
