#!/usr/bin/env python3
"""Validate HomeRelay Linux static ELF artifacts without external binutils.

Usage:
  validate-elf.py <elf-path> <armv7|x86_64>

Exits 0 only when every required property holds; any read/parse error or
property mismatch exits non-zero.  Only Python's standard library is used so
this works on hosts that lack binutils readelf/llvm-readelf.
"""
import struct
import sys

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
DT_NULL = 0
DT_NEEDED = 1

EM_ARM = 40
EM_X86_64 = 62

EF_ARM_EABIMASK = 0xFF000000
EF_ARM_EABI_VER5 = 0x05000000
EF_ARM_ABI_FLOAT_SOFT = 0x00000200
EF_ARM_ABI_FLOAT_HARD = 0x00000400


class ValidationError(Exception):
    pass


def fail(msg):
    raise ValidationError(msg)


def parse_elf(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        fail(f"无法读取 ELF 文件 {path}: {e}")
    if len(data) < 52:
        fail(f"文件过短 ({len(data)} bytes)，不是有效 ELF")
    if data[:4] != b"\x7fELF":
        fail("ELF magic 不匹配 (缺少 \\x7fELF)")
    ei_class = data[4]
    ei_data = data[5]
    ei_version = data[6]
    if ei_class not in (1, 2):
        fail(f"非法 EI_CLASS={ei_class}")
    if ei_data != 1:
        fail(f"期望小端 ELF (EI_DATA=1)，实际 EI_DATA={ei_data}")
    if ei_version != 1:
        fail(f"非法 EI_VERSION={ei_version}")

    if ei_class == 1:
        hdr_fmt = "<HHIIIIIHHHHHH"
        hdr_size = 16 + struct.calcsize(hdr_fmt)
        if len(data) < hdr_size:
            fail("ELF32 头被截断")
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = \
            struct.unpack_from(hdr_fmt, data, 16)
        ph_fmt = "<IIIIIIII"
        ph_size = struct.calcsize(ph_fmt)
        dyn_fmt = "<II"
        dyn_size = struct.calcsize(dyn_fmt)
    else:
        hdr_fmt = "<HHIQQQIHHHHHH"
        hdr_size = 16 + struct.calcsize(hdr_fmt)
        if len(data) < hdr_size:
            fail("ELF64 头被截断")
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = \
            struct.unpack_from(hdr_fmt, data, 16)
        ph_fmt = "<IIQQQQQQ"
        ph_size = struct.calcsize(ph_fmt)
        dyn_fmt = "<QQ"
        dyn_size = struct.calcsize(dyn_fmt)

    if e_phentsize != ph_size:
        fail(f"e_phentsize={e_phentsize} 与 ELF{32 if ei_class == 1 else 64} 预期 {ph_size} 不符")
    if e_phnum == 0xFFFF:
        fail("暂不支持 PN_XNUM 扩展程序头数量")
    if e_phoff == 0 and e_phnum != 0:
        fail("e_phoff=0 但程序头数量非零")
    ph_end = e_phoff + e_phentsize * e_phnum
    if e_phnum and ph_end > len(data):
        fail("程序头表超出文件末尾（文件可能被截断）")

    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        fields = struct.unpack_from(ph_fmt, data, off)
        if ei_class == 1:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = fields
        else:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = fields
        if p_filesz and p_offset + p_filesz > len(data):
            fail(f"程序头 #{i} 段超出文件末尾 (offset={p_offset}, filesz={p_filesz}, size={len(data)})")
        phdrs.append({
            "type": p_type,
            "offset": p_offset,
            "filesz": p_filesz,
            "memsz": p_memsz,
            "flags": p_flags,
        })

    has_interp = any(p["type"] == PT_INTERP for p in phdrs)
    needed = []
    has_dynamic = False
    for p in phdrs:
        if p["type"] != PT_DYNAMIC:
            continue
        has_dynamic = True
        seg = data[p["offset"]:p["offset"] + p["filesz"]]
        if len(seg) < dyn_size:
            fail("PT_DYNAMIC 段过短")
        for off in range(0, len(seg) - dyn_size + 1, dyn_size):
            tag, val = struct.unpack_from(dyn_fmt, seg, off)
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                needed.append(val)
    # A DT_NEEDED tag is sufficient to fail; the string table is not needed
    # for gate purposes, but report the count and raw offsets.
    return {
        "path": path,
        "size": len(data),
        "class": ei_class,
        "machine": e_machine,
        "type": e_type,
        "flags": e_flags,
        "phnum": e_phnum,
        "has_interp": has_interp,
        "has_dynamic": has_dynamic,
        "needed": needed,
    }


def validate(path, kind):
    info = parse_elf(path)
    if kind == "armv7":
        if info["class"] != 1:
            fail(f"ARM 制品必须为 ELF32，实际 EI_CLASS={info['class']}")
        if info["machine"] != EM_ARM:
            fail(f"ARM 制品 Machine 必须为 EM_ARM(40)，实际 {info['machine']}")
        flags = info["flags"]
        eabi = flags & EF_ARM_EABIMASK
        if eabi != EF_ARM_EABI_VER5:
            fail(f"ARM 制品必须为 EABI5 (flags&0xff000000=0x05000000)，实际 0x{eabi:08x} (e_flags=0x{flags:08x})")
        if not (flags & EF_ARM_ABI_FLOAT_HARD):
            fail(f"ARM 制品缺少 EF_ARM_ABI_FLOAT_HARD(0x400)，e_flags=0x{flags:08x}")
        if flags & EF_ARM_ABI_FLOAT_SOFT:
            fail(f"ARM 制品同时置位 EF_ARM_ABI_FLOAT_SOFT(0x200)，e_flags=0x{flags:08x}")
    elif kind == "x86_64":
        if info["class"] != 2:
            fail(f"x86_64 制品必须为 ELF64，实际 EI_CLASS={info['class']}")
        if info["machine"] != EM_X86_64:
            fail(f"x86_64 制品 Machine 必须为 EM_X86_64(62)，实际 {info['machine']}")
    else:
        fail(f"未知目标类型 {kind}")

    if info["has_interp"]:
        fail("发现 PT_INTERP 动态解释器，不是静态链接")
    if info["needed"]:
        fail(f"发现 DT_NEEDED 动态依赖 ({len(info['needed'])} 项)，不是静态链接")

    cls = "ELF32" if info["class"] == 1 else "ELF64"
    machine = "EM_ARM" if info["machine"] == EM_ARM else (
        "EM_X86_64" if info["machine"] == EM_X86_64 else f"EM_{info['machine']}")
    extra = ""
    if kind == "armv7":
        extra = " EABI5=yes EF_ARM_ABI_FLOAT_HARD=yes"
    print(
        f"OK {path}: {cls} LSB {machine}({info['machine']}) type={info['type']} "
        f"flags=0x{info['flags']:08x}{extra} PT_INTERP={'yes' if info['has_interp'] else 'no'} "
        f"PT_DYNAMIC={'yes' if info['has_dynamic'] else 'no'} DT_NEEDED={len(info['needed'])} "
        f"STATIC=yes size={info['size']}"
    )


def main():
    if len(sys.argv) != 3:
        print(f"用法: {sys.argv[0]} <elf-path> <armv7|x86_64>", file=sys.stderr)
        return 2
    try:
        validate(sys.argv[1], sys.argv[2])
    except ValidationError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # 解析工具本身异常也必须非零退出
        print(f"ERROR: ELF 校验工具异常: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
