"""Minimal, harmless executable headers built with struct: they parse correctly but contain no code."""

from __future__ import annotations

import struct
from collections.abc import Sequence

# ----------------------------------------------------------------------------- PE32


def build_pe(
    imports: dict[str, list[str]] | None = None,
    *,
    section_name: bytes = b".text",
    section_payload: bytes = b"",
    executable: bool = True,
    entry_in_section: bool = True,
) -> bytes:
    imports = imports or {}
    file_align, sect_va, raw_ptr = 0x200, 0x1000, 0x200
    idata, import_rva, import_size = _pe_imports(imports, sect_va)
    body = idata + section_payload
    raw_size = -(-max(len(body), 1) // file_align) * file_align
    body = body.ljust(raw_size, b"\x00")

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    entry = sect_va + len(idata) if entry_in_section else 0x9000
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B,
        14,
        0,
        raw_size,
        0,
        0,
        entry,
        sect_va,
        sect_va,
        0x400000,
        sect_va,
        file_align,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        sect_va + raw_size,
        0x200,
        0,
        2,
        0,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 8, import_rva, import_size)
    chars = 0x60000020 if executable else 0x40000040
    section = struct.pack("<8sIIIIIIHHI", section_name, raw_size, sect_va, raw_size, raw_ptr, 0, 0, 0, 0, chars)
    header = (bytes(dos) + b"PE\x00\x00" + coff + opt + bytes(dirs) + section).ljust(raw_ptr, b"\x00")
    return header + body


def _pe_imports(imports: dict[str, list[str]], base_rva: int) -> tuple[bytes, int, int]:
    if not imports:
        return b"", 0, 0
    n = len(imports)
    desc_size = 20 * (n + 1)
    thunk_blocks = [4 * (len(funcs) + 1) for funcs in imports.values()]
    names_start = desc_size + 2 * sum(thunk_blocks)
    names = bytearray()
    hint_rvas: list[list[int]] = []
    dll_rvas: list[int] = []
    for dll, funcs in imports.items():
        rvas = []
        for func in funcs:
            rvas.append(base_rva + names_start + len(names))
            entry = struct.pack("<H", 0) + func.encode() + b"\x00"
            names += entry + (b"\x00" if len(entry) % 2 else b"")
        hint_rvas.append(rvas)
        dll_rvas.append(base_rva + names_start + len(names))
        names += dll.encode() + b"\x00"
    descriptors = bytearray()
    thunks = bytearray()
    offset = desc_size
    for i in range(n):
        ilt = offset
        iat = offset + thunk_blocks[i]
        descriptors += struct.pack("<IIIII", base_rva + ilt, 0, 0, dll_rvas[i], base_rva + iat)
        block = b"".join(struct.pack("<I", r) for r in hint_rvas[i]) + b"\x00\x00\x00\x00"
        thunks += block + block
        offset += 2 * thunk_blocks[i]
    descriptors += b"\x00" * 20
    return bytes(descriptors + thunks + names), base_rva, desc_size


# ----------------------------------------------------------------------------- ELF64


def build_elf(
    *,
    imports: Sequence[str] = (),
    exports: Sequence[str] = (),
    interp: str | None = None,
    strings: bytes = b"",
    no_sections: bool = False,
    payload: bytes = b"",
) -> bytes:
    dynstr = bytearray(b"\x00")
    syms = bytearray(24)  # null symbol
    for name, defined in [(n, False) for n in imports] + [(n, True) for n in exports]:
        off = len(dynstr)
        dynstr += name.encode() + b"\x00"
        syms += struct.pack("<IBBHQQ", off, 0x12, 0, 1 if defined else 0, 0, 0)
    shstrtab = b"\x00.dynstr\x00.dynsym\x00.shstrtab\x00"
    interp_bytes = (interp.encode() + b"\x00") if interp else b""

    phnum = 1 if interp else 0
    data_start = 64 + 56 * phnum
    blob = bytearray()
    interp_off = data_start + len(blob)
    blob += interp_bytes
    dynstr_off = data_start + len(blob)
    blob += dynstr
    dynsym_off = data_start + len(blob)
    blob += syms
    shstr_off = data_start + len(blob)
    blob += shstrtab
    blob += strings + payload
    sh_off = data_start + len(blob)

    sections = bytearray(64)  # SHT_NULL
    sections += struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sections += struct.pack("<IIQQQQIIQQ", 9, 11, 0, 0, dynsym_off, len(syms), 1, 1, 8, 24)
    sections += struct.pack("<IIQQQQIIQQ", 17, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    shnum, shoff, shstrndx = (0, 0, 0) if no_sections else (4, sh_off, 3)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, 0x3E, 1, 0, 64 if phnum else 0, shoff, 0, 64, 56, phnum, 64, shnum, shstrndx
    )
    phdrs = b""
    if interp:
        phdrs = struct.pack("<IIQQQQQQ", 3, 4, interp_off, 0, 0, len(interp_bytes), len(interp_bytes), 1)
    out = header + phdrs + bytes(blob)
    return out if no_sections else out + bytes(sections)


# ----------------------------------------------------------------------------- Mach-O 64


def build_macho(
    *,
    imports: Sequence[str] = (),
    dylibs: Sequence[str] = (),
    signed: bool = False,
    text_payload: bytes = b"\x00" * 64,
) -> bytes:
    cmds = bytearray()
    ncmds = 0
    # LC_SEGMENT_64 __TEXT with one __text section; its file offset is patched once layout is known.
    seg = bytearray(struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 0, 0, 0, 0, 5, 5, 1, 0))
    sect_index = len(cmds) + len(seg)
    seg += struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0, len(text_payload), 0, 0, 0, 0, 0, 0, 0, 0)
    cmds += seg
    ncmds += 1
    for path in dylibs:
        name = path.encode() + b"\x00"
        size = -(-(24 + len(name)) // 8) * 8
        cmds += struct.pack("<IIIIII", 0xC, size, 24, 0, 0, 0) + name.ljust(size - 24, b"\x00")
        ncmds += 1
    if signed:
        cmds += struct.pack("<IIII", 0x1D, 16, 0, 0)
        ncmds += 1
    symtab_index = len(cmds)
    cmds += struct.pack("<IIIIII", 0x2, 24, 0, 0, 0, 0)
    ncmds += 1

    header_size = 32
    data_start = header_size + len(cmds)
    strtab = bytearray(b"\x00")
    nlist = bytearray()
    for name in imports:
        nlist += struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0, 0)  # N_UNDF | N_EXT
        strtab += name.encode() + b"\x00"
    text_off = data_start
    sym_off = text_off + len(text_payload)
    str_off = sym_off + len(nlist)
    struct.pack_into("<I", cmds, sect_index + 48, text_off)
    struct.pack_into("<IIII", cmds, symtab_index + 8, sym_off, len(imports), str_off, len(strtab))
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, ncmds, len(cmds), 0, 0)
    return header + bytes(cmds) + text_payload + bytes(nlist) + bytes(strtab)


def build_fat(*slices: bytes) -> bytes:
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    offset = -(-(8 + 20 * len(slices)) // 4096) * 4096
    arch = bytearray()
    body = bytearray()
    for sl in slices:
        arch += struct.pack(">iiIII", 0x01000007, 3, offset + len(body), len(sl), 12)
        body += sl.ljust(-(-len(sl) // 4096) * 4096, b"\x00")
    return (header + bytes(arch)).ljust(offset, b"\x00") + bytes(body)
