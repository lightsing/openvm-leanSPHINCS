#!/usr/bin/env python3
"""Inspect executable RISC-V sections; counts are STATIC opcode sites, not executions."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def inspect(path):
    data = Path(path).read_bytes()
    if data[:6] != b'\x7fELF\x01\x01' or struct.unpack_from('<H', data, 18)[0] != 243:
        raise ValueError('expected little-endian ELF32 RISC-V')
    shoff = struct.unpack_from('<I', data, 32)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 46)
    sections = [struct.unpack_from('<10I', data, shoff + i * shentsize) for i in range(shnum)]
    names = data[sections[shstrndx][4]:][:sections[shstrndx][5]]
    sites, symbols = [], []
    for section in sections:
        name, typ, flags, addr, offset, size, link, _, _, entsize = section
        section_name = names[name:].split(b'\0', 1)[0].decode()
        if typ == 1 and flags & 4:  # SHT_PROGBITS, SHF_EXECINSTR
            for pos in range(offset, offset + size - 3, 4):
                word = struct.unpack_from('<I', data, pos)[0]
                if word & 0x7f == 0x0b and (word >> 12) & 7 == 4 and word >> 25 == 0:
                    sites.append({'section': section_name, 'address': hex(addr + pos - offset), 'word': hex(word)})
        if typ == 2 and entsize:  # SHT_SYMTAB
            strings = data[sections[link][4]:][:sections[link][5]]
            for pos in range(offset, offset + size, entsize):
                string_offset = struct.unpack_from('<I', data, pos)[0]
                symbol = strings[string_offset:].split(b'\0', 1)[0].decode(errors='replace')
                if 'keccak' in symbol.lower():
                    symbols.append(symbol)
    return {'elf_sha256': hashlib.sha256(data).hexdigest(), 'static_keccak_opcode_sites': sites,
            'keccak_symbols': symbols, 'note': 'Static sites only; not dynamic invocation counts.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('--mode', choices=['software', 'native-hook', 'full-native'], required=True)
    args = parser.parse_args()
    result = inspect(args.elf)
    assert bool(result['static_keccak_opcode_sites']) == (args.mode != 'software'), result
    # Pinned, unstripped/LTO builds preserve the instantiated software
    # permutation name, while dead full-native software hashing is eliminated.
    soft = [s for s in result['keccak_symbols'] if 'backends4soft' in s and 'keccak_p' in s]
    result['software_permutation_symbols'] = soft
    assert bool(soft) == (args.mode != 'full-native'), result
    print(json.dumps(result, indent=2))
