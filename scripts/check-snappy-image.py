#!/usr/bin/env python3
"""Validate the actual Cargo-linked CRC table and a one-byte negative control.

ELF checker adapted from NyxFoundation/snappy-asm dcfb327, tests/x86-64/check_table_image.py.
MIT, copyright Nyx Foundation. Expected bytes come from the checksum-verified
producer assembly; producer CI independently compares them with Lean emission.
"""
import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

@dataclass(frozen=True)
class Symbol:
    value: int
    size: int
    section: int


class Elf:
    def __init__(self, path):
        self.path = path
        self.data = path.read_bytes()
        header = struct.unpack_from("<16sHHIQQQIHHHHHH", self.data)
        assert header[0][:6] == b"\x7fELF\x02\x01" and header[2] == 62
        assert header[1] == 3, "expected PIE or shared ELF"
        self.sections = [struct.unpack_from("<IIQQQQIIQQ", self.data, header[6] + i * header[11])
                         for i in range(header[12])]
        self.segments = [struct.unpack_from("<IIQQQQQQ", self.data, header[5] + i * header[9])
                         for i in range(header[10])]

    def symbols(self, section):
        strings = self.sections[section[6]]
        names = self.data[strings[4]:strings[4] + strings[5]]
        assert section[9] == 24
        for at in range(section[4], section[4] + section[5], 24):
            name, _, _, index, value, size = struct.unpack_from("<IBBHQQ", self.data, at)
            end = names.index(b"\0", name)
            yield names[name:end].decode(), Symbol(value, size, index)

    def symbol(self, name):
        matches = [symbol for section in self.sections if section[1] == 2
                   for key, symbol in self.symbols(section) if key == name]
        assert len(matches) == 1, (name, matches)
        return matches[0]

    def offset(self, symbol):
        section = self.sections[symbol.section]
        assert section[3] <= symbol.value and symbol.value + symbol.size <= section[3] + section[5]
        return section[4] + symbol.value - section[3]

    def readonly(self, symbol):
        assert not self.sections[symbol.section][2] & 1, "table section is writable"
        segments = [p for p in self.segments if p[0] == 1 and
                    p[3] <= symbol.value and symbol.value + symbol.size <= p[3] + p[6]]
        assert len(segments) == 1 and segments[0][1] & 4 and not segments[0][1] & 2

    def no_image_relocations(self, function, table):
        for section in self.sections:
            if section[1] == 6:
                for at in range(section[4], section[4] + section[5], 16):
                    tag, value = struct.unpack_from("<qQ", self.data, at)
                    assert tag != 22 and not (tag == 30 and value & 4), "text relocation"
            if section[1] not in (4, 9):
                continue
            symbols = list(self.symbols(self.sections[section[6]]))
            for at in range(section[4], section[4] + section[5], section[9]):
                address, info = struct.unpack_from("<QQ", self.data, at)
                for symbol in (function, table):
                    assert not symbol.value <= address < symbol.value + symbol.size
                assert symbols[info >> 32][1] not in (function, table), "runtime symbol relocation"


def check_bytes(elf, name, expected):
    table = elf.symbol(name)
    assert table.size == len(expected) == 16384, "table size"
    offset = elf.offset(table)
    assert elf.data[offset:offset + table.size] == expected, "linked table differs from Lean"
    return table


def check_image(path, names, expected):
    elf = Elf(path)
    function, table_name = names
    table = check_bytes(elf, table_name, expected)
    code = elf.symbol(function)
    assert code.value + code.size == table.value, "table does not follow the emitted Program"
    elf.readonly(table)
    elf.no_image_relocations(code, table)
    disassembly = subprocess.check_output(
        ["objdump", "-d", f"--disassemble={function}", str(path)], text=True)
    address = re.findall(r"lea\s+[^\n]*\(%rip\),%r8\s+#\s*([0-9a-f]+)", disassembly)
    assert len(address) == 1 and int(address[0], 16) == table.value, "RIP address differs from table"
    changed = bytearray(elf.data)
    changed[elf.offset(table) + 16383] ^= 1
    mutant = path.with_name(path.name + "-mutant")
    mutant.write_bytes(changed)
    try:
        check_bytes(Elf(mutant), table_name, expected)
    except AssertionError as error:
        assert "differs from Lean" in str(error)
    else:
        raise AssertionError("one-byte table mutation survived")
    return code, table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    source = (Path(__file__).resolve().parents[1] /
              "crates/verity-snappy-sys/vendor/masked-crc32c.s").read_text()
    table = re.findall(r"^\.type (\w+), @object$", source, re.M)
    function = re.findall(r"^\.globl (\w+)$", source, re.M)[0]
    assert len(table) == 1
    expected = bytes(int(value.strip()) for line in source.splitlines()
                     if line.startswith(".byte ") for value in line[6:].split(","))
    with tempfile.TemporaryDirectory(prefix="verity-snappy-image-") as directory:
        copy = Path(directory) / "consumer"
        shutil.copyfile(args.image, copy)
        check_image(copy, (function, table[0]), expected)
    print("Cargo-linked table: 16384 bytes, read-only, RIP address, no relocations; mutant rejected")


if __name__ == "__main__":
    main()
