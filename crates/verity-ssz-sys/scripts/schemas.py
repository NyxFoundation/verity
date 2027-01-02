#!/usr/bin/env python3
"""Write the SSZ declarations of `verity_types::beacon` in ssz-gen's text form.

The Rust source is the one place a container is written down, so this reads it: fields and
their order from the structs, each fork's fields and `active_fields` from the `layout!`
invocations, limits from `Limited<_, N>` and the preset constants. Anything it does not
recognise is an error, never a guess.

    schemas.py          write schemas.txt, and src/state_fields.rs: which declaration each
                        field of the beacon state is hashed with
    schemas.py --check  exit 1 when either file is not what would be written
"""

import re
import sys
from pathlib import Path

CRATE = Path(__file__).resolve().parent.parent
SOURCE = CRATE.parent / "verity-types" / "src" / "beacon"

# The containers whose layout depends on the fork, by the prefix of their `layout!` names.
FORKS = {"gloas": "Gloas", "heze": "Heze"}

INTEGERS = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "Slot": 8, "ValidatorIndex": 8}


def fail(message):
    sys.exit(f"schemas.py: {message}")


def strip_comments(text):
    return re.sub(r"//[^\n]*", "", text)


def closing(text, start):
    """The index of the bracket that closes the one at `start`."""
    pairs = {"{": "}", "(": ")", "[": "]", "<": ">"}
    opening, close, depth = text[start], pairs[text[start]], 0
    for i in range(start, len(text)):
        if text[i] == opening:
            depth += 1
        elif text[i] == close:
            depth -= 1
            if depth == 0:
                return i
    fail(f"unbalanced {opening!r}: {text[start:start + 60]!r}")


def split_top(text):
    """`text` at its top-level commas."""
    parts, depth, last = [], 0, 0
    for i, c in enumerate(text):
        if c in "<([{":
            depth += 1
        elif c in ">)]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[last:i])
            last = i + 1
    parts.append(text[last:])
    return [" ".join(p.split()) for p in parts if p.strip()]


def members(body):
    fields = []
    for part in split_top(body):
        match = re.fullmatch(r"(?:pub )?(\w+): (.+)", part)
        if not match:
            fail(f"not a field: {part!r}")
        fields.append(match.groups())
    return fields


class Source:
    def __init__(self):
        self.structs, self.layouts, self.aliases, self.constants = {}, {}, {}, {}
        for path in sorted(SOURCE.glob("*.rs")):
            if path.name == "layout.rs":
                continue
            # What follows `mod tests` declares nothing.
            self.read(strip_comments(path.read_text()).split("#[cfg(test)]")[0])

    def put(self, table, name, value):
        if table.get(name, value) != value:
            fail(f"{name} is declared twice")
        table[name] = value

    def read(self, text):
        for m in re.finditer(r"pub const (\w+): (?:usize|u64) = ([^;]+);", text):
            self.put(self.constants, m[1], m[2])
        for m in re.finditer(r"pub type (\w+) =((?:\[[^\]]*\]|[^;\[])+);", text):
            self.put(self.aliases, m[1], " ".join(m[2].split()))
        for m in re.finditer(r"((?:#\[[^\]]*(?:\[[^\]]*\])?[^\]]*\]\s*)*)pub struct (\w+) \{", text):
            body = text[m.end() : closing(text, m.end() - 1)]
            self.put(self.structs, m[2], (m[1], members(body)))
        for m in re.finditer(r"\blayout! \{", text):
            self.layout(text[m.end() : closing(text, m.end() - 1)])

    def layout(self, text):
        head = re.match(r"\s*(#\[ssz\(.*?\)\])\s*(\w+) of (\w+) \{", text, re.S)
        if not head:
            fail(f"not a layout: {text[:80]!r}")
        fields = members(text[head.end() : closing(text, head.end() - 1)])
        fork = next((f for f, p in FORKS.items() if head[2].startswith(p)), None)
        if fork is None:
            fail(f"{head[2]}: a fork without declarations here")
        self.put(self.layouts, (fork, head[3]), (head[1], fields))

    def number(self, text):
        text = text.strip().strip("{}").strip()

        def value(m):
            name = m[0].split("::")[-1]
            if name not in self.constants:
                fail(f"unknown constant {name}")
            return f"({self.number(self.constants[name])})"

        expression = re.sub(r"[A-Za-z]\w*(?:::\w+)*", value, text)
        if not re.fullmatch(r"[\d_ ()+*/<-]+", expression):
            fail(f"not a number: {text!r}")
        return eval(expression.replace("/", "//"), {"__builtins__": {}})  # digits and operators

    def forked(self, name):
        """Whether the declaration of a container depends on the fork."""
        if any(container == name for _, container in self.layouts):
            return True
        if name in self.structs:
            return any(self.forked(w) for _, t in self.structs[name][1] for w in re.findall(r"\w+", t))
        if name in self.aliases:
            return any(self.forked(w) for w in re.findall(r"\w+", self.aliases[name]))
        return False

    def desc(self, ty, fork):
        ty = ty.strip()
        if ty == "bool":
            return "bool"
        if ty == "Bytes32":
            return "(byteVector 32)"
        if ty in INTEGERS:
            return f"(uint {INTEGERS[ty]})"
        if m := re.fullmatch(r"\[u8; (.+)\]", ty):
            return f"(byteVector {self.number(m[1])})"
        if ty == "ProgressiveBitlist":
            return "(progressiveBitList none)"
        if m := re.fullmatch(r"(\w+)<(.+)>", ty, re.S):
            return self.generic(m[1], split_top(m[2]), fork, ty)
        if (fork, ty) in self.layouts:
            return self.container(*self.layouts[fork, ty], fork)
        if ty in self.structs:
            if any(container == ty for _, container in self.layouts):
                fail(f"{ty} has no layout for the fork {fork}")
            return self.container(*self.structs[ty], fork)
        if ty in self.aliases:
            return self.desc(self.aliases[ty], fork)
        fail(f"unknown type {ty!r}")

    def generic(self, head, args, fork, ty):
        if head == "SszVector" and len(args) == 2:
            return f"(vector {self.desc(args[0], fork)} {self.number(args[1])})"
        if head == "SszList" and len(args) == 2:
            if args[0] == "u8":
                return f"(byteList {self.number(args[1])})"
            return f"(list {self.desc(args[0], fork)} {self.number(args[1])})"
        if head == "SszBitvector" and len(args) == 1:
            return f"(bitVector {self.number(args[0])})"
        if head == "ProgressiveList" and len(args) == 1:
            return f"(progressiveList {self.desc(args[0], fork)} none)"
        if head == "Limited" and len(args) == 2:
            unlimited = self.desc(args[0], fork)
            if not unlimited.endswith(" none)"):
                fail(f"a limit on {args[0]}")
            return f"{unlimited[: -len('none)')]}{self.number(args[1])})"
        fail(f"unknown type {ty!r}")

    def active(self, attributes, fields):
        """The `active_fields` of a container, or `None` for an ordinary one."""
        marks = re.findall(r"#\[ssz\((.*?)\)\]", attributes, re.S)
        if not marks:
            return None
        mark = " ".join(" ".join(marks).split())
        m = re.fullmatch(r"progressive_container(?:, active_fields = \[([01, ]+)\])?", mark.rstrip(", "))
        if not m:
            fail(f"unknown attribute {mark!r}")
        active = re.sub(r"[, ]", "", m[1]) if m[1] else "1" * len(fields)
        if active.count("1") != len(fields):
            fail(f"{active} does not have {len(fields)} active fields")
        return active

    def container(self, attributes, fields, fork):
        inner = "".join(f" ({name} {self.desc(ty, fork)})" for name, ty in fields)
        active = self.active(attributes, fields)
        return f"(container{inner})" if active is None else f"(progressiveContainer {active}{inner})"

    def state_fields(self):
        """Per fork, the state's `active_fields` and its fields' names and declarations."""
        for fork in FORKS:
            attributes, fields = self.layouts[fork, "BeaconState"]
            yield fork, self.active(attributes, fields), [(n, self.desc(t, fork)) for n, t in fields]


# The fields of the beacon state whose trees are kept and updated. Their elements are
# hashed, not the fields, so they have no declaration.
KEPT = {"validators", "balances"}


def field_declarations(source):
    """A name per distinct declaration of a state field: that of the container itself when it
    is declared anyway, otherwise that of the first field with it."""
    names = {source.desc(name, None): name for name in TOP_LEVEL if not source.forked(name)}
    for _, _, fields in source.state_fields():
        for name, desc in fields:
            if name not in KEPT:
                names.setdefault(desc, f"State_{name}")
    return names


def render_state_fields():
    source = Source()
    names = field_declarations(source)
    lines = [
        "// Written by scripts/schemas.py from crates/verity-types/src/beacon. Do not edit.",
        "",
        "use super::generated::schemas;",
        "use super::{StateField, StateFields};",
    ]
    for fork, active, fields in source.state_fields():
        # `active_fields` as the chunk its bitvector is hashed as: bit 0 first.
        chunk = [int(active[i : i + 8][::-1], 2) for i in range(0, len(active), 8)]
        chunk += [0] * (32 - len(chunk))
        lines += [
            "",
            f"/// The {FORKS[fork]} state.",
            f"pub static {fork.upper()}_STATE: StateFields = StateFields {{",
            "    active_fields: [",
            *(f"        {byte}," for byte in chunk),
            "    ],",
            "    fields: &[",
        ]
        for name, desc in fields:
            if name in KEPT:
                lines.append(f"        StateField::{name.capitalize()},")
            else:
                lines.append(f"        StateField::Whole(&schemas::{names[desc]}),")
        lines += ["    ],", "};"]
    return "\n".join(lines) + "\n"


def render():
    source = Source()
    lines = [
        "# Written by scripts/schemas.py from crates/verity-types/src/beacon. Do not edit.",
        "# The mainnet preset, consensus-specs v1.7.0. A container whose layout depends on the",
        "# fork is declared once per fork, under that fork's name; every other one once.",
    ]
    lines += [f"(namespace {fork})" for fork in FORKS]
    for name in sorted(TOP_LEVEL):
        if name not in source.structs and name not in source.aliases:
            fail(f"{name} is not in verity-types")
        if source.forked(name):
            lines += [f"(schema {f}_{name} {source.desc(name, f)})" for f in FORKS]
        else:
            lines.append(f"(schema {name} {source.desc(name, None)})")
    lines += [
        "# The beacon state's fields, each once per distinct type, and the element of its",
        "# validators: what its root is put together from when two of its trees are kept.",
    ]
    lines += [f"(schema {name} {desc})" for desc, name in field_declarations(source).items() if name not in TOP_LEVEL]
    lines.append(f"(schema State_validator {source.desc('Validator', None)})")
    return "\n".join(lines) + "\n"


# What is declared: the types the node takes a root of or decodes as a whole. A container
# that only occurs inside of these needs no functions of its own, and would add some
# 80 KB of assembly to each of the six files.
TOP_LEVEL = """
    AggregateAndProof AttestationData BeaconBlock BeaconBlockBody BeaconBlockHeader
    BeaconState BlsToExecutionChange ContributionAndProof DataColumnSidecar
    ExecutionPayloadBid ExecutionPayloadEnvelope ExecutionRequests ForkData
    PayloadAttestationData PayloadAttestationMessage ProposerPreferences
    SignedAggregateAndProof SignedBeaconBlock SignedContributionAndProof
    SignedExecutionPayloadBid SignedExecutionPayloadEnvelope SignedProposerPreferences
    SingleAttestation SyncAggregatorSelectionData SyncCommitteeMessage VoluntaryExit
    Withdrawals
""".split()

if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--check"]):
        fail("usage: schemas.py [--check]")
    for file, text in [("schemas.txt", render()), ("src/state_fields.rs", render_state_fields())]:
        if not sys.argv[1:]:
            (CRATE / file).write_text(text)
        elif (CRATE / file).read_text() != text:
            fail(f"{file} is not what verity-types declares: run crates/verity-ssz-sys/scripts/schemas.py")
