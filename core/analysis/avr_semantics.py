"""Small, explicit AVR ALU reference semantics for differential tests.

This module models selected arithmetic/logical instructions only. It is not an
AVR emulator, timing model, peripheral model, or firmware translator.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Dict, FrozenSet, Mapping, MutableMapping, Sequence, Tuple


@dataclass(frozen=True)
class ALUResult:
    value: int
    width: int
    flags: Dict[str, int]
    flags_written: FrozenSet[str]
    writes_destination: bool = True


_BRANCH_FLAG = {
    "breq": ("Z", True), "brne": ("Z", False),
    "brcs": ("C", True), "brlo": ("C", True), "brcc": ("C", False), "brsh": ("C", False),
    "brmi": ("N", True), "brpl": ("N", False), "brvs": ("V", True), "brvc": ("V", False),
    "brlt": ("S", True), "brge": ("S", False),
}


def evaluate_branch_condition(mnemonic: str, sreg: Dict[str, int]) -> bool:
    """Evaluate common AVR BRxx conditions from an SREG snapshot."""
    op = (mnemonic or "").strip().lower()
    if op not in _BRANCH_FLAG:
        raise NotImplementedError(f"AVR branch condition not implemented for {mnemonic!r}")
    flag, expected = _BRANCH_FLAG[op]
    if flag not in sreg or sreg[flag] not in (0, 1):
        raise ValueError(f"SREG flag {flag} must be supplied as zero or one")
    return bool(sreg[flag]) is expected


def should_skip_next(
    mnemonic: str,
    *,
    rd: int | None = None,
    rr: int | None = None,
    bit_index: int | None = None,
    io_value: int | None = None,
) -> bool:
    """Evaluate CPSE/SBIC/SBIS/SBRC/SBRS; true means skip one whole instruction."""
    op = (mnemonic or "").strip().lower()
    if op == "cpse":
        if rd is None or rr is None or not (0 <= rd <= 0xFF and 0 <= rr <= 0xFF):
            raise ValueError("CPSE requires byte-valued rd and rr")
        return rd == rr
    if op in {"sbic", "sbis"}:
        if io_value is None or not (0 <= io_value <= 0xFF):
            raise ValueError(f"{op.upper()} requires an 8-bit io_value")
        value = io_value
    elif op in {"sbrc", "sbrs"}:
        if rd is None or not (0 <= rd <= 0xFF):
            raise ValueError(f"{op.upper()} requires an 8-bit rd")
        value = rd
    else:
        raise NotImplementedError(f"AVR skip instruction not implemented for {mnemonic!r}")
    if bit_index is None or not (0 <= bit_index <= 7):
        raise ValueError("bit_index must be in [0, 7]")
    is_set = bool(value & (1 << bit_index))
    return is_set if op in {"sbis", "sbrs"} else not is_set


@dataclass
class AVRDataSpace:
    """Byte-addressed AVR data space; register/IO/SRAM share one address array.

    This models address mapping only. Timer, ADC, UART, pin and interrupt side
    effects of particular SFRs are deliberately not simulated.
    """

    size: int = 0x900  # ATmega328P data-space extent: 0x000..0x8FF
    trace_enabled: bool = False
    access_log: list[dict[str, int | str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.size <= 0 or self.size > 0x10000:
            raise ValueError("data-space size must be in [1, 65536]")
        self.bytes = bytearray(self.size)

    def read(self, address: int) -> int:
        if not (0 <= address < self.size):
            raise ValueError(f"data-space address 0x{address:04X} out of range")
        value = self.bytes[address]
        if self.trace_enabled:
            self.access_log.append({"kind": "read", "address": address, "value": value})
        return value

    def write(self, address: int, value: int) -> None:
        if not (0 <= address < self.size) or not (0 <= value <= 0xFF):
            raise ValueError("data-space write requires an in-range address and byte value")
        self.bytes[address] = value
        if self.trace_enabled:
            self.access_log.append({"kind": "write", "address": address, "value": value})

    @staticmethod
    def io_data_address(io_address: int) -> int:
        if not (0 <= io_address <= 0x3F):
            raise ValueError("IN/OUT I/O address must be in [0, 0x3F]")
        return io_address + 0x20

    def in_io(self, io_address: int) -> int:
        return self.read(self.io_data_address(io_address))

    def out_io(self, io_address: int, value: int) -> None:
        self.write(self.io_data_address(io_address), value)

    def set_clear_io_bit(self, mnemonic: str, io_address: int, bit_index: int) -> int:
        op = (mnemonic or "").strip().lower()
        if op not in {"sbi", "cbi"}:
            raise NotImplementedError(f"I/O bit operation not implemented for {mnemonic!r}")
        if not (0 <= io_address <= 0x1F):
            raise ValueError("SBI/CBI I/O address must be in [0, 0x1F]")
        if not (0 <= bit_index <= 7):
            raise ValueError("I/O bit index must be in [0, 7]")
        data_address = io_address + 0x20
        current = self.read(data_address)
        mask = 1 << bit_index
        updated = current | mask if op == "sbi" else current & ~mask
        self.write(data_address, updated)
        return updated


@dataclass(frozen=True)
class PointerAddress:
    effective_address: int
    updated_pointer: int
    mode: str


def resolve_avr_pointer(base: int, operand: str) -> PointerAddress:
    """Resolve AVR X/Y/Z direct, pre-decrement, post-increment, or Y/Z+q access."""
    if not (0 <= base <= 0xFFFF):
        raise ValueError("pointer base must be 16-bit")
    token = (operand or "").strip().upper().replace(" ", "")
    simple = re.fullmatch(r"(-?)([XYZ])(\+?)", token)
    if simple:
        predec, pointer_name, postinc = simple.groups()
        if predec and postinc:
            raise ValueError("AVR pointer operand cannot combine pre-decrement and post-increment")
        if predec:
            updated = (base - 1) & 0xFFFF
            return PointerAddress(updated, updated, "pre-decrement")
        if postinc:
            return PointerAddress(base, (base + 1) & 0xFFFF, "post-increment")
        return PointerAddress(base, base, "direct")
    disp = re.fullmatch(r"([YZ])\+((?:0X[0-9A-F]+)|(?:[0-9]+))", token)
    if disp:
        raw = disp.group(2)
        offset = int(raw, 16) if raw.startswith("0X") else int(raw, 10)
        if offset > 63:
            raise ValueError("AVR displacement q must be in [0, 63]")
        return PointerAddress((base + offset) & 0xFFFF, base, "displacement")
    raise ValueError(f"unsupported AVR pointer operand {operand!r}")


@dataclass(frozen=True)
class MemoryAccessResult:
    effective_address: int
    updated_pointer: int
    value: int | None
    mode: str


def execute_data_memory(
    mnemonic: str,
    data_space: AVRDataSpace,
    base: int,
    pointer_operand: str,
    *,
    value: int | None = None,
) -> MemoryAccessResult:
    """Execute one LD/ST/LDD/STD byte transfer over unified AVR data space."""
    op = (mnemonic or "").strip().lower()
    if op not in {"ld", "st", "ldd", "std"}:
        raise NotImplementedError(f"data-memory operation not implemented for {mnemonic!r}")
    resolved = resolve_avr_pointer(base, pointer_operand)
    if op in {"ldd", "std"} and resolved.mode != "displacement":
        raise ValueError("LDD/STD require a Y+q or Z+q displacement operand")
    if op in {"ld", "st"} and resolved.mode == "displacement":
        raise ValueError("LD/ST do not use the displacement addressing form")
    is_store = op in {"st", "std"}
    if is_store:
        if value is None or not (0 <= value <= 0xFF):
            raise ValueError("store operation requires a byte value")
        data_space.write(resolved.effective_address, value)
        result_value = value
    else:
        if value is not None:
            raise ValueError("load operation does not accept a store value")
        result_value = data_space.read(resolved.effective_address)
    return MemoryAccessResult(resolved.effective_address, resolved.updated_pointer, result_value, resolved.mode)


def execute_register_transfer(
    mnemonic: str,
    registers: Sequence[int],
    *,
    rd: int | None = None,
    operand: int | None = None,
) -> list[int]:
    """Execute NOP/LDI/MOV/MOVW/SWAP/SER register effects, without SREG changes."""
    op = (mnemonic or "").strip().lower()
    if len(registers) != 32 or any(not (0 <= item <= 0xFF) for item in registers):
        raise ValueError("register file must contain exactly 32 byte values")
    result = list(registers)
    if op == "nop":
        if rd is not None or operand is not None:
            raise ValueError("NOP takes no operands")
        return result
    if op == "ldi":
        if rd is None or not (16 <= rd <= 31) or operand is None or not (0 <= operand <= 0xFF):
            raise ValueError("LDI requires r16..r31 and an 8-bit immediate")
        result[rd] = operand
    elif op == "mov":
        if rd is None or not (0 <= rd <= 31) or operand is None or not (0 <= operand <= 31):
            raise ValueError("MOV requires destination and source register indices")
        result[rd] = registers[operand]
    elif op == "movw":
        if rd is None or operand is None or rd % 2 or operand % 2 or not (0 <= rd <= 30 and 0 <= operand <= 30):
            raise ValueError("MOVW requires even low-register indices for two register pairs")
        low, high = registers[operand], registers[operand + 1]
        result[rd], result[rd + 1] = low, high
    elif op == "swap":
        if rd is None or not (0 <= rd <= 31) or operand is not None:
            raise ValueError("SWAP requires one register")
        value = registers[rd]
        result[rd] = ((value << 4) | (value >> 4)) & 0xFF
    elif op == "ser":
        if rd is None or not (16 <= rd <= 31) or operand is not None:
            raise ValueError("SER requires r16..r31")
        result[rd] = 0xFF
    else:
        raise NotImplementedError(f"AVR register transfer not implemented for {mnemonic!r}")
    return result


def execute_lpm(
    flash: Sequence[int] | Mapping[int, int],
    z: int,
    *,
    postincrement: bool = False,
) -> Tuple[int, int]:
    """Execute LPM Rd,Z or LPM Rd,Z+ using byte-addressed program memory."""
    if not (0 <= z <= 0xFFFF):
        raise ValueError("Z pointer must be 16-bit")
    if isinstance(flash, Mapping):
        if z not in flash:
            raise KeyError(f"no Flash byte at address 0x{z:04X}")
        value = flash[z]
    else:
        if z >= len(flash):
            raise ValueError(f"Flash address 0x{z:04X} out of range")
        value = flash[z]
    if not (0 <= value <= 0xFF):
        raise ValueError("Flash contains a non-byte value")
    return value, ((z + 1) & 0xFFFF if postincrement else z)


def skip_target_pc(pc: int, skipped_instruction_size: int) -> int:
    """Return the byte-address PC after a one-word skip and its following instruction."""
    if pc < 0 or pc & 1:
        raise ValueError("AVR PC byte address must be non-negative and word-aligned")
    if skipped_instruction_size not in (2, 4):
        raise ValueError("AVR instruction size must be two or four bytes")
    return pc + 2 + skipped_instruction_size


def push_stack_byte(data_memory: MutableMapping[int, int], sp: int, value: int) -> int:
    """AVR byte PUSH: store at current SP, then decrement SP."""
    if not (0 <= sp <= 0xFFFF) or not (0 <= value <= 0xFF):
        raise ValueError("SP must be 16-bit and pushed value must be a byte")
    if isinstance(data_memory, AVRDataSpace):
        data_memory.write(sp, value)
    else:
        data_memory[sp] = value
    return (sp - 1) & 0xFFFF


def push_return_address(
    data_memory: MutableMapping[int, int], sp: int, return_pc_byte_address: int, *, pc_word_bits: int = 14
) -> int:
    """Push an AVR 16-bit word-addressed return PC (LSB first at the higher SRAM address)."""
    if not (1 <= pc_word_bits <= 16) or return_pc_byte_address < 0 or return_pc_byte_address & 1:
        raise ValueError("return PC must be non-negative, word-aligned, with a valid PC width")
    word_address = return_pc_byte_address >> 1
    if word_address >= (1 << pc_word_bits):
        raise ValueError("return PC exceeds configured AVR program-counter width")
    sp = push_stack_byte(data_memory, sp, word_address & 0xFF)
    return push_stack_byte(data_memory, sp, (word_address >> 8) & 0xFF)


def pop_return_address(
    data_memory: MutableMapping[int, int], sp: int, *, pc_word_bits: int = 14
) -> Tuple[int, int]:
    """Pop an AVR return word address and convert it back to a byte-addressed PC."""
    if not (1 <= pc_word_bits <= 16):
        raise ValueError("pc_word_bits must be in [1, 16]")
    sp, high = pop_stack_byte(data_memory, sp)
    sp, low = pop_stack_byte(data_memory, sp)
    word_address = (high << 8) | low
    if word_address >= (1 << pc_word_bits):
        raise ValueError("stack return address exceeds configured AVR PC width")
    return sp, word_address << 1


def pop_stack_byte(data_memory: MutableMapping[int, int], sp: int) -> Tuple[int, int]:
    """AVR byte POP: increment SP, then load from the incremented address."""
    if not (0 <= sp <= 0xFFFF):
        raise ValueError("SP must be 16-bit")
    next_sp = (sp + 1) & 0xFFFF
    if isinstance(data_memory, AVRDataSpace):
        value = data_memory.read(next_sp)
    else:
        if next_sp not in data_memory:
            raise KeyError(f"no data-memory byte at stack address 0x{next_sp:04X}")
        value = data_memory[next_sp]
    if not (0 <= value <= 0xFF):
        raise ValueError("stack memory contains a non-byte value")
    return next_sp, value


_SREG_BIT = {"clc": 0, "sec": 0, "clz": 1, "sez": 1, "cln": 2, "sen": 2,
             "clv": 3, "sev": 3, "cls": 4, "ses": 4, "clh": 5, "seh": 5,
             "clt": 6, "set": 6, "cli": 7, "sei": 7, "reti": 7}


def execute_sreg_bit_instruction(
    mnemonic: str,
    sreg: int,
    *,
    value: int = 0,
    bit_index: int | None = None,
) -> tuple[int, int]:
    """Execute AVR SREG bit controls and BST/BLD; return (new SREG, new byte).

    RETI only models its architectural I-bit effect here; PC restoration and
    interrupt-enable latency are not modeled by this helper.
    """
    op = (mnemonic or "").strip().lower()
    if not (0 <= sreg <= 0xFF and 0 <= value <= 0xFF):
        raise ValueError("SREG and value must be bytes")
    if op in _SREG_BIT:
        mask = 1 << _SREG_BIT[op]
        return ((sreg | mask) if op in {"sec", "sez", "sen", "sev", "ses", "seh", "set", "sei", "reti"}
                else (sreg & ~mask)), value
    if op in {"bset", "bclr"}:
        if bit_index is None or not (0 <= bit_index <= 7):
            raise ValueError("BSET/BCLR require bit_index in [0, 7]")
        mask = 1 << bit_index
        return ((sreg | mask) if op == "bset" else (sreg & ~mask)), value
    if op in {"bst", "bld"}:
        if bit_index is None or not (0 <= bit_index <= 7):
            raise ValueError("BST/BLD require bit_index in [0, 7]")
        mask = 1 << bit_index
        if op == "bst":
            new_sreg = (sreg | (1 << 6)) if value & mask else (sreg & ~(1 << 6))
            return new_sreg, value
        new_value = (value | mask) if sreg & (1 << 6) else (value & ~mask)
        return sreg, new_value
    raise NotImplementedError(f"AVR SREG/bit instruction not implemented for {mnemonic!r}")


def execute_alu(
    mnemonic: str,
    rd: int,
    rr: int = 0,
    *,
    carry_in: int = 0,
    old_z: int = 1,
    width: int = 8,
) -> ALUResult:
    """Execute a supported AVR ALU operation, returning only flags it modifies.

    For 8-bit operations `rd` and `rr` are byte values. For ADIW/SBIW, `rd`
    is a 16-bit pair value and `rr` is the immediate. `old_z` is used by the
    AVR chained-zero rule for SBC/CPC/SBCI (ADC computes Z from its result only).
    """
    op = (mnemonic or "").strip().lower()
    if carry_in not in (0, 1) or old_z not in (0, 1):
        raise ValueError("carry_in and old_z must be zero or one")
    if op in {"adiw", "sbiw"}:
        if width != 16 or not (0 <= rd <= 0xFFFF) or not (0 <= rr <= 0x3F):
            raise ValueError("ADIW/SBIW require a 16-bit pair, six-bit immediate, and width=16")
        result = (rd + rr) & 0xFFFF if op == "adiw" else (rd - rr) & 0xFFFF
        old15, new15 = (rd >> 15) & 1, (result >> 15) & 1
        negative = new15
        if op == "adiw":
            overflow = (1 - old15) & new15
            carry = old15 & (1 - new15)
        else:
            overflow = old15 & (1 - new15)
            carry = new15 & (1 - old15)
        flags = {
            "Z": int(result == 0), "N": negative, "V": overflow,
            "S": negative ^ overflow, "C": carry,
        }
        return ALUResult(result, 16, flags, frozenset(flags))

    if width != 8 or not (0 <= rd <= 0xFF) or not (0 <= rr <= 0xFF):
        raise ValueError("8-bit ALU operations require byte operands and width=8")
    mask = 0xFF
    result: int
    flags: Dict[str, int]
    writes_destination = op not in {"cp", "cpc", "cpi", "tst"}

    if op in {"add", "adc", "sub", "sbc", "cp", "cpc", "cpi", "subi", "sbci"}:
        subtract = op in {"sub", "sbc", "cp", "cpc", "cpi", "subi", "sbci"}
        chained = op in {"adc", "sbc", "cpc", "sbci"}
        cin = carry_in if chained else 0
        wide = rd - rr - cin if subtract else rd + rr + cin
        result = wide & mask
        d7, r7, q7 = (rd >> 7) & 1, (rr >> 7) & 1, (result >> 7) & 1
        if subtract:
            overflow = (d7 & (1 - r7) & (1 - q7)) | ((1 - d7) & r7 & q7)
            half = (((1 - ((rd >> 3) & 1)) & ((rr >> 3) & 1)) |
                    (((rr >> 3) & 1) & ((result >> 3) & 1)) |
                    (((result >> 3) & 1) & (1 - ((rd >> 3) & 1))))
            carry = int(rd < rr + cin)
        else:
            overflow = ((1 - d7) & (1 - r7) & q7) | (d7 & r7 & (1 - q7))
            half = int(((rd & 0x0F) + (rr & 0x0F) + cin) > 0x0F)
            carry = int(wide > 0xFF)
        negative = q7
        zero = int(result == 0 and (old_z if chained and subtract else 1))
        flags = {
            "H": half, "S": negative ^ overflow, "V": overflow,
            "N": negative, "Z": zero, "C": carry,
        }
    elif op in {"and", "andi", "or", "ori", "eor", "tst"}:
        if op == "tst":
            result = rd
        elif op in {"and", "andi"}:
            result = rd & rr
        elif op in {"or", "ori"}:
            result = rd | rr
        else:
            result = rd ^ rr
        result &= mask
        negative = (result >> 7) & 1
        overflow = 0
        flags = {"S": negative, "V": overflow, "N": negative, "Z": int(result == 0)}
        writes_destination = op != "tst"
    elif op == "com":
        result = (~rd) & mask
        negative = (result >> 7) & 1
        overflow = 0
        flags = {"S": negative, "V": overflow, "N": negative, "Z": int(result == 0), "C": 1}
    elif op in {"inc", "dec"}:
        result = (rd + 1) & mask if op == "inc" else (rd - 1) & mask
        negative = (result >> 7) & 1
        overflow = int(result == (0x80 if op == "inc" else 0x7F))
        flags = {"S": negative ^ overflow, "V": overflow, "N": negative, "Z": int(result == 0)}
    else:
        raise NotImplementedError(f"AVR ALU semantics not implemented for {mnemonic!r}")
    return ALUResult(result, 8, flags, frozenset(flags), writes_destination)
