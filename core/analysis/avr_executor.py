"""Fail-closed reference stepper for a declared subset of classic AVR instructions.

This is an executable semantics aid, not a cycle-accurate AVR simulator,
peripheral model, or ASM-to-C++ translator. Unsupported instructions raise.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, List, Mapping, Sequence

from core.analysis.avr_semantics import (
    AVRDataSpace,
    evaluate_branch_condition,
    execute_alu,
    execute_lpm,
    execute_register_transfer,
    execute_sreg_bit_instruction,
    pop_return_address,
    pop_stack_byte,
    push_return_address,
    push_stack_byte,
    resolve_avr_pointer,
    should_skip_next,
)

_REG = re.compile(r"^r([0-9]|[12][0-9]|3[01])$", re.IGNORECASE)
_NUM = re.compile(r"^(?:0x[0-9a-f]+|0b[01]+|[0-9]+)$", re.IGNORECASE)
_FLAG_BIT = {"C": 0, "Z": 1, "N": 2, "V": 3, "S": 4, "H": 5, "T": 6, "I": 7}

# Exact normalized forms implemented by AVRExecutionState.step (not a claim of
# complete MCU/peripheral semantics).
SUPPORTED_INSTRUCTION_FORMS = frozenset({
    # Data movement
    "nop", "ldi reg, imm", "mov reg, reg", "movw reg, reg", "swap reg", "ser reg",
    "lpm", "lpm reg, Z", "lpm reg, Z+", "lds reg, imm", "sts imm, reg",
    "in reg, imm", "out imm, reg", "push reg", "pop reg",
    # ALU
    "add reg, reg", "adc reg, reg", "sub reg, reg", "subi reg, imm",
    "sbc reg, reg", "sbci reg, imm", "cp reg, reg", "cpc reg, reg", "cpi reg, imm",
    "and reg, reg", "andi reg, imm", "or reg, reg", "ori reg, imm", "eor reg, reg",
    "com reg", "inc reg", "dec reg", "tst reg", "adiw reg, imm", "sbiw reg, imm",
    # Bits, skips and interrupts
    "sbi imm, imm", "cbi imm, imm", "sbic imm, imm", "sbis imm, imm",
    "sbrc reg, imm", "sbrs reg, imm", "cpse reg, reg", "cli", "sei",
    # Control flow
    *(f"{branch} label" for branch in (
        "breq", "brne", "brcs", "brcc", "brlo", "brsh",
        "brmi", "brpl", "brvs", "brvc", "brlt", "brge",
    )),
    "call label", "rcall label", "jmp label", "rjmp label", "ret", "reti",
    # Indirect memory access
    *(f"ld reg, {pointer}" for pointer in ("X", "X+", "-X", "Y", "Y+", "-Y", "Z", "Z+", "-Z")),
    *(f"st {pointer}, reg" for pointer in ("X", "X+", "-X", "Y", "Y+", "-Y", "Z", "Z+", "-Z")),
    "ldd reg, Y+disp", "ldd reg, Z+disp", "std Y+disp, reg", "std Z+disp, reg",
})


def _reg(token: str) -> int | None:
    match = _REG.fullmatch(token.strip())
    return int(match.group(1)) if match else None


def _number(token: str) -> int | None:
    token = token.strip().lower()
    if not _NUM.fullmatch(token):
        return None
    return int(token, 0) if token.startswith(("0x", "0b")) else int(token, 10)


def _addr(token: str) -> int:
    value = _number(token)
    if value is None:
        raise ValueError(f"expected numeric AVR operand, got {token!r}")
    return value


@dataclass
class AVRExecutionState:
    """Byte-oriented core state for instruction-level differential tests."""

    registers: list[int] = field(default_factory=lambda: [0] * 32)
    sreg: int = 0
    pc: int = 0
    sp: int = 0x08FF
    data: AVRDataSpace = field(default_factory=AVRDataSpace)
    flash: Sequence[int] | Mapping[int, int] = b""
    pc_word_bits: int = 14
    trace_enabled: bool = False
    trace: List[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if len(self.registers) != 32 or any(not (0 <= value <= 0xFF) for value in self.registers):
            raise ValueError("AVR register file must contain 32 bytes")
        if not (0 <= self.sreg <= 0xFF) or not (0 <= self.pc <= 0xFFFF):
            raise ValueError("SREG must be a byte and PC must be 16-bit")
        if not (0 <= self.sp <= 0xFFFF) or not (1 <= self.pc_word_bits <= 16):
            raise ValueError("invalid stack pointer or PC width")
        self._sync_sp()
        self._sync_sreg()

    def _sync_sp(self) -> None:
        # Keep backing bytes coherent without logging implementation-internal
        # mirror updates as additional architectural bus writes.
        self.data.bytes[0x5D] = self.sp & 0xFF
        self.data.bytes[0x5E] = (self.sp >> 8) & 0xFF

    def _sync_sreg(self) -> None:
        self.data.bytes[0x5F] = self.sreg

    def _read_data(self, address: int) -> int:
        if address == 0x5F:
            value = self.sreg
        elif address == 0x5D:
            value = self.sp & 0xFF
        elif address == 0x5E:
            value = (self.sp >> 8) & 0xFF
        else:
            return self.data.read(address)
        # These architectural aliases bypass AVRDataSpace.read(), so record
        # them explicitly when tracing is enabled.
        if self.data.trace_enabled:
            self.data.access_log.append({"kind": "read", "address": address, "value": value})
        return value

    def _write_data(self, address: int, value: int) -> None:
        self.data.write(address, value)
        if address == 0x5F:
            self.sreg = value
        elif address == 0x5D:
            self.sp = (self.sp & 0xFF00) | value
            self._sync_sp()
        elif address == 0x5E:
            self.sp = (self.sp & 0x00FF) | (value << 8)
            self._sync_sp()

    def _flags(self) -> dict[str, int]:
        return {name: (self.sreg >> bit) & 1 for name, bit in _FLAG_BIT.items()}

    def _merge_flags(self, flags: Mapping[str, int]) -> None:
        for name, value in flags.items():
            bit = _FLAG_BIT[name]
            self.sreg = (self.sreg | (1 << bit)) if value else (self.sreg & ~(1 << bit))
        self._sync_sreg()

    @staticmethod
    def _successor(instruction: Mapping[str, Any], kind: str) -> int | None:
        for edge in instruction.get("successors", []):
            if edge.get("kind") == kind:
                return int(edge["to"], 16)
        return None

    def step(self, instruction: Mapping[str, Any]) -> int:
        """Execute one IR record and optionally capture a full architectural/data-space trace."""
        if not self.trace_enabled:
            return self._execute_instruction(instruction)
        before_pc, before_sreg, before_sp = self.pc, self.sreg, self.sp
        before_registers = list(self.registers)
        previous_data_trace = self.data.trace_enabled
        self.data.access_log.clear()
        self.data.trace_enabled = True
        try:
            result_pc = self._execute_instruction(instruction)
        except Exception as exc:
            self.trace.append({
                "address": instruction.get("address"),
                "mnemonic": instruction.get("mnemonic"),
                "pc_before": f"0x{before_pc:04X}",
                "error": f"{type(exc).__name__}: {exc}",
            })
            raise
        finally:
            self.data.trace_enabled = previous_data_trace
        successors = instruction.get("successors", [])
        selected = next((edge for edge in successors if int(edge["to"], 16) == result_pc), None)
        accesses = [
            {**entry, "address": f"0x{entry['address']:04X}"}
            for entry in self.data.access_log
        ]
        self.trace.append({
            "address": instruction["address"],
            "mnemonic": instruction["mnemonic"],
            "operands": list(instruction.get("operands", [])),
            "pc_before": f"0x{before_pc:04X}",
            "pc_after": f"0x{result_pc:04X}",
            "selected_edge": selected.get("kind") if selected else None,
            "register_changes": [
                {"register": f"r{index}", "before": old, "after": new}
                for index, (old, new) in enumerate(zip(before_registers, self.registers)) if old != new
            ],
            "registers_after": list(self.registers),
            "sreg_before": before_sreg,
            "sreg_after": self.sreg,
            "sp_before": f"0x{before_sp:04X}",
            "sp_after": f"0x{self.sp:04X}",
            "data_accesses": accesses,
        })
        return result_pc

    def run_until(
        self,
        instructions: Mapping[int, Mapping[str, Any]],
        *,
        stop_pcs: Sequence[int],
        max_steps: int = 10000,
    ) -> dict[str, Any]:
        """Run a bounded instruction path; report stopping reason without guessing.

        ``instructions`` maps byte-address PCs to IR records. Indirect/unknown
        destinations that have no supplied IR record stop as ``missing_instruction``.
        The bound is an instruction count, not simulated AVR cycles.
        """
        if max_steps <= 0:
            raise ValueError("max_steps must be positive")
        if any(not (0 <= pc <= 0xFFFF) for pc in stop_pcs):
            raise ValueError("stop PCs must be 16-bit byte addresses")
        stop_set = set(stop_pcs)
        start_pc, start_trace_length = self.pc, len(self.trace)
        executed = 0
        reason = "step_limit"
        while executed < max_steps:
            if self.pc in stop_set:
                reason = "stop_pc_reached"
                break
            instruction = instructions.get(self.pc)
            if instruction is None:
                reason = "missing_instruction"
                break
            self.step(instruction)
            executed += 1
        else:
            if self.pc in stop_set:
                reason = "stop_pc_reached"
            elif self.pc not in instructions:
                reason = "missing_instruction"
        return {
            "status": reason,
            "start_pc": f"0x{start_pc:04X}",
            "end_pc": f"0x{self.pc:04X}",
            "executed_steps": executed,
            "step_budget": max_steps,
            "trace_start_index": start_trace_length,
            "trace_end_index": len(self.trace),
            "scope_note": "Instruction-step bound only; this report is not cycle timing or equivalence evidence.",
        }

    def trace_json(self) -> str:
        """Serialize observed stepper state for comparison; this trace is not cycle-accurate."""
        unresolved_addresses = sorted({
            int(access["address"], 16)
            for step in self.trace
            for access in step.get("data_accesses", [])
            if 0x20 <= int(access["address"], 16) <= 0xFF
            and int(access["address"], 16) not in {0x5D, 0x5E, 0x5F}
        })
        return json.dumps({
            "format": "mcu-reconstruction-ide.avr-subset-trace",
            "version": 1,
            "evidence_class": "subset_execution_observation",
            "equivalence_proven": False,
            "scope": {
                "modeled": ["declared instruction subset", "register file", "SREG", "SP", "byte data-space mapping", "CFG-selected control flow"],
                "not_modeled": ["cycle timing", "interrupt scheduling", "device-specific peripheral side effects", "electrical pin behavior"],
                "unresolved_data_space_addresses": [f"0x{address:04X}" for address in unresolved_addresses],
                "address_classification_note": "Data-space addresses 0x0020..0x00FF are reported as potentially peripheral/I/O-mapped; exact register meaning is not inferred here. SP/SREG aliases are explicitly modeled by this stepper.",
            },
            "steps": self.trace,
        }, ensure_ascii=False, indent=2, sort_keys=True)

    def _execute_instruction(self, instruction: Mapping[str, Any]) -> int:
        """Execute one IR instruction record; return the updated byte-address PC.

        Branch/call/skip destinations are taken from that instruction's CFG
        successors, so the stepper must receive records from the matching IR.
        """
        address = int(instruction["address"], 16)
        if self.pc != address:
            raise ValueError(f"PC mismatch: state=0x{self.pc:04X}, instruction=0x{address:04X}")
        mnemonic = instruction["mnemonic"].lower()
        ops = list(instruction.get("operands", []))
        size = int(instruction["size_bytes"])
        if size not in (2, 4):
            raise ValueError("unsupported AVR instruction width")
        next_pc = (self.pc + size) & 0xFFFF

        if mnemonic in {"nop", "ldi", "mov", "movw", "swap", "ser"}:
            rd = _reg(ops[0]) if ops else None
            operand = None
            if mnemonic == "ldi" and len(ops) == 2:
                operand = _addr(ops[1])
            elif mnemonic in {"mov", "movw"} and len(ops) == 2:
                operand = _reg(ops[1])
            self.registers = execute_register_transfer(mnemonic, self.registers, rd=rd, operand=operand)
        elif mnemonic in {"add", "adc", "sub", "sbc", "cp", "cpc", "cpi", "subi", "sbci", "and", "andi", "or", "ori", "eor", "com", "inc", "dec", "tst", "adiw", "sbiw"}:
            rd = _reg(ops[0]) if ops else None
            if rd is None:
                raise ValueError(f"invalid destination register for {mnemonic}")
            if mnemonic in {"adiw", "sbiw"}:
                if rd % 2 or len(ops) != 2:
                    raise ValueError(f"invalid pair operand for {mnemonic}")
                left = self.registers[rd] | (self.registers[rd + 1] << 8)
                result = execute_alu(mnemonic, left, _addr(ops[1]), width=16)
                self.registers[rd], self.registers[rd + 1] = result.value & 0xFF, result.value >> 8
            else:
                if mnemonic in {"com", "inc", "dec", "tst"}:
                    right = 0
                elif len(ops) == 2:
                    right = _reg(ops[1])
                    if right is not None:
                        right = self.registers[right]
                    else:
                        right = _addr(ops[1])
                else:
                    raise ValueError(f"invalid operand count for {mnemonic}")
                result = execute_alu(
                    mnemonic,
                    self.registers[rd],
                    right,
                    carry_in=self.sreg & 1,
                    old_z=(self.sreg >> 1) & 1,
                )
                if result.writes_destination:
                    self.registers[rd] = result.value
            self._merge_flags(result.flags)
        elif mnemonic in {"in", "out"}:
            if mnemonic == "in" and len(ops) == 2:
                rd, io_address = _reg(ops[0]), _addr(ops[1])
                if rd is None:
                    raise ValueError("invalid IN destination")
                self.registers[rd] = self._read_data(self.data.io_data_address(io_address))
            elif mnemonic == "out" and len(ops) == 2:
                io_address, rr = _addr(ops[0]), _reg(ops[1])
                if rr is None:
                    raise ValueError("invalid OUT source")
                value = self.registers[rr]
                self.data.out_io(io_address, value)
                if io_address == 0x3F:
                    self.sreg = value
                    self._sync_sreg()
                elif io_address == 0x3D:
                    self.sp = (self.sp & 0xFF00) | value
                    self._sync_sp()
                elif io_address == 0x3E:
                    self.sp = (self.sp & 0x00FF) | (value << 8)
                    self._sync_sp()
            else:
                raise ValueError(f"invalid operands for {mnemonic}")
        elif mnemonic in {"sbi", "cbi"} and len(ops) == 2:
            self.data.set_clear_io_bit(mnemonic, _addr(ops[0]), _addr(ops[1]))
        elif mnemonic in {"lds", "sts"} and len(ops) == 2:
            if mnemonic == "lds":
                rd, data_address = _reg(ops[0]), _addr(ops[1])
                if rd is None:
                    raise ValueError("invalid LDS destination")
                self.registers[rd] = self._read_data(data_address)
            else:
                data_address, rr = _addr(ops[0]), _reg(ops[1])
                if rr is None:
                    raise ValueError("invalid STS source")
                self._write_data(data_address, self.registers[rr])
        elif mnemonic in {"ld", "st", "ldd", "std"} and len(ops) == 2:
            if mnemonic in {"ld", "ldd"}:
                rd, pointer = _reg(ops[0]), ops[1]
                if rd is None:
                    raise ValueError("invalid load destination")
                resolved = resolve_avr_pointer(self._pointer_value(pointer), pointer)
                if mnemonic == "ldd" and resolved.mode != "displacement":
                    raise ValueError("LDD requires Y+q or Z+q")
                if mnemonic == "ld" and resolved.mode == "displacement":
                    raise ValueError("LD does not use displacement mode")
                self.registers[rd] = self._read_data(resolved.effective_address)
            else:
                pointer, rr = ops[0], _reg(ops[1])
                if rr is None:
                    raise ValueError("invalid store source")
                resolved = resolve_avr_pointer(self._pointer_value(pointer), pointer)
                if mnemonic == "std" and resolved.mode != "displacement":
                    raise ValueError("STD requires Y+q or Z+q")
                if mnemonic == "st" and resolved.mode == "displacement":
                    raise ValueError("ST does not use displacement mode")
                self._write_data(resolved.effective_address, self.registers[rr])
            self._set_pointer_value(pointer, resolved.updated_pointer)
            self.pc = next_pc
            return self.pc
        elif mnemonic == "lpm":
            if not self.flash:
                raise ValueError("LPM requires a supplied Flash image")
            if not ops:
                rd, pointer_operand = 0, "Z"
            elif len(ops) == 2:
                rd, pointer_operand = _reg(ops[0]), ops[1]
                if rd is None or pointer_operand not in {"Z", "Z+"}:
                    raise ValueError("LPM supports Rd,Z and Rd,Z+ only")
            else:
                raise ValueError("invalid LPM operands")
            z = self.registers[30] | (self.registers[31] << 8)
            value, updated = execute_lpm(self.flash, z, postincrement=pointer_operand == "Z+")
            self.registers[rd] = value
            self.registers[30], self.registers[31] = updated & 0xFF, updated >> 8
        elif mnemonic in {"push", "pop"} and len(ops) == 1:
            reg = _reg(ops[0])
            if reg is None:
                raise ValueError(f"invalid register for {mnemonic}")
            if mnemonic == "push":
                self.sp = push_stack_byte(self.data, self.sp, self.registers[reg])
            else:
                self.sp, self.registers[reg] = pop_stack_byte(self.data, self.sp)
            self._sync_sp()
        elif mnemonic in {"cli", "sei"}:
            self.sreg, _ = execute_sreg_bit_instruction(mnemonic, self.sreg)
            self._sync_sreg()
        elif mnemonic in {"breq", "brne", "brcs", "brcc", "brlo", "brsh", "brmi", "brpl", "brvs", "brvc", "brlt", "brge"}:
            taken = evaluate_branch_condition(mnemonic, self._flags())
            target = self._successor(instruction, "branch-taken")
            not_taken = self._successor(instruction, "branch-not-taken")
            if taken:
                if target is None:
                    raise RuntimeError("runtime branch contradicts the statically-pruned CFG edge")
                self.pc = target
            else:
                if not_taken is None:
                    raise RuntimeError("runtime branch contradicts the statically-pruned fallthrough edge")
                self.pc = not_taken
            return self.pc
        elif mnemonic in {"cpse", "sbic", "sbis", "sbrc", "sbrs"}:
            if mnemonic == "cpse":
                skip = should_skip_next(mnemonic, rd=self.registers[_reg(ops[0])], rr=self.registers[_reg(ops[1])])
            elif mnemonic in {"sbic", "sbis"}:
                skip = should_skip_next(mnemonic, io_value=self.data.in_io(_addr(ops[0])), bit_index=_addr(ops[1]))
            else:
                skip = should_skip_next(mnemonic, rd=self.registers[_reg(ops[0])], bit_index=_addr(ops[1]))
            kind = "skip-taken" if skip else "skip-not-taken"
            target = self._successor(instruction, kind)
            if target is None:
                raise RuntimeError("skip outcome is absent from the supplied CFG")
            self.pc = target
            return self.pc
        elif mnemonic in {"call", "rcall"}:
            target = self._successor(instruction, "call")
            if target is None:
                raise RuntimeError("call target is absent from the supplied CFG")
            return_edge = self._successor(instruction, "return-site")
            return_address = return_edge if return_edge is not None else next_pc
            self.sp = push_return_address(self.data, self.sp, return_address, pc_word_bits=self.pc_word_bits)
            self._sync_sp()
            self.pc = target
            return self.pc
        elif mnemonic in {"rjmp", "jmp"}:
            target = self._successor(instruction, "jump")
            if target is None:
                raise RuntimeError(f"{mnemonic.upper()} target is absent from the supplied CFG")
            self.pc = target
            return self.pc
        elif mnemonic in {"ret", "reti"}:
            self.sp, self.pc = pop_return_address(self.data, self.sp, pc_word_bits=self.pc_word_bits)
            self._sync_sp()
            if mnemonic == "reti":
                self.sreg, _ = execute_sreg_bit_instruction("reti", self.sreg)
                self._sync_sreg()
            return self.pc
        else:
            raise NotImplementedError(f"AVR instruction not implemented by subset stepper: {mnemonic}")

        self.pc = next_pc
        return self.pc

    def _pointer_value(self, operand: str) -> int:
        name = operand.strip().upper().lstrip("-").rstrip("+")
        pair = {"X": 26, "Y": 28, "Z": 30}.get(name)
        if pair is None:
            # Displacement forms are handled by the same base pair extraction.
            name = name[:1]
            pair = {"Y": 28, "Z": 30}.get(name)
        if pair is None:
            raise ValueError(f"invalid indirect pointer operand {operand!r}")
        return self.registers[pair] | (self.registers[pair + 1] << 8)

    def _set_pointer_value(self, operand: str, value: int) -> None:
        name = operand.strip().upper().lstrip("-").rstrip("+")[:1]
        pair = {"X": 26, "Y": 28, "Z": 30}.get(name)
        if pair is None:
            raise ValueError(f"invalid indirect pointer operand {operand!r}")
        self.registers[pair], self.registers[pair + 1] = value & 0xFF, value >> 8
