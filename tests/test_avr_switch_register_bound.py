"""GCC's low-register switch range check: CP with a nearby LDI bound."""
from core.analysis.avr_jump_tables import Instruction, switch_targets


def _example(bound_instruction="ldi", source="r18"):
    rows = [
        (0x100, bound_instruction, (source, "0x02"), 2),
        (0x102, "cp", ("r8", source), 2),
        (0x104, "cpc", ("r9", "r1"), 2),
        (0x106, "brcs", ("case",), 2),
        (0x108, "jmp", ("default",), 4),
        (0x10c, "movw", ("r30", "r8"), 2),
        (0x10e, "eor", ("r24", "r24"), 2),
        (0x110, "subi", ("r30", "0x00"), 2),
        (0x112, "sbci", ("r31", "0xFE"), 2),
        (0x114, "sbci", ("r24", "0xFF"), 2),
        (0x116, "jmp", ("tablejump",), 4),
        (0x500, "ret", (), 2), (0x504, "ret", (), 2),
    ]
    insns = {at: Instruction(mnemonic, operands, size,
                             0x10c if at == 0x106 else 0x600 if at == 0x108 else None)
             for at, mnemonic, operands, size in rows}
    # SUBI/SBCI subtract 0xFFFE00 => word address 0x200 (byte 0x400).
    flash = {0x400: 0x80, 0x401: 0x02, 0x402: 0x82, 0x403: 0x02}
    return insns, flash


def test_cp_register_bound_with_explicit_ldi_recovers_only_table_targets():
    insns, flash = _example()
    words = {}
    assert switch_targets(insns, flash, 0x116, words) == [0x500, 0x504]
    assert words == {0x400: 0x500, 0x402: 0x504}


def test_unknown_or_unproven_bound_fails_closed():
    insns, flash = _example("mov")
    assert switch_targets(insns, flash, 0x116) == []
    insns, flash = _example(source="r9")
    assert switch_targets(insns, flash, 0x116) == []
    insns, flash = _example()
    del flash[0x403]
    assert switch_targets(insns, flash, 0x116) == []
