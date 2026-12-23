"""Compact and detailed auto-comments should not leak into each other."""
from core.analysis.analysis_db import AnalysisDB
from core.analysis.avr_hardware_defs import get_hardware_defs
from core.analysis.static_analyzer import AnalysisContext, StaticAnalysisPipeline, StaticAnalysisReport


ASM = '00000000 <reset_handler>:\n   0:  00 00  nop  ; 0x0000\n'


def _context():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    ctx = AnalysisContext(ASM, db, mcu_type="atmega328p", architecture="avr", f_cpu=16000000,
                          hw_defs=get_hardware_defs("atmega328p"))
    return db, ctx


def test_verbose_eol_addition_after_compact_is_separate():
    db, ctx = _context()
    ctx.add_comment("0x0000", "кратко", verbosity="compact")
    ctx.add_comment("0x0000", "подробное пояснение", verbosity="verbose")
    StaticAnalysisPipeline([])._commit(ctx, StaticAnalysisReport(mcu_type="atmega328p", architecture="avr", f_cpu=16000000), clear_previous_auto=True)
    compact = db.render_annotated_asm(ASM, verbosity="compact")
    verbose = db.render_annotated_asm(ASM, verbosity="verbose")
    assert "кратко" in compact
    assert "подробное пояснение" not in compact
    assert "кратко" in verbose and "подробное пояснение" in verbose


def test_verbose_before_compact_is_separate():
    db, ctx = _context()
    ctx.add_comment("0x0000", "развёрнуто", verbosity="verbose")
    ctx.add_comment("0x0000", "кратко", verbosity="compact")
    StaticAnalysisPipeline([])._commit(ctx, StaticAnalysisReport(mcu_type="atmega328p", architecture="avr", f_cpu=16000000), clear_previous_auto=True)
    assert "развёрнуто" not in db.render_annotated_asm(ASM, verbosity="compact")
    assert "развёрнуто" in db.render_annotated_asm(ASM, verbosity="verbose")
