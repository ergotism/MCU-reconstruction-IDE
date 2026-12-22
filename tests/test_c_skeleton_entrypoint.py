from core.analysis.analysis_db import AnalysisDB, FunctionRecord
from core.analysis.c_skeleton import generate_c_skeleton


def test_skeleton_without_main_gets_explicit_nonfunctional_entrypoint():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    source = generate_c_skeleton(db, mcu_type="atmega328p")
    assert "int main(void) {" in source
    assert "это НЕ реконструированная логика" in source
    assert "TODO: определить запуск/инициализацию" in source
    assert source.count("int main(void)") == 1


def test_skeleton_with_main_does_not_duplicate_entrypoint():
    db = AnalysisDB(mcu_type="atmega328p", architecture="avr")
    db.functions["0x0000"] = FunctionRecord(
        address=0, address_hex="0x0000", original_name="main", is_entry=True
    )
    source = generate_c_skeleton(db, mcu_type="atmega328p")
    assert source.count("int main(void)") == 2  # one prototype and one definition
    assert "это НЕ реконструированная логика" not in source
