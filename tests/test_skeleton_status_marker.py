from core.analysis.analysis_db import AnalysisDB
from core.analysis.c_skeleton import generate_c_skeleton, is_analysis_skeleton_source


def test_generated_analysis_skeleton_is_explicitly_nonfunctional():
    source = generate_c_skeleton(AnalysisDB(mcu_type="atmega328p", architecture="avr"))
    assert is_analysis_skeleton_source(source)
    assert "RECONSTRUCTION_STATUS: ANALYSIS_SKELETON_NONFUNCTIONAL" in source


def test_handwritten_firmware_is_not_treated_as_generated_skeleton():
    assert not is_analysis_skeleton_source("int main(void) { for (;;) {} }")
