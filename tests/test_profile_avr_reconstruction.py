"""Fail-closed behavior of the generic large-firmware diagnostic."""
from types import SimpleNamespace
from unittest.mock import patch

from tools.profile_avr_reconstruction import profile


def test_unsupported_ir_does_not_create_a_candidate(tmp_path):
    firmware = tmp_path / "input.hex"
    firmware.write_text(":00000001FF\n")
    fake_program = SimpleNamespace(
        records={0: {"mnemonic": "nop"}}, functions={0: object()}, problems=[],
        report=SimpleNamespace(unresolved_transfers=[], truncated=False),
    )
    with (patch("tools.profile_avr_reconstruction.AVRBackend") as backend,
          patch("tools.profile_avr_reconstruction.build_ir_program", return_value=fake_program),
          patch("tools.profile_avr_reconstruction.emit_cpp", return_value=SimpleNamespace(
              ok=False, code=None, problems=["indirect transfer"],
              unsupported={20: "indirect jump", 40: "indirect jump"}))):
        backend.return_value.disassemble.return_value = {"asm_text": "nop\n"}
        result = profile(firmware, "atmega2560", 16000000, tmp_path / "output")
    assert result["status"] == "blocked"
    assert result["unsupported_count"] == 2
    assert result["unsupported_reasons"] == {"indirect jump": 2}
    assert not (tmp_path / "output/candidate.hex").exists()
    assert (tmp_path / "output/diagnostic.json").exists()
