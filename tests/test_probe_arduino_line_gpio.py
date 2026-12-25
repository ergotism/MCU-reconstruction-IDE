"""Variant selection is fixture-only and cannot silently pick another HEX."""
import pytest

from tools.probe_arduino_line_gpio import _FIXTURES, run


def test_only_explicit_compiled_fixture_variants(tmp_path):
    assert set(_FIXTURES) == {'string', 'static'}
    assert len({name for name, _ in _FIXTURES.values()}) == len(_FIXTURES)
    assert len({image for _, image in _FIXTURES.values()}) == len(_FIXTURES)
    with pytest.raises(ValueError, match='explicitly compiled'):
        run(tmp_path, fixture='invented')
