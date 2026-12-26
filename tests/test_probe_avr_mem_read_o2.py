import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_mem_read_o2 import optimize_mem_read_source


@pytest.mark.parametrize('far,wide', [(False, False), (True, True)])
def test_mem_read_o2_is_a_single_out_of_line_compiler_only_probe(far, wide):
    source = core_runtime('', far, wide)
    transformed = optimize_mem_read_source(source)
    assert transformed.count('FW_NOINLINE __attribute__((optimize("O2"))) uint8_t mem_read(') == 1
    assert transformed.replace('FW_NOINLINE __attribute__((optimize("O2"))) uint8_t mem_read(',
                               'FW_NOINLINE uint8_t mem_read(') == source
    with pytest.raises(ValueError):
        optimize_mem_read_source(transformed)
    with pytest.raises(ValueError):
        optimize_mem_read_source(source + source)
    with pytest.raises(ValueError):
        optimize_mem_read_source(source.replace('g_stack[a - kStackBase]', 'g_stack[a - 1]'))
