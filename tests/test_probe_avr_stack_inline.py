"""Only exact generated stack functions get their qualifiers changed."""
import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_stack_inline import inline_virtual_stack_source


@pytest.mark.parametrize('far,wide', [(False, False), (True, True)])
def test_stack_inline_retains_body_and_refuses_second_pass(far, wide):
    source = core_runtime('', far_flash=far, wide_pc=wide)
    result = inline_virtual_stack_source(source)
    assert result != source
    assert result.replace('FW_INLINE void push8(', 'FW_NOINLINE void push8(').replace(
        'FW_INLINE uint8_t pop8(', 'FW_NOINLINE uint8_t pop8(') == source
    with pytest.raises(ValueError, match='unchanged generated push8'):
        inline_virtual_stack_source(result)
    with pytest.raises(ValueError, match='semantics changed'):
        inline_virtual_stack_source(source.replace('vsp_set((uint16_t)(p - 1));', '// lost SP update'))
