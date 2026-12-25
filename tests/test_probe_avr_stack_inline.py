"""Only exact generated stack functions get their qualifiers changed."""
import pytest

from core.analysis.ir_cpp_runtime import core_runtime
from tools.probe_avr_stack_inline import (inline_virtual_stack_source, optimize_virtual_stack_source,
                                          optimize_return_pop_source)


def test_return_pop_trial_changes_only_qualifier_and_fails_closed():
    source = core_runtime('', far_flash=True, wide_pc=True)
    modified = optimize_return_pop_source(source)
    qualifier = 'FW_NOINLINE __attribute__((optimize("O2"))) uint32_t pop24('
    assert modified != source
    assert modified.replace(qualifier, 'FW_NOINLINE uint32_t pop24(') == source
    with pytest.raises(ValueError, match='unchanged'):
        optimize_return_pop_source(modified)
    with pytest.raises(ValueError, match='24-bit'):
        optimize_return_pop_source(core_runtime('', far_flash=False, wide_pc=False))
    with pytest.raises(ValueError, match='exact generated'):
        optimize_return_pop_source(source.replace('const uint8_t hi = pop8(at);',
                                                  'const uint8_t hi = 0;'))


@pytest.mark.parametrize('far,wide', [(False, False), (True, True)])
def test_out_of_line_stack_o2_retains_bodies_and_refuses_second_pass(far, wide):
    source = core_runtime('', far_flash=far, wide_pc=wide)
    result = optimize_virtual_stack_source(source)
    marker = 'FW_NOINLINE __attribute__((optimize("O2")))'
    assert result != source
    assert result.replace(marker + ' void push8(', 'FW_NOINLINE void push8(').replace(
        marker + ' uint8_t pop8(', 'FW_NOINLINE uint8_t pop8(') == source
    with pytest.raises(ValueError, match='unchanged generated push8'):
        optimize_virtual_stack_source(result)
    with pytest.raises(ValueError, match='semantics changed'):
        optimize_virtual_stack_source(source.replace('vsp_set((uint16_t)(p - 1));', '// lost SP update'))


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


@pytest.mark.parametrize('name,signature', [('push8', 'void push8('), ('pop8', 'uint8_t pop8(')])
def test_bounded_single_helper_preserves_other_function(name, signature):
    source = core_runtime('', far_flash=True, wide_pc=True)
    result = inline_virtual_stack_source(source, names=(name,))
    assert result.replace('FW_INLINE ' + signature, 'FW_NOINLINE ' + signature) == source
    with pytest.raises(ValueError, match='unchanged generated'):
        inline_virtual_stack_source(result, names=(name,))
    with pytest.raises(ValueError, match='Select one or both'):
        inline_virtual_stack_source(source, names=('other',))
