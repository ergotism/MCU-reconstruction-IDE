"""Response timestamps must be selected from the intended command window."""
import pytest

from tools.measure_uart_response_window import response_window


def test_response_window_ignores_startup_copy_and_uses_post_input():
    raw = b'OK!OK!'
    times = [10, 20, 30, 110, 120, 130]
    assert response_window(raw, times, b'OK', 100, 200) == {
        'start_ps': 110, 'end_ps': 120, 'fragment_hex': b'OK'.hex()}
    with pytest.raises(ValueError, match='found 2'):
        response_window(raw, times, b'OK', 0, 200)
    with pytest.raises(ValueError, match='found 0'):
        response_window(raw, times, b'OK', 200, 300)


@pytest.mark.parametrize('times', [[10], [20, 10], [10, None], [True, 20]])
def test_response_window_rejects_incomplete_or_unordered_trace(times):
    with pytest.raises(ValueError):
        response_window(b'OK', times, b'OK', 0, 100)


def test_response_window_requires_complete_fragment_before_next_command():
    with pytest.raises(ValueError, match='found 0'):
        response_window(b'OK', [110, 210], b'OK', 100, 200)
