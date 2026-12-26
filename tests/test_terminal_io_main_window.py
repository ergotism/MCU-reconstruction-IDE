"""The existing GUI terminal, not JSON input strings, starts the gated draft path."""
import json
from types import SimpleNamespace
from unittest.mock import patch

from gui import main_window as module


def test_gui_never_uses_an_old_hex_with_empty_editor(tmp_path):
    project = tmp_path / 'project'
    (project / 'reconstructed_src').mkdir(parents=True)
    (project / 'reconstructed_src/reconstructed.hex').write_text(':00000001FF\n')
    fake = SimpleNamespace(current_project_dir=project,
                           cpp_editor=SimpleNamespace(toPlainText=lambda: ''),
                           current_mcu='atmega2560', current_f_cpu=16_000_000)
    path, reason = module.MainWindow._reconstructed_build_state(fake)
    assert path.is_file() and 'пуст' in reason


def test_gui_freshness_checks_editor_mcu_and_clock(tmp_path):
    project = tmp_path / 'project'
    (project / 'reconstructed_src').mkdir(parents=True)
    fake = SimpleNamespace(current_project_dir=project,
                           cpp_editor=SimpleNamespace(toPlainText=lambda: 'int main() {}'),
                           current_mcu='atmega2560', current_f_cpu=8_000_000)
    with patch.object(module, 'stale_build_reason', return_value='MCU changed') as check:
        path, reason = module.MainWindow._reconstructed_build_state(fake)
    assert reason == 'MCU changed'
    check.assert_called_once_with(path, 'int main() {}',
                                  mcu_type='atmega2560', f_cpu=8_000_000)


def test_gui_routes_terminal_lines_to_separate_worker_without_com(tmp_path, monkeypatch):
    project = tmp_path / 'project'
    project.mkdir()
    original, candidate, circuit, runner = [tmp_path / name for name in
                                            ('original.hex', 'candidate.hex', 'circuit.sim1', 'runner')]
    for path in (original, candidate, circuit, runner):
        path.write_text('fixture')
    scenario_path = project / 'verification/simulide/auto_scenario.json'
    scenario_path.parent.mkdir(parents=True)
    template = {'duration_s': 2, 'channels': {'pin': 'pin'}, 'inputs': [],
                'serial': {'terminal_id': 'term', 'baudrate': 115200,
                           'inputs': [{'time_s': .25, 'text': 'old JSON command\n'}]}}
    scenario_path.write_text(json.dumps(template))
    monkeypatch.setattr(module.config, 'get', lambda key, default=None:
                        str(runner) if key == 'simulide_automation_runner' else default)
    monkeypatch.setattr(module.QInputDialog, 'getText', lambda *_: ('READY', True))
    monkeypatch.setattr(module.QMessageBox, 'warning', lambda *_: (_ for _ in ()).throw(
        AssertionError('Unexpected GUI failure')))
    from core.emulator import simulide_inspector, simulide_automation
    monkeypatch.setattr(simulide_inspector, 'inspect_circuit', lambda *_: {})
    monkeypatch.setattr(simulide_automation, 'validate_scenario', lambda value, *_: value)
    launched = []
    fake = SimpleNamespace(current_project_dir=project, current_mcu='atmega2560',
                           pm=SimpleNamespace(get_original_firmware_path=lambda: original),
                           _reconstructed_build_state=lambda: (candidate, None),
                           _simulide_setup=lambda: (str(circuit), 'mcu'),
                           dock_terminal=SimpleNamespace(io_test_lines=['I6\n', 'G5 S1000\n']),
                           _start_worker=lambda *args, **kwargs: launched.append((args, kwargs)))
    module.MainWindow.action_auto_verify_simulide(fake)
    assert len(launched) == 1
    args, kwargs = launched[0]
    assert args[0] == 'simulide_auto_verify_terminal'
    assert kwargs['commands'] == ['I6\n', 'G5 S1000\n']
    assert kwargs['marker'] == 'READY'
    assert kwargs['scenario']['serial']['inputs'][0]['text'] == 'old JSON command\n'
    assert json.loads(scenario_path.read_text()) == template  # no destructive rewrite
