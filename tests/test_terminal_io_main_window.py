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


def test_stale_hex_is_rejected_by_all_automatic_gui_verifiers(tmp_path):
    original = tmp_path / 'original.hex'
    original.write_text(':00000001FF\n')
    fake = SimpleNamespace(current_project_dir=tmp_path,
                           pm=SimpleNamespace(get_original_firmware_path=lambda: original),
                           _reconstructed_build_state=lambda: (tmp_path / 'reconstructed.hex', 'Target changed'),
                           _simulide_setup=lambda: (_ for _ in ()).throw(
                               AssertionError('Stale HEX reached SimulIDE setup')),
                           _start_worker=lambda *a, **k: (_ for _ in ()).throw(
                               AssertionError('Stale HEX reached an automatic worker')))
    with patch.object(module.QMessageBox, 'warning') as warning:
        module.MainWindow.action_auto_verify_simulide(fake)
        module.MainWindow.action_compare_simulide(fake)
        module.MainWindow.action_verify_io(fake)
    assert warning.call_count == 3
    assert all('Target changed' in call.args[2] for call in warning.call_args_list)


def test_manual_flash_lists_stale_hex_only_as_explicit_last_choice(tmp_path):
    project = tmp_path / 'project'
    built = project / 'reconstructed_src/reconstructed.hex'
    built.parent.mkdir(parents=True)
    built.write_text(':00000001FF\n')
    original = project / 'original.hex'
    original.write_text(':00000001FF\n')
    fake = SimpleNamespace(current_mcu='atmega2560', current_board_id=None,
                           current_project_dir=project,
                           dock_terminal=SimpleNamespace(serial_client=SimpleNamespace(is_connected=False)),
                           pm=SimpleNamespace(get_original_firmware_path=lambda: original),
                           toolchain=SimpleNamespace(avrdude=None),
                           _reconstructed_build_state=lambda: (built, 'Target changed'),
                           _start_worker=lambda *a, **k: (_ for _ in ()).throw(
                               AssertionError('Flash worker must not start without user confirmation')))
    with patch.object(module, 'FlashMcuDialog') as dialog:
        dialog.return_value.exec.return_value = False
        module.MainWindow.action_flash_mcu(fake)
    candidates = dialog.call_args.kwargs['candidates']
    assert candidates[0] == ('Оригинал из backup (откат)', original)
    assert candidates[-1] == ('Скомпилированный C++ — УСТАРЕЛ', built)
    assert all('УСТАРЕЛ' in label for label, path in candidates if path == built)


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
