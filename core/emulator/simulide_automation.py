"""Versioned runner contract for *modified* SimulIDE builds, not stock SR2.

A runner must implement `--mcu-ide-capabilities` and `--mcu-ide-run`, accept a
single JSON request on stdin and return a JSON object on stdout. Never treat a
process exit or a file's presence alone as observed I/O. Each firmware uses a
fresh process and a copy of the same source circuit.
"""
from __future__ import annotations

import hashlib
import json
import math
import subprocess
import uuid
from pathlib import Path
from typing import Any

from core.emulator.simulide_controller import SimulIDEError, prepare_circuit
from core.emulator.simulide_indirect_trace import validate_indirect_data_trace
from core.emulator.simulide_inspector import inspect_circuit
from core.emulator.simulide_vcd import compare_vcd
from core.hex_utils import load_firmware_image

PROTOCOL = "mcu-ide-simulide-runner-v1"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_uart_transcript(received: bytes, fragments: list[str]) -> None:
    """Each expected fragment must occupy its own ordered span of the TX stream.

    Ordered fragments alone cannot establish which RX event caused a response.
    Even with byte timestamps, temporal order is not proof of causality.
    """
    offset = 0
    for index, required in enumerate(fragments, start=1):
        needle = required.encode("ascii")
        found = received.find(needle, offset)
        if found < 0:
            raise SimulIDEError(
                f"UART-ответ не содержит ожидаемый фрагмент #{index} "
                f"в заданном порядке: {required!r}")
        offset = found + len(needle)


def decode_uart_times(reply: dict, byte_count: int, duration_s: float,
                      capture_from_s: float) -> list[int]:
    """Validate one simulated picosecond timestamp per TX byte (LE uint64 hex)."""
    raw = reply.get("serial_tx_time_ps_le64_hex")
    if not isinstance(raw, str) or len(raw) != 16 * byte_count:
        raise SimulIDEError("Runner не подтвердил метку времени каждого UART-байта.")
    try:
        packed = bytes.fromhex(raw)
    except ValueError as exc:
        raise SimulIDEError("Runner вернул неверные метки времени UART.") from exc
    if len(packed) != 8 * byte_count:
        raise SimulIDEError("Runner вернул неполные метки времени UART.")
    times = [int.from_bytes(packed[i:i+8], "little") for i in range(0, len(packed), 8)]
    lower = math.ceil(capture_from_s * 1e12) - 1  # solver tick may round by 1 ps
    upper = math.ceil(duration_s * 1e12)
    if any(t < lower or t > upper or (i and t < times[i-1]) for i, t in enumerate(times)):
        raise SimulIDEError("Метки UART не упорядочены или выходят за время захвата.")
    return times


def compare_uart_byte_times(original: list[int], reconstructed: list[int], tolerance_s: float) -> dict:
    """Compare attested same-index TX byte times, not inferred response/command costs."""
    if (not original or len(original) != len(reconstructed) or len(original) > 65536 or
            type(tolerance_s) not in (int, float) or not math.isfinite(tolerance_s) or
            not 0 <= tolerance_s <= 60 or
            any(type(t) is not int or t < 0 for times in (original, reconstructed) for t in times)):
        raise SimulIDEError('Сравнение UART-времени требует двух полных одинаковых потоков байтов.')
    tolerance_ps = round(tolerance_s * 1e12)
    deltas = [abs(a - b) for a, b in zip(original, reconstructed)]
    bad = [i for i, delta in enumerate(deltas) if delta > tolerance_ps]
    return {'matched': not bad, 'tolerance_ps': tolerance_ps, 'compared_bytes': len(deltas),
            'outside_tolerance_count': len(bad), 'first_outside_index': bad[0] if bad else None,
            'first_outside_delta_ps': deltas[bad[0]] if bad else None,
            'max_delta_ps': max(deltas)}


def diagnose_uart_after_boundary(original: list[int], reconstructed: list[int],
                                 tolerance_s: float, boundary_s: float) -> dict:
    """Extra bounded TX observation; never replaces full-stream timing verdict."""
    if (type(boundary_s) not in (int, float) or not math.isfinite(boundary_s) or
            boundary_s < 0 or len(original) != len(reconstructed)):
        raise SimulIDEError('Некорректная граница диагностического окна UART.')
    cutoff = round(boundary_s * 1e12)
    pairs = [(a, b) for a, b in zip(original, reconstructed) if a >= cutoff and b >= cutoff]
    crossing = sum((a >= cutoff) != (b >= cutoff) for a, b in zip(original, reconstructed))
    if not pairs:
        return {'available': False, 'boundary_ps': cutoff, 'crossing_pairs': crossing,
                'reason': 'No paired TX bytes after selected boundary; full verdict unchanged'}
    assessed = compare_uart_byte_times([a for a, _ in pairs], [b for _, b in pairs], tolerance_s)
    return {'available': True, 'boundary_ps': cutoff, 'crossing_pairs': crossing,
            'excluded_before_count': len(original) - len(pairs) - crossing,
            **assessed, 'scope': 'Paired TX bytes after selected simulated-time boundary; '
                                  'full-stream UART timing still determines mismatch; no RX causality'}


def validate_pc_time_windows(reply: dict, requested: list[dict], flash_words: int,
                             *, top_limit: int = 128) -> dict:
    """Attest complete counters and bounded sparse PCs, not execution causality."""
    value = reply.get('bounded_pc_time_windows')
    if (not isinstance(value, dict) or value.get('requested') != requested or
            type(top_limit) is not int or top_limit not in (128, 512, 2048, 16384) or
            (top_limit == 16384 and len(requested) > 4) or
            type(value.get('top_limit', 128)) is not int or
            value.get('top_limit', 128) != top_limit or
            not isinstance(value.get('windows'), list) or len(value['windows']) != len(requested) or
            type(flash_words) is not int or not 0 < flash_words <= 262144):
        raise SimulIDEError('Runner не подтвердил окна наблюдения PC.')
    for index, entry in enumerate(value['windows']):
        if (not isinstance(entry, dict) or entry.get('index') != index or
                not isinstance(entry.get('top_pcs'), list) or len(entry['top_pcs']) > top_limit):
            raise SimulIDEError('Runner вернул неполное окно PC.')
        total, other, distinct = (entry.get(k) for k in ('total_steps', 'other_steps', 'distinct_pcs'))
        if any(type(v) not in (int, float) or not math.isfinite(v) or int(v) != v or not 0 <= v < 2**53
               for v in (total, other, distinct)):
            raise SimulIDEError('Неверные счётчики окна PC.')
        if distinct < len(entry['top_pcs']) or (distinct > top_limit) != (other > 0):
            raise SimulIDEError('Усечённая гистограмма PC противоречива.')
        seen = set()
        counts = []
        for pc in entry['top_pcs']:
            if not isinstance(pc, dict) or set(pc) != {'pc_word', 'steps'}:
                raise SimulIDEError('Неверная запись PC.')
            word, count = pc['pc_word'], pc['steps']
            if (type(word) is not int or not 0 <= word < flash_words or word in seen or
                    type(count) not in (int, float) or not math.isfinite(count) or
                    int(count) != count or not 0 < count < 2**53):
                raise SimulIDEError('Неверные адрес или счётчик PC.')
            seen.add(word)
            counts.append(int(count))
        if (int(total) != sum(counts) + int(other) or
                (distinct <= top_limit and distinct != len(counts)) or
                (distinct > top_limit and len(counts) != top_limit) or
                any(a < b for a, b in zip(counts, counts[1:]))):
            raise SimulIDEError('Сумма или порядок PC-шагов неверны.')
    return value


def validate_pc_scheduled_cycles(reply: dict, requested: list[dict], flash_words: int,
                                 *, top_limit: int = 128) -> dict:
    """Validate per-step AVR scheduled cycles on exactly the ranked PC windows.

    cyclesDone comes from the pinned SimulIDE AVR core *after* interrupt entry;
    entry overhead can be charged to the preceding PC. It is not elapsed
    wall-clock time, exclusive source-line cost or a hardware cycle proof.
    """
    value = validate_pc_time_windows(reply, requested, flash_words, top_limit=top_limit)
    for row in value['windows']:
        cycles = row.get('total_scheduled_cycles')
        other = row.get('other_scheduled_cycles')
        ranked = row.get('top_pc_scheduled_cycles')
        if (not isinstance(ranked, list) or len(ranked) != len(row['top_pcs']) or
                any(type(v) not in (int, float) or not math.isfinite(v) or int(v) != v or
                    not 0 <= v < 2**53 for v in [cycles, other, *ranked])):
            raise SimulIDEError('Runner не подтвердил ограниченные AVR-циклы PC.')
        if (sum(ranked) + other != cycles or cycles < row['total_steps'] or
                other < row['other_steps'] or
                any(c < p['steps'] for c, p in zip(ranked, row['top_pcs']))):
            raise SimulIDEError('Неверный баланс AVR-циклов PC.')
    return value


def validate_pc_irq_partition(reply: dict, requested: list[dict], flash_words: int,
                              *, top_limit: int = 128) -> dict:
    """Partition scheduled cycles by observed IRQ frame state, not by PC symbol.

    Transitions include the triggering instruction/RETI and possibly interrupt
    entry cycles; they are never attributed to main or an ISR body.
    """
    value = validate_pc_scheduled_cycles(reply, requested, flash_words, top_limit=top_limit)
    if len(requested) > 4:
        raise SimulIDEError('IRQ partition ограничен четырьмя окнами.')

    def count(item: dict, key: str) -> int:
        v = item.get(key)
        if type(v) not in (int, float) or not math.isfinite(v) or int(v) != v or not 0 <= v < 2**53:
            raise SimulIDEError('Неверный счётчик IRQ-разбиения.')
        return int(v)

    for row in value['windows']:
        part = row.get('irq_partition')
        if not isinstance(part, dict) or set(part) != {
                'foreground_steps', 'foreground_scheduled_cycles',
                'transition_steps', 'transition_scheduled_cycles', 'entries', 'exits',
                'irq_interior'}:
            raise SimulIDEError('Нет полного IRQ-разбиения окна.')
        bodies = part['irq_interior']
        if not isinstance(bodies, list) or len(bodies) > 64:
            raise SimulIDEError('Неверный список IRQ-ядер.')
        seen = set()
        body_steps = body_cycles = 0
        for body in bodies:
            if (not isinstance(body, dict) or set(body) != {'name', 'steps', 'scheduled_cycles'} or
                    not isinstance(body['name'], str) or not 0 < len(body['name']) <= 100 or
                    body['name'] in seen):
                raise SimulIDEError('Неверное имя IRQ-ядер.')
            seen.add(body['name'])
            steps, cycles = count(body, 'steps'), count(body, 'scheduled_cycles')
            if not steps or cycles < steps:
                raise SimulIDEError('Неверная длительность IRQ-ядра.')
            body_steps += steps
            body_cycles += cycles
        front_steps, front_cycles = count(part, 'foreground_steps'), count(part, 'foreground_scheduled_cycles')
        transition_steps, transition_cycles = count(part, 'transition_steps'), count(part, 'transition_scheduled_cycles')
        if (front_cycles < front_steps or transition_cycles < transition_steps or
                count(part, 'entries') > transition_steps or count(part, 'exits') > transition_steps or
                front_steps + transition_steps + body_steps != row['total_steps'] or
                front_cycles + transition_cycles + body_cycles != row['total_scheduled_cycles']):
            raise SimulIDEError('IRQ-разбиение не сохраняет число шагов и циклов.')
    return value


def validate_pc_branch_watch(reply: dict, requested: list[dict], flash_words: int,
                             branches: list[int], *, top_limit: int = 128) -> dict:
    """Validate BRBS/BRBC decisions against a full PC histogram, not source cost."""
    value = validate_pc_irq_partition(reply, requested, flash_words, top_limit=top_limit)
    observed = value.get('branch_words')
    if (not isinstance(branches, list) or not 1 <= len(branches) <= 64 or
            len(requested) > 4 or any(type(pc) is not int or not 0 <= pc < flash_words
                                      for pc in branches) or len(set(branches)) != len(branches) or
            observed != branches):
        raise SimulIDEError('Неверные или изменённые адреса условных ветвлений.')
    for row in value['windows']:
        choices = row.get('branch_watch')
        if (not isinstance(choices, list) or len(choices) != len(branches) or
                row['other_steps'] or row['other_scheduled_cycles']):
            raise SimulIDEError('Требуется полное PC-окно и все ветви.')
        counts = {p['pc_word']: p['steps'] for p in row['top_pcs']}
        for pc, item in zip(branches, choices):
            if not isinstance(item, dict) or set(item) != {'pc_word', 'opcode_word', 'taken', 'fallthrough'}:
                raise SimulIDEError('Неверное наблюдение условной ветви.')
            op = item['opcode_word']
            taken, fallthrough = item['taken'], item['fallthrough']
            if (item['pc_word'] != pc or type(op) is not int or not 0 <= op < 65536 or
                    (op & 0xF800) != 0xF000 or ((op >> 3) & 0x7f) == 0 or
                    any(type(v) not in (int, float) or not math.isfinite(v) or
                        int(v) != v or not 0 <= v < 2**53 for v in (taken, fallthrough)) or
                    int(taken + fallthrough) != counts.get(pc, 0)):
                raise SimulIDEError('Решения BRxx не сохраняют число исполнений PC.')
    return value


def validate_pc_entry_address_probes(reply: dict, requested: list[dict], flash_words: int,
                                     probes: list[dict], *, top_limit: int = 128) -> dict:
    """Check r25:r24 entry observations partition exact PC visits, not ABI truth.

    The ABI interpretation also requires an independent compiled-fixture
    control and verified symbol signatures/Flash. This validator alone cannot
    prove that the bytes are the original firmware's virtual address.
    """
    value = validate_pc_irq_partition(reply, requested, flash_words, top_limit=top_limit)
    if (not isinstance(probes, list) or not 1 <= len(probes) <= 4 or len(requested) > 4 or
            value.get('entry_probes') != probes):
        raise SimulIDEError('Неверные или изменённые ABI-пробы входных адресов.')
    pcs = set()
    for probe in probes:
        if not isinstance(probe, dict) or set(probe) != {
                'pc_word', 'ram_start', 'data_end', 'stack_start', 'stack_end'}:
            raise SimulIDEError('Неверный формат входной ABI-пробы.')
        pc, start, data, stack, end = (probe[k] for k in
            ('pc_word', 'ram_start', 'data_end', 'stack_start', 'stack_end'))
        if (any(type(v) is not int for v in (pc, start, data, stack, end)) or
                pc in pcs or not 0 <= pc < flash_words or
                not 0x20 <= start < data <= stack < end <= 65536):
            raise SimulIDEError('Входная ABI-проба вне Flash/SRAM или дублируется.')
        pcs.add(pc)
    for row in value['windows']:
        sample = row.get('entry_address_probes')
        if (not isinstance(sample, list) or len(sample) != len(probes) or
                row['other_steps'] or row['other_scheduled_cycles']):
            raise SimulIDEError('Входные адреса требуют полного PC-окна.')
        counts = {p['pc_word']: p['steps'] for p in row['top_pcs']}
        for requested_probe, item in zip(probes, sample):
            if (not isinstance(item, dict) or set(item) != {'pc_word', 'entries', 'regions'} or
                    item['pc_word'] != requested_probe['pc_word'] or
                    not isinstance(item['regions'], list) or len(item['regions']) != 6):
                raise SimulIDEError('Неполная таблица регионов входного адреса.')
            values = [item['entries'], *item['regions']]
            if (any(type(n) not in (int, float) or not math.isfinite(n) or int(n) != n or
                    not 0 <= n < 2**53 for n in values) or
                    sum(item['regions']) != item['entries'] or
                    item['entries'] != counts.get(item['pc_word'], 0)):
                raise SimulIDEError('Адресные регионы не сохраняют посещения входного PC.')
    return value


def validate_flash_pc_watch(reply: dict, addresses: list[int], duration_s: float,
                            serial_inputs: list[dict]) -> dict:
    """Attest bounded per-HEX PC samples, not dynamic function-call identity."""
    watch = reply.get('selected_flash_pc_watch')
    if not isinstance(watch, dict) or watch.get('addresses') != addresses or not isinstance(watch.get('windows'), list):
        raise SimulIDEError('Runner не подтвердил адреса наблюдения Flash PC.')
    if len(watch['windows']) != len(addresses):
        raise SimulIDEError('Runner вернул неполный список Flash PC.')
    bounds = [0, *(item['time_s'] for item in serial_inputs), duration_s]
    for address, item in zip(addresses, watch['windows']):
        if not isinstance(item, dict) or item.get('byte_address') != address or not isinstance(item.get('windows'), list):
            raise SimulIDEError('Runner вернул неверный адрес Flash PC.')
        if len(item['windows']) != len(bounds) - 1:
            raise SimulIDEError('Runner вернул неверное число окон Flash PC.')
        for index, window in enumerate(item['windows']):
            if not isinstance(window, dict) or window.get('window') != index:
                raise SimulIDEError('Runner вернул неверное окно Flash PC.')
            steps, first = window.get('steps'), window.get('first_time_ps')
            if (type(steps) not in (int, float) or not math.isfinite(steps) or
                    int(steps) != steps or not 0 <= steps < 2**53):
                raise SimulIDEError('Runner вернул неверный счётчик Flash PC.')
            if steps == 0 and first is not None:
                raise SimulIDEError('Runner вернул время без посещения Flash PC.')
            if steps and (type(first) not in (int, float) or not math.isfinite(first) or
                          int(first) != first or not
                          max(0, math.ceil(bounds[index] * 1e12) - 1) <= first <=
                          math.ceil(bounds[index + 1] * 1e12)):
                raise SimulIDEError('Runner вернул время Flash PC вне окна.')
    return watch


def summarize_uart_rx_delivery(trace: dict, inputs: list[dict]) -> dict:
    """Ordered UART0 decoder bytes for one run, not a software-buffer or causality proof.

    A truncated multi-USART trace cannot certify all expected bytes even when
    its aggregate counter matches. This is deliberately not a transcript PASS.
    """
    expected = b"".join(item["text"].encode("ascii") for item in inputs)
    events = trace["events"]
    decoded = bytes(item["byte"] for item in events
                    if item["event"] == "decoded" and item["module"].endswith("USART0Rx"))
    return {"expected_hex": expected.hex(), "decoded_hex": decoded.hex(),
            "expected_count": len(expected), "decoded_observed_count": len(decoded),
            "complete": None if trace["truncated"] else decoded == expected,
            "scope": "Selected USART0 ordered decoder bytes; no per-input causality, ISR, software ring-buffer or parser proof"}


def validate_uart_rx_trace(reply: dict, duration_s: float) -> dict:
    """Validate bounded receiver/FIFO observations, not a software-buffer proof."""
    trace = reply.get("uart_rx_trace")
    if not isinstance(trace, dict) or not isinstance(trace.get("events"), list):
        raise SimulIDEError("Runner не подтвердил события UART RX выбранного MCU.")
    events = trace["events"]
    if len(events) > 512 or type(trace.get("truncated")) is not bool:
        raise SimulIDEError("Неверный размер истории UART RX.")
    for key in ("decoded_count", "read_count", "overrun_count"):
        value = trace.get(key)
        if type(value) not in (int, float) or not math.isfinite(value) or int(value) != value or not 0 <= value < 1e9:
            raise SimulIDEError(f"Неверный счётчик UART RX: {key}.")
    decoded, read, overrun = (int(trace[key]) for key in ("decoded_count", "read_count", "overrun_count"))
    total = decoded + read
    if (overrun > decoded or
            (trace["truncated"] and (len(events) != 512 or total <= 512)) or
            (not trace["truncated"] and total != len(events))):
        raise SimulIDEError("Счётчики UART RX противоречат истории.")
    previous_time = -1
    observed_decoded = observed_read = observed_overrun = 0
    for event in events:
        if not isinstance(event, dict) or set(event) != {"module", "event", "byte", "overrun", "pending", "time_ps"}:
            raise SimulIDEError("Неверное событие UART RX.")
        when = event["time_ps"]
        if (not isinstance(event["module"], str) or not 0 < len(event["module"]) <= 128 or
                event["event"] not in ("decoded", "read") or
                type(event["byte"]) is not int or not 0 <= event["byte"] <= 255 or
                type(event["pending"]) is not int or not 0 <= event["pending"] <= 256 or
                type(event["overrun"]) is not bool or
                (event["overrun"] and event["event"] != "decoded") or
                type(when) not in (int, float) or not math.isfinite(when) or int(when) != when or
                not previous_time <= when <= math.ceil(duration_s * 1e12)):
            raise SimulIDEError("Неверные байт, очередь или время UART RX.")
        previous_time = when
        observed_decoded += event["event"] == "decoded"
        observed_read += event["event"] == "read"
        observed_overrun += event["overrun"]
    if (observed_decoded > decoded or observed_read > read or observed_overrun > overrun or
            (not trace["truncated"] and (observed_decoded, observed_read, observed_overrun) !=
             (decoded, read, overrun))):
        raise SimulIDEError("Счётчики UART RX не подтверждены событиями.")
    return trace


def validate_uart_rx_enable_trace(reply: dict, duration_s: float, flash_words: int) -> dict:
    """Validate RXEN changes of selected MCU, not the terminal's transmitted bytes."""
    trace = reply.get("uart_rx_enable_trace")
    if (type(flash_words) is not int or not 0 < flash_words <= 1_048_576 or
            not isinstance(trace, dict) or not isinstance(trace.get("events"), list)):
        raise SimulIDEError("Runner не подтвердил переходы RXEN выбранного AVR.")
    events = trace["events"]
    count = trace.get("count")
    if (type(count) not in (int, float) or not math.isfinite(count) or int(count) != count or
            not 0 <= count < 1e9 or len(events) > 64 or len(events) > count or
            type(trace.get("truncated")) is not bool or
            trace["truncated"] != (count > 64) or len(events) != min(64, count)):
        raise SimulIDEError("Неверная история RXEN выбранного AVR.")
    steps = trace.get("steps_before_first_usart0_enable")
    ranked = trace.get("pre_rxen_ranked_pcs")
    bins = trace.get("pre_rxen_flash_bins")
    if (steps is not None and (type(steps) not in (int, float) or
            not math.isfinite(steps) or int(steps) != steps or not 0 <= steps < 1e12)):
        raise SimulIDEError("Неверное число инструкций до RXEN0.")
    if not isinstance(ranked, list) or not isinstance(bins, list) or len(ranked) > 4096 or len(bins) > 16:
        raise SimulIDEError("Неверный профиль до RXEN0.")
    if steps is None and (ranked or bins):
        raise SimulIDEError("Профиль RXEN0 без перехода приёмника.")
    for series, address_key, cap in ((ranked, "pc_word", 4096), (bins, "word_begin", 16)):
        total = 0
        previous_rank = None
        seen = set()
        for point in series:
            if not isinstance(point, dict) or set(point) != {address_key, "steps"}:
                raise SimulIDEError("Неверный адрес профиля RXEN0.")
            address, frequency = point[address_key], point["steps"]
            if (type(address) is not int or not 0 <= address < flash_words or
                    (address_key == "word_begin" and address % 256) or address in seen or
                    type(frequency) not in (int, float) or not math.isfinite(frequency) or
                    int(frequency) != frequency or not 0 < frequency <= steps or
                    (previous_rank is not None and (-frequency, address) < previous_rank)):
                raise SimulIDEError("Неверная частота или Flash-адрес до RXEN0.")
            total += frequency
            previous_rank = (-frequency, address)
            seen.add(address)
        if (steps is not None and (total > steps or
                (steps > 0 and not series) or
                (len(series) < cap and total != steps))):
            raise SimulIDEError("Профиль RXEN0 не покрывает заявленные шаги.")
    previous_time = -1
    for event in events:
        if not isinstance(event, dict) or set(event) != {
                "module", "enabled", "control", "pc_word", "time_ps"}:
            raise SimulIDEError("Неверная запись перехода RXEN.")
        when = event["time_ps"]
        if (not isinstance(event["module"], str) or not 0 < len(event["module"]) <= 128 or
                type(event["enabled"]) is not bool or
                type(event["control"]) is not int or not 0 <= event["control"] <= 255 or
                event["enabled"] != bool(event["control"] & 0x10) or
                type(event["pc_word"]) is not int or not 0 <= event["pc_word"] < flash_words or
                type(when) not in (int, float) or not math.isfinite(when) or int(when) != when or
                not 0 <= when <= math.ceil(duration_s * 1e12) or when < previous_time):
            raise SimulIDEError("Неверные данные, PC или время изменения RXEN.")
        previous_time = when
    first_usart0 = next((event for event in events
                         if event["module"].endswith("USART0") and event["enabled"]), None)
    if (steps is None and first_usart0 is not None or
            steps is not None and first_usart0 is None and not trace["truncated"]):
        raise SimulIDEError("Переход RXEN0 и стартовый профиль противоречат друг другу.")
    return trace


def validate_uart_tx_write_trace(reply: dict, duration_s: float, flash_words: int) -> dict:
    """Check accepted USART data-register writes, not decoded terminal output."""
    trace = reply.get("uart_tx_write_trace")
    if (type(flash_words) is not int or not 0 < flash_words <= 1_048_576 or
            not isinstance(trace, dict) or not isinstance(trace.get("events"), list)):
        raise SimulIDEError("Runner не подтвердил записи в регистр UART TX.")
    events = trace["events"]
    count = trace.get("count")
    if (type(count) not in (int, float) or not math.isfinite(count) or int(count) != count or
            not 0 <= count < 1e9 or len(events) > 256 or len(events) > count or
            type(trace.get("truncated")) is not bool or
            trace["truncated"] != (count > 256) or len(events) != min(256, count)):
        raise SimulIDEError("Неверный размер истории UART TX.")
    startup_steps = trace.get("steps_before_first_write")
    hot = trace.get("pre_tx_pc_hotspots")
    if (type(startup_steps) not in (int, float) or not math.isfinite(startup_steps) or
            int(startup_steps) != startup_steps or not 0 <= startup_steps < 1e12 or
            not isinstance(hot, list) or len(hot) > 16 or
            (events and (not isinstance(events[0], dict) or
                         events[0].get("cpu_steps_before_write") != startup_steps))):
        raise SimulIDEError("Неверный профиль PC до первой записи UART TX.")
    seen_pcs = set()
    last_rank = None
    ranked_sum = 0
    for item in hot:
        if not isinstance(item, dict) or set(item) != {"pc_word", "opcode_word", "steps"}:
            raise SimulIDEError("Неверная точка профиля UART TX.")
        pc, opcode, steps = (item[k] for k in ("pc_word", "opcode_word", "steps"))
        if (type(pc) is not int or not 0 <= pc < flash_words or pc in seen_pcs or
                type(opcode) is not int or not 0 <= opcode <= 65535 or
                type(steps) not in (int, float) or not math.isfinite(steps) or
                int(steps) != steps or not 0 < steps <= startup_steps or
                (last_rank is not None and (-steps, pc) < last_rank)):
            raise SimulIDEError("Неверные PC или частота до первого UART TX.")
        ranked_sum += steps
        seen_pcs.add(pc)
        last_rank = (-steps, pc)
    if ranked_sum > startup_steps or (startup_steps and not hot):
        raise SimulIDEError("Профиль UART TX противоречит числу шагов.")
    bins = trace.get("pre_tx_flash_bins")
    if not isinstance(bins, list) or len(bins) > 16 or (startup_steps and not bins):
        raise SimulIDEError("Отсутствует профиль Flash-диапазонов до UART TX.")
    bin_sum = 0
    seen_bins = set()
    previous_rank = None
    for item in bins:
        if not isinstance(item, dict) or set(item) != {"word_begin", "steps"}:
            raise SimulIDEError("Неверный Flash-диапазон до UART TX.")
        begin, steps = item["word_begin"], item["steps"]
        if (type(begin) is not int or not 0 <= begin < flash_words or begin % 256 or
                begin in seen_bins or type(steps) not in (int, float) or
                not math.isfinite(steps) or int(steps) != steps or
                not 0 < steps <= startup_steps or
                (previous_rank is not None and (-steps, begin) < previous_rank)):
            raise SimulIDEError("Неверный адрес или частота Flash-диапазона.")
        bin_sum += steps
        seen_bins.add(begin)
        previous_rank = (-steps, begin)
    if bin_sum > startup_steps:
        raise SimulIDEError("Профиль Flash-диапазонов противоречит числу шагов.")
    ranked = trace.get("pre_tx_ranked_pcs")
    if not isinstance(ranked, list) or len(ranked) > 4096 or (startup_steps and not ranked):
        raise SimulIDEError("Отсутствует ограниченный профиль PC до UART TX.")
    ranked_coverage = 0
    seen_ranked = set()
    previous_rank = None
    for item in ranked:
        if not isinstance(item, dict) or set(item) != {"pc_word", "steps"}:
            raise SimulIDEError("Неверная частота PC до UART TX.")
        pc, steps = item["pc_word"], item["steps"]
        if (type(pc) is not int or not 0 <= pc < flash_words or pc in seen_ranked or
                type(steps) not in (int, float) or not math.isfinite(steps) or
                int(steps) != steps or not 0 < steps <= startup_steps or
                (previous_rank is not None and (-steps, pc) < previous_rank)):
            raise SimulIDEError("Неверная ограниченная история PC до UART TX.")
        ranked_coverage += steps
        seen_ranked.add(pc)
        previous_rank = (-steps, pc)
    if (ranked_coverage > startup_steps or
            [(x["pc_word"], x["steps"]) for x in hot] !=
            [(x["pc_word"], x["steps"]) for x in ranked[:len(hot)]]):
        raise SimulIDEError("Профили горячих PC и отсортированной истории расходятся.")
    previous_time = -1
    previous_steps = 0
    for event in events:
        if not isinstance(event, dict) or set(event) != {
                "module", "byte", "pc_word", "opcode_word", "cpu_steps_before_write", "time_ps"}:
            raise SimulIDEError("Неверная запись UART TX.")
        when = event["time_ps"]
        if (not isinstance(event["module"], str) or not 0 < len(event["module"]) <= 128 or
                type(event["byte"]) is not int or not 0 <= event["byte"] <= 255 or
                type(event["pc_word"]) is not int or not 0 <= event["pc_word"] < flash_words or
                type(event["opcode_word"]) is not int or not 0 <= event["opcode_word"] <= 65535 or
                type(event["cpu_steps_before_write"]) not in (int, float) or
                not math.isfinite(event["cpu_steps_before_write"]) or
                int(event["cpu_steps_before_write"]) != event["cpu_steps_before_write"] or
                not previous_steps <= event["cpu_steps_before_write"] < 1e12 or
                type(when) not in (int, float) or not math.isfinite(when) or int(when) != when or
                not 0 <= when <= math.ceil(duration_s * 1e12) or when < previous_time):
            raise SimulIDEError("Неверные данные, PC или время записи UART TX.")
        previous_time = when
        previous_steps = event["cpu_steps_before_write"]
    return trace


def validate_uart_irq_trace(reply: dict, duration_s: float, flash_words: int) -> dict:
    """Validate RX interrupt dispatch/RETI observations; not ISR buffer writes."""
    if type(flash_words) is not int or not 0 < flash_words <= 1_048_576:
        raise SimulIDEError("Неверный размер Flash для проверки векторов UART RX.")
    trace = reply.get("uart_rx_irq_trace")
    if not isinstance(trace, dict) or not isinstance(trace.get("events"), list):
        raise SimulIDEError("Runner не подтвердил прерывания UART RX выбранного MCU.")
    events = trace["events"]
    if len(events) > 128 or type(trace.get("truncated")) is not bool:
        raise SimulIDEError("Неверная история прерываний UART RX.")
    for key in ("entry_count", "exit_count"):
        value = trace.get(key)
        if type(value) not in (int, float) or not math.isfinite(value) or int(value) != value or not 0 <= value < 1e9:
            raise SimulIDEError("Неверный счётчик прерываний UART RX.")
    entries, exits = int(trace["entry_count"]), int(trace["exit_count"])
    if (exits > entries or (trace["truncated"] and (len(events) != 128 or entries + exits <= 128)) or
            (not trace["truncated"] and entries + exits != len(events))):
        raise SimulIDEError("Счётчики и история прерываний UART RX противоречат друг другу.")
    final = trace.get("final_state")
    if not isinstance(final, dict) or set(final) != {
            "pc_word", "sreg", "ucsr0a", "ucsr0b", "irq_controller_enabled", "rx_irq_pending"}:
        raise SimulIDEError("Отсутствует финальное состояние RX-прерываний.")
    if (type(final["pc_word"]) is not int or not 0 <= final["pc_word"] < flash_words or
            any(type(final[key]) is not int or not 0 <= final[key] <= 255
                for key in ("sreg", "ucsr0a", "ucsr0b")) or
            type(final["irq_controller_enabled"]) is not bool or
            type(final["rx_irq_pending"]) is not bool):
        raise SimulIDEError("Неверные регистры финального состояния RX-прерываний.")
    transitions = trace.get("global_irq_transitions")
    count = trace.get("global_irq_transition_count")
    if (not isinstance(transitions, list) or len(transitions) > 64 or
            type(count) not in (int, float) or not math.isfinite(count) or
            int(count) != count or not len(transitions) <= count < 1e9 or
            (count <= 64 and len(transitions) != count)):
        raise SimulIDEError("Неверная история глобального флага прерываний.")
    previous_transition_time = -1
    for event in transitions:
        if not isinstance(event, dict) or set(event) != {
                "pc_word_before", "pc_word_after", "sreg_i", "controller_enabled", "time_ps"}:
            raise SimulIDEError("Неверное изменение глобального флага прерываний.")
        when = event["time_ps"]
        if (any(type(event[key]) is not int or not 0 <= event[key] < flash_words
                for key in ("pc_word_before", "pc_word_after")) or
                type(event["sreg_i"]) is not bool or type(event["controller_enabled"]) is not bool or
                type(when) not in (int, float) or not math.isfinite(when) or int(when) != when or
                not previous_transition_time <= when <= math.ceil(duration_s * 1e12)):
            raise SimulIDEError("Неверные PC или время изменения глобального флага прерываний.")
        previous_transition_time = when
    if transitions and (transitions[-1]["sreg_i"] != bool(final["sreg"] & 0x80) or
                        transitions[-1]["controller_enabled"] != final["irq_controller_enabled"]):
        raise SimulIDEError("Финальное состояние IRQ противоречит истории переходов.")
    observed_entries = observed_exits = 0
    previous_time = -1
    for event in events:
        if not isinstance(event, dict) or set(event) != {"name", "event", "vector_word", "pc_word", "time_ps"}:
            raise SimulIDEError("Неверное событие прерывания UART RX.")
        name, kind, vector, pc, when = (event[k] for k in ("name", "event", "vector_word", "pc_word", "time_ps"))
        if (not isinstance(name, str) or not 0 < len(name) <= 128 or
                not (name.endswith("USART0_R") or name.endswith("USART_R")) or
                kind not in ("entry", "exit") or
                type(vector) is not int or not 0 < vector < flash_words or
                type(pc) is not int or not 0 <= pc < flash_words or
                type(when) not in (int, float) or not math.isfinite(when) or int(when) != when or
                not previous_time <= when <= math.ceil(duration_s * 1e12) or
                (kind == "entry" and pc != vector)):
            raise SimulIDEError("Неверный вектор, PC или время прерывания UART RX.")
        previous_time = when
        observed_entries += kind == "entry"
        observed_exits += kind == "exit"
        if observed_exits > observed_entries:
            raise SimulIDEError("Выход из UART RX ISR предшествует входу.")
    if (observed_entries > entries or observed_exits > exits or
            (not trace["truncated"] and (observed_entries, observed_exits) != (entries, exits))):
        raise SimulIDEError("События прерывания UART RX не подтверждают счётчики.")
    return trace


def validate_loaded_flash(reply: dict, firmware: str | Path) -> None:
    """Fail closed when the MCU actually executes different Flash than the HEX.

    SR2 reserves more words than an AVR may physically expose; hash the runner's
    declared *whole* word array, filling absent Intel HEX bytes with erased 0xFF.
    This is an attestation by our managed runner, not proof of circuit behavior.
    """
    words = reply.get("flash_size_words")
    if type(words) is not int or not 1 <= words <= 1_048_576:
        raise SimulIDEError("Runner не подтвердил размер загруженной Flash.")
    image = load_firmware_image(firmware)
    if not image.is_hex or image.byte_map is None:
        raise SimulIDEError("Для проверки Flash требуется Intel HEX.")
    expected = bytearray(b"\xff") * (2 * words)
    for address, value in image.byte_map.items():
        if address >= len(expected):
            raise SimulIDEError("Прошивка выходит за пределы Flash выбранного MCU.")
        expected[address] = value
    digest = hashlib.sha256(expected).hexdigest()
    check = reply.get("flash_populated_byte_check")
    if (not isinstance(check, dict) or type(check.get("checked")) is not int or
            check["checked"] != len(image.byte_map) or check.get("mismatched") != 0 or
            check.get("first") != [] or
            any(reply.get(key) != digest for key in ("flash_sha256_before_sim",
                                                   "flash_sha256_after_start",
                                                   "flash_sha256_after_run"))):
        raise SimulIDEError("Flash в SimulIDE не совпадает с выбранным HEX до/после симуляции; проверка отменена.")


def validate_physical_sp(reply: dict, duration_s: float) -> dict:
    """Check a runner's per-instruction AVR SP summary, not heap or collision."""
    samples = reply.get("physical_sp_samples")
    if not isinstance(samples, dict):
        raise SimulIDEError("Runner не подтвердил измерение физического стека AVR.")
    count = samples.get("count")
    if (type(count) not in (int, float) or not math.isfinite(count) or
            int(count) != count or not 0 < count < 1e12):
        raise SimulIDEError("Неверное число отсчётов физического стека AVR.")
    for key in ("first", "last", "min", "ram_start", "ram_end"):
        value = samples.get(key)
        if type(value) is not int or not 0 <= value <= 65535:
            raise SimulIDEError(f"Неверный адрес физического стека AVR: {key}.")
    at = samples.get("min_time_ps")
    if (type(at) not in (int, float) or not math.isfinite(at) or int(at) != at or
            not 0 <= at <= math.ceil(duration_s * 1e12)):
        raise SimulIDEError("Неверное время минимума физического стека AVR.")
    if samples["ram_start"] >= samples["ram_end"] or samples["min"] > min(samples["first"], samples["last"]):
        raise SimulIDEError("Отсчёты физического стека AVR противоречат границам SRAM.")
    outside = samples.get("outside_sram_count")
    if (type(outside) not in (int, float) or not math.isfinite(outside) or
            int(outside) != outside or not 0 <= outside <= count):
        raise SimulIDEError("Неверное число выходов SP за границы SRAM.")
    first_outside = samples.get("first_outside_sp")
    first_pc = samples.get("first_outside_pc_word")
    first_at = samples.get("first_outside_time_ps")
    if outside:
        if (type(first_outside) is not int or not 0 <= first_outside <= 65535 or
                samples["ram_start"] <= first_outside <= samples["ram_end"] or
                type(first_pc) is not int or not 0 <= first_pc < 131072 or
                type(first_at) not in (int, float) or not math.isfinite(first_at) or
                int(first_at) != first_at or not 0 <= first_at <= math.ceil(duration_s * 1e12)):
            raise SimulIDEError("Неверная запись о выходе SP за границы SRAM.")
    elif first_outside is not None or first_pc is not None or first_at is not None:
        raise SimulIDEError("Выход SP за границы SRAM не подтверждён счётчиком.")
    def check_sp_changes(changes: object, *, until: int) -> None:
        if not isinstance(changes, list) or len(changes) > 32:
            raise SimulIDEError("Неверная история изменений физического SP.")
        previous_time = -1
        for change in changes:
            keys = {"before", "after", "pc_word_after", "time_ps"}
            extra = set(change) - keys if isinstance(change, dict) else set()
            if not isinstance(change, dict) or not keys <= set(change) or not extra <= {
                    "pc_word_before", "opcode_word_before", "pc_word_after_instruction"}:
                raise SimulIDEError("Неверная запись изменения физического SP.")
            before, after, pc, when = (change[k] for k in ("before", "after", "pc_word_after", "time_ps"))
            if "opcode_word_before" in change and (
                    type(change["opcode_word_before"]) is not int or
                    not 0 <= change["opcode_word_before"] <= 0xFFFF):
                raise SimulIDEError("Неверный opcode при изменении физического SP.")
            for pc_key in ("pc_word_before", "pc_word_after_instruction"):
                if pc_key in change and (type(change[pc_key]) is not int or
                                         not 0 <= change[pc_key] < 131072):
                    raise SimulIDEError("Неверный PC при изменении физического SP.")
            if (type(before) is not int or type(after) is not int or
                    not 0 <= before <= 65535 or not 0 <= after <= 65535 or before == after or
                    type(pc) is not int or not 0 <= pc < 131072 or
                    type(when) not in (int, float) or not math.isfinite(when) or int(when) != when or
                    not previous_time <= when <= until):
                raise SimulIDEError("Неверные адреса или время изменения физического SP.")
            previous_time = when

    if "first_outside_sp_changes" in samples:
        changes = samples["first_outside_sp_changes"]
        check_sp_changes(changes, until=int(first_at) if outside else math.ceil(duration_s * 1e12))
        if not outside and changes:
            raise SimulIDEError("История выхода SP без события выхода за SRAM.")
        if outside and changes and changes[-1]["after"] != first_outside:
            raise SimulIDEError("Последнее изменение SP не соответствует выходу за SRAM.")
    checkpoints = samples.get("checkpoints")
    if not isinstance(checkpoints, list) or len(checkpoints) > 8:
        raise SimulIDEError("Неверные контрольные точки физического стека AVR.")
    previous_sp, previous_time = 65536, -1
    for item in checkpoints:
        keys = {"sp", "pc_word", "time_ps", "top_word_candidate"}
        if not isinstance(item, dict) or set(item) not in (keys, keys | {"recent_sp_changes"}):
            raise SimulIDEError("Неверная контрольная точка физического стека AVR.")
        sp, pc, when = item["sp"], item["pc_word"], item["time_ps"]
        if "recent_sp_changes" in item:
            check_sp_changes(item["recent_sp_changes"], until=int(when) if type(when) in (int, float) and math.isfinite(when) else -1)
        raw_top = item["top_word_candidate"]
        if (raw_top is not None and (type(raw_top) is not int or not 0 <= raw_top <= 0xFFFFFF)):
            raise SimulIDEError("Неверное слово на вершине физического стека AVR.")
        if (type(sp) is not int or not 0 <= sp <= previous_sp or
                type(pc) is not int or not 0 <= pc < 131072 or
                type(when) not in (int, float) or not math.isfinite(when) or
                int(when) != when or not previous_time <= when <= math.ceil(duration_s * 1e12)):
            raise SimulIDEError("Неверная глубина, PC или время контрольной точки стека AVR.")
        previous_sp, previous_time = sp, when
    # An out-of-range SP is a finding, not a malformed runner response.
    return samples


def validate_scenario(scenario: dict, inventory: dict, circ_id: str) -> dict:
    """Use explicit circuit endpoint IDs; never infer stimuli from a HEX."""
    if not isinstance(scenario, dict):
        raise SimulIDEError("Сценарий должен быть JSON-объектом.")
    # Unknown fields must fail closed: silently ignoring a requested stimulus
    # could report a false PASS for an untested command parser.
    unsupported = set(scenario) - {"duration_s", "tolerance_s", "inputs", "channels", "serial", "watch_flash_byte_addresses", "pc_time_windows", "pc_time_top_limit", "pc_time_irq_partition", "pc_time_branch_words", "pc_entry_address_probes"}
    if unsupported:
        raise SimulIDEError("Сценарий содержит неподдерживаемые поля: "
                            + ", ".join(sorted(map(str, unsupported)))
                            + ". Неподтверждённые воздействия запрещены.")
    try:
        duration = float(scenario["duration_s"])
        tolerance = float(scenario.get("tolerance_s", 0.01))
    except (KeyError, TypeError, ValueError) as exc:
        raise SimulIDEError("Укажите duration_s и tolerance_s в секундах.") from exc
    if not 0 < duration <= 300 or not math.isfinite(duration):
        raise SimulIDEError("duration_s должен быть в диапазоне (0, 300] секунд.")
    if not 0 <= tolerance <= 60 or not math.isfinite(tolerance):
        raise SimulIDEError("tolerance_s должен быть в диапазоне [0, 60] секунд.")
    pins = {pin for net in inventory["nets"] for pin in net["pins"]}
    raw_inputs = scenario.get("inputs", [])
    channels = scenario.get("channels", {})
    if not isinstance(raw_inputs, list) or len(raw_inputs) > 1000:
        raise SimulIDEError("inputs должен быть списком до 1000 событий.")
    if not isinstance(channels, dict) or not 1 <= len(channels) <= 128:
        raise SimulIDEError("channels: укажите 1..128 цифровых VCD-каналов (оригинал → реконструкция).")
    if any(not isinstance(k, str) or not isinstance(v, str) or not k or not v for k, v in channels.items()):
        raise SimulIDEError("Имена каналов VCD должны быть непустыми строками.")
    if len(set(channels.values())) != len(channels):
        raise SimulIDEError("Один канал реконструкции не может соответствовать двум каналам оригинала.")
    inputs = []
    for item in raw_inputs:
        if not isinstance(item, dict) or item.get("pinid") not in pins:
            raise SimulIDEError("Вход pinid должен буквально присутствовать в соединениях схемы.")
        if not isinstance(item.get("value"), int) or isinstance(item["value"], bool) or item["value"] not in (0, 1):
            raise SimulIDEError("Значение цифрового входа может быть только 0 или 1.")
        try:
            time_s = float(item["time_s"])
        except (KeyError, TypeError, ValueError) as exc:
            raise SimulIDEError("У входа требуется time_s.") from exc
        if not math.isfinite(time_s) or not 0 <= time_s < duration or (inputs and time_s < inputs[-1]["time_s"]):
            raise SimulIDEError("События входов должны идти по времени 0..duration_s.")
        inputs.append({"time_s": time_s, "pinid": item["pinid"], "value": item["value"]})
    if circ_id not in {m["CircId"] for m in inventory["mcus"]}:
        raise SimulIDEError("Выбранный MCU отсутствует в схеме.")
    plan = {"duration_s": duration, "tolerance_s": tolerance, "inputs": inputs, "channels": channels}
    if 'pc_time_windows' in scenario:
        windows = scenario['pc_time_windows']
        if not isinstance(windows, list) or not 1 <= len(windows) <= 8:
            raise SimulIDEError('pc_time_windows: нужны 1..8 ограниченных временных окон.')
        checked = []
        for window in windows:
            if not isinstance(window, dict) or set(window) != {'start_s', 'end_s'}:
                raise SimulIDEError('pc_time_windows: неверный формат окна.')
            start, end = window['start_s'], window['end_s']
            if (type(start) not in (int, float) or type(end) not in (int, float) or
                    not math.isfinite(start) or not math.isfinite(end) or
                    not 0 <= start < end <= duration or
                    round(start * 1e12) >= round(end * 1e12)):
                raise SimulIDEError('pc_time_windows: окно за пределами симуляции.')
            checked.append({'start_s': float(start), 'end_s': float(end)})
        plan['pc_time_windows'] = checked
    if 'pc_time_top_limit' in scenario:
        if ('pc_time_windows' not in plan or type(scenario['pc_time_top_limit']) is not int or
                scenario['pc_time_top_limit'] not in (512, 2048, 16384) or
                scenario['pc_time_top_limit'] == 16384 and len(plan['pc_time_windows']) > 4):
            raise SimulIDEError('pc_time_top_limit: только явный top-512/2048 или top-16384 для 1..4 PC-окон.')
        plan['pc_time_top_limit'] = scenario['pc_time_top_limit']
    if 'pc_time_irq_partition' in scenario:
        if (scenario['pc_time_irq_partition'] is not True or
                'pc_time_windows' not in plan or len(plan['pc_time_windows']) > 4):
            raise SimulIDEError('pc_time_irq_partition: только true и 1..4 PC-окна.')
        plan['pc_time_irq_partition'] = True
    if 'pc_time_branch_words' in scenario:
        words = scenario['pc_time_branch_words']
        if (plan.get('pc_time_irq_partition') is not True or
                not isinstance(words, list) or not 1 <= len(words) <= 64 or
                any(type(pc) is not int or not 0 <= pc < 262144 for pc in words) or
                len(set(words)) != len(words)):
            raise SimulIDEError('pc_time_branch_words: нужны 1..64 разных PC и IRQ-разбиение.')
        plan['pc_time_branch_words'] = words[:]
    if 'pc_entry_address_probes' in scenario:
        probes = scenario['pc_entry_address_probes']
        if (plan.get('pc_time_irq_partition') is not True or
                not isinstance(probes, list) or not 1 <= len(probes) <= 4):
            raise SimulIDEError('pc_entry_address_probes: нужны 1..4 PC и IRQ-разбиение.')
        seen = set()
        for probe in probes:
            if not isinstance(probe, dict) or set(probe) != {
                    'pc_word', 'ram_start', 'data_end', 'stack_start', 'stack_end'}:
                raise SimulIDEError('pc_entry_address_probes: неверная структура.')
            pc, start, data, stack, end = (probe[k] for k in
                ('pc_word', 'ram_start', 'data_end', 'stack_start', 'stack_end'))
            if (any(type(v) is not int for v in (pc, start, data, stack, end)) or
                    pc in seen or not 0 <= pc < 262144 or
                    not 0x20 <= start < data <= stack < end <= 65536):
                raise SimulIDEError('pc_entry_address_probes: адреса Flash/SRAM неверны.')
            seen.add(pc)
        plan['pc_entry_address_probes'] = [dict(x) for x in probes]
    if "watch_flash_byte_addresses" in scenario:
        addresses = scenario["watch_flash_byte_addresses"]
        if (not isinstance(addresses, list) or not 1 <= len(addresses) <= 16 or
                any(type(a) is not int or a < 0 or a >= 524288 or a % 2 for a in addresses) or
                len(set(addresses)) != len(addresses)):
            raise SimulIDEError("watch_flash_byte_addresses: нужны 1..16 различных чётных байтовых адресов Flash.")
        plan["watch_flash_byte_addresses"] = addresses[:]
    if "serial" in scenario:
        serial = scenario["serial"]
        if not isinstance(serial, dict) or set(serial) - {"terminal_id", "baudrate", "inputs", "capture_from_s", "required_outputs", "timing_tolerance_s", "timing_diagnostic_from_s"}:
            raise SimulIDEError("serial: неизвестные поля или неверный формат.")
        terminal_id = serial.get("terminal_id")
        terminal = next((c for c in inventory["components"] if c["id"] == terminal_id), None)
        if not terminal or terminal["type"] != "SerialTerm":
            raise SimulIDEError("serial.terminal_id должен указывать на SerialTerm в схеме.")
        baud = serial.get("baudrate")
        if type(baud) is not int or not 300 <= baud <= 1000000:
            raise SimulIDEError("serial.baudrate должен быть целым в диапазоне 300..1000000.")
        # SimulIDE serialises IntProp with units, e.g. "115200 _Bauds".
        if str(terminal["properties"].get("Baudrate", "")).split(" ", 1)[0] != str(baud):
            raise SimulIDEError("Baudrate терминала в схеме и сценарии не совпадают.")
        # Terminal TX is MCU RX; terminal RX is MCU TX. Never attach the
        # virtual terminal to an unrelated circuit silently.
        rx, tx = ({"mega2560": ("PORTE0", "PORTE1"),
                   "mega328": ("PORTD0", "PORTD1")}.get(
                           next((m["id"] or m["CircId"].rsplit("-", 1)[0]
                                 for m in inventory["mcus"] if m["CircId"] == circ_id), ""), (None, None)))
        if rx is None:
            raise SimulIDEError("serial: MCU не поддерживается текущим UART runner.")
        for terminal_pin, mcu_pin in (("pin0", rx), ("pin1", tx)):
            if not any({f"{terminal_id}-{terminal_pin}", f"{circ_id}-{mcu_pin}"} <= set(net["pins"])
                       for net in inventory["nets"]):
                raise SimulIDEError(f"serial: {terminal_pin} не соединён с {mcu_pin} выбранного MCU.")
        try:
            capture_from = float(serial.get("capture_from_s", 0))
        except (TypeError, ValueError) as exc:
            raise SimulIDEError("serial.capture_from_s должен быть числом.") from exc
        if not math.isfinite(capture_from) or not 0 <= capture_from < duration:
            raise SimulIDEError("serial.capture_from_s вне времени симуляции.")
        events = serial.get("inputs")
        if not isinstance(events, list) or not 1 <= len(events) <= 100:
            raise SimulIDEError("serial.inputs: требуется 1..100 строк.")
        cleaned, last_time, total_bytes = [], -1.0, 0
        for event in events:
            if not isinstance(event, dict) or set(event) != {"time_s", "text"}:
                raise SimulIDEError("serial.inputs: нужны time_s и text.")
            try:
                when = float(event["time_s"])
            except (TypeError, ValueError) as exc:
                raise SimulIDEError("serial.inputs: неверное время.") from exc
            text = event["text"]
            if (not math.isfinite(when) or not capture_from <= when < duration or when < last_time or
                    not isinstance(text, str) or not text or len(text) > 256 or
                    any(ord(ch) > 126 or (ord(ch) < 32 and ch not in "\r\n") for ch in text)):
                raise SimulIDEError("serial.inputs: нужны упорядоченные ASCII-строки в пределах длительности.")
            total_bytes += len(text)
            last_time = when
            cleaned.append({"time_s": when, "text": text})
        if total_bytes > 4096:
            raise SimulIDEError("serial.inputs: не более 4096 байт за прогон.")
        required = serial.get("required_outputs", [])
        if (not isinstance(required, list) or len(required) > 100 or
                any(not isinstance(x, str) or not x or len(x) > 256 or not x.isascii() for x in required)):
            raise SimulIDEError("serial.required_outputs: список непустых ASCII-фрагментов.")
        plan["serial"] = {"terminal_id": terminal_id, "baudrate": baud,
                          "capture_from_s": capture_from, "inputs": cleaned,
                          "required_outputs": required}
        if 'timing_tolerance_s' in serial:
            tx_tolerance = serial['timing_tolerance_s']
            if (type(tx_tolerance) not in (int, float) or
                    not math.isfinite(tx_tolerance) or not 0 <= tx_tolerance <= 60):
                raise SimulIDEError('serial.timing_tolerance_s: нужен конечный допуск [0, 60] секунд.')
            plan['serial']['timing_tolerance_s'] = float(tx_tolerance)
        if 'timing_diagnostic_from_s' in serial:
            cutoff = serial['timing_diagnostic_from_s']
            if (type(cutoff) not in (int, float) or not math.isfinite(cutoff) or
                    'timing_tolerance_s' not in plan['serial'] or
                    not capture_from <= cutoff < duration):
                raise SimulIDEError('serial.timing_diagnostic_from_s: нужна граница внутри UART-захвата с допуском.')
            plan['serial']['timing_diagnostic_from_s'] = float(cutoff)
    return plan


class SimulIDEAutomation:
    def __init__(self, runner: str | Path, *, timeout_s: float = 120):
        self.runner = Path(runner).expanduser().resolve()
        if not self.runner.is_file():
            raise SimulIDEError("Укажите отдельный исполняемый файл управляемой сборки SimulIDE.")
        if not 1 <= timeout_s <= 600:
            raise SimulIDEError("Недопустимый таймаут runner.")
        self.timeout_s = timeout_s

    def _request(self, flag: str, payload: dict | None = None) -> dict:
        try:
            proc = subprocess.run(
                [str(self.runner), flag], input=(json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8") if payload else b"",
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(self.runner.parent),
                timeout=min(self.timeout_s, 5) if flag == "--mcu-ide-capabilities" else self.timeout_s,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SimulIDEError(f"Управляемая SimulIDE не ответила: {exc}") from exc
        if len(proc.stdout) > 4_000_000:
            raise SimulIDEError("Runner вернул слишком большой ответ.")
        try:
            response = json.loads(proc.stdout)
        except (ValueError, UnicodeError) as exc:
            if proc.returncode:
                raise SimulIDEError(f"Runner завершился с кодом {proc.returncode}: "
                                     + proc.stderr.decode("utf-8", errors="replace")[:400]) from exc
            raise SimulIDEError("Runner не вернул корректный JSON-ответ.") from exc
        if not isinstance(response, dict) or response.get("protocol") != PROTOCOL:
            raise SimulIDEError("Этот исполняемый файл не поддерживает протокол автоматизации IDE.")
        if response.get("error"):
            raise SimulIDEError(f"Runner: {response['error']}")
        if proc.returncode:
            raise SimulIDEError(f"Runner завершился с кодом {proc.returncode} без объяснения ошибки.")
        return response

    def capabilities(self) -> dict:
        result = self._request("--mcu-ide-capabilities")
        if not all(result.get(key) is True for key in ("fresh_instance", "simulated_time", "digital_inputs", "vcd_capture")):
            raise SimulIDEError("Runner не поддерживает изолированные запуски, входы, время или VCD-захват.")
        return result

    def verify(self, circuit: str | Path, circ_id: str, mcu: str,
               original: str | Path, reconstructed: str | Path,
               scenario: dict, output_dir: str | Path) -> dict:
        runner_digest = _sha256(self.runner)
        caps = self.capabilities()  # fail before preparing circuits or claiming results
        if mcu.lower() not in [str(x).lower() for x in caps.get("mcus", [])]:
            raise SimulIDEError(f"Runner не заявил поддержку MCU {mcu}.")
        if "serial" in scenario and caps.get("serial_uart") is not True:
            raise SimulIDEError("Runner не подтвердил UART-подачу и захват байтов.")
        if "serial" in scenario and caps.get("uart_rx_trace") is not True:
            raise SimulIDEError("Runner не подтверждает доставку UART-входов до приёмника выбранного MCU.")
        if (isinstance(scenario.get('serial'), dict) and
                'timing_tolerance_s' in scenario['serial'] and
                caps.get('serial_timestamps') is not True):
            raise SimulIDEError('Runner не подтвердил временные метки UART для запрошенного допуска.')
        if "watch_flash_byte_addresses" in scenario and caps.get("selected_flash_pc_watch") is not True:
            raise SimulIDEError("Runner не поддерживает наблюдение выбранных Flash PC.")
        if 'pc_time_windows' in scenario and caps.get('bounded_pc_time_windows') is not True:
            raise SimulIDEError('Runner не поддерживает ограниченные временные окна PC.')
        if 'pc_time_top_limit' in scenario and caps.get(f"bounded_pc_time_windows_{scenario['pc_time_top_limit']}") is not True:
            raise SimulIDEError('Runner не подтвердил расширенный PC-лимит для окон.')
        if 'pc_time_irq_partition' in scenario and caps.get('bounded_pc_irq_partition') is not True:
            raise SimulIDEError('Runner не подтвердил IRQ-разбиение выбранных PC-окон.')
        if 'pc_time_branch_words' in scenario and caps.get('bounded_pc_branch_watch') is not True:
            raise SimulIDEError('Runner не подтвердил ограниченные BRxx-счётчики.')
        if 'pc_entry_address_probes' in scenario and caps.get('bounded_pc_entry_address_probe') is not True:
            raise SimulIDEError('Runner не подтвердил наблюдение ABI-входного адреса.')
        source = Path(circuit).resolve()
        inventory = inspect_circuit(source)
        plan = validate_scenario(scenario, inventory, circ_id)
        template_hash = _sha256(source)
        root = Path(output_dir) / uuid.uuid4().hex[:12]
        suffix = source.suffix.lower()
        runs = []
        uart_times: list[list[int]] = []
        for label, firmware in (("original", original), ("reconstructed", reconstructed)):
            if _sha256(source) != template_hash:
                raise SimulIDEError("Исходная схема изменилась между запусками.")
            run_dir = root / label
            run_dir.mkdir(parents=True, exist_ok=True)
            prepared = prepare_circuit(source, circ_id, firmware, mcu, run_dir / ("circuit" + suffix))
            request = {"protocol": PROTOCOL, "circuit": prepared["circuit"],
                       "circuit_sha256": _sha256(Path(prepared["circuit"])),
                       "firmware": prepared["firmware"], "firmware_sha256": prepared["firmware_sha256"],
                       "mcu": mcu, "circ_id": circ_id, "scenario": plan,
                       "output_vcd": str((run_dir / "capture.vcd").resolve())}
            reply = self._request("--mcu-ide-run", request)
            # Attestation is a runner contract, not proof against a malicious binary.
            for key in ("circuit_sha256", "firmware_sha256", "mcu", "circ_id"):
                if reply.get(key) != request[key]:
                    raise SimulIDEError(f"Runner не подтвердил {key}; результат неопределён.")
            if reply.get("applied_inputs") != plan["inputs"] or reply.get("simulation_time_s") != plan["duration_s"]:
                raise SimulIDEError("Runner не подтвердил входы или длительность симуляции.")
            capture = Path(request["output_vcd"])
            if (reply.get("vcd_path") != str(capture) or not capture.is_file() or
                    capture.stat().st_size > 8 * 1024 * 1024 or reply.get("vcd_sha256") != _sha256(capture)):
                raise SimulIDEError("Runner не записал подтверждённый VCD в каталог текущего запуска.")
            if caps.get("flash_identity") is True:
                validate_loaded_flash(reply, prepared["firmware"])
            elif "flash_size_words" in reply or "flash_sha256_before_sim" in reply:
                raise SimulIDEError("Runner вернул замер Flash без заявленной возможности.")
            if caps.get("physical_sp_samples") is True:
                validate_physical_sp(reply, plan["duration_s"])
            elif "physical_sp_samples" in reply:
                raise SimulIDEError("Runner вернул отсчёты стека без заявленной возможности.")
            if 'pc_time_windows' in plan:
                validator = (validate_pc_branch_watch if 'pc_time_branch_words' in plan
                             else validate_pc_irq_partition if plan.get('pc_time_irq_partition')
                             else validate_pc_time_windows)
                if 'pc_time_branch_words' in plan:
                    validator(reply, plan['pc_time_windows'], reply.get('flash_size_words'),
                              plan['pc_time_branch_words'], top_limit=plan.get('pc_time_top_limit', 128))
                else:
                    validator(reply, plan['pc_time_windows'], reply.get('flash_size_words'),
                              top_limit=plan.get('pc_time_top_limit', 128))
                    if ('branch_words' in reply['bounded_pc_time_windows'] or any(
                            'branch_watch' in row for row in reply['bounded_pc_time_windows']['windows'])):
                        raise SimulIDEError('Runner вернул незапрошенные BRxx-счётчики.')
                if 'pc_entry_address_probes' in plan:
                    validate_pc_entry_address_probes(reply, plan['pc_time_windows'],
                                                     reply.get('flash_size_words'),
                                                     plan['pc_entry_address_probes'],
                                                     top_limit=plan.get('pc_time_top_limit', 128))
                elif ('entry_probes' in reply['bounded_pc_time_windows'] or any(
                        'entry_address_probes' in row for row in reply['bounded_pc_time_windows']['windows'])):
                    raise SimulIDEError('Runner вернул незапрошенные ABI-входные адреса.')
                if not plan.get('pc_time_irq_partition') and any(
                        'irq_partition' in row for row in reply['bounded_pc_time_windows']['windows']):
                    raise SimulIDEError('Runner вернул незапрошенное IRQ-разбиение.')
            elif 'bounded_pc_time_windows' in reply:
                raise SimulIDEError('Runner вернул незапрошенные временные окна PC.')
            if "watch_flash_byte_addresses" in plan:
                validate_flash_pc_watch(reply, plan["watch_flash_byte_addresses"],
                                        plan["duration_s"], plan.get("serial", {}).get("inputs", []))
            elif "selected_flash_pc_watch" in reply:
                raise SimulIDEError("Runner вернул незапрошенное наблюдение Flash PC.")
            if "serial" in plan:
                uart = plan["serial"]
                if (reply.get("applied_serial") != uart["inputs"] or
                        reply.get("serial_terminal_id") != uart["terminal_id"] or
                        reply.get("serial_baudrate") != uart["baudrate"] or
                        not isinstance(reply.get("serial_tx_hex"), str)):
                    raise SimulIDEError("Runner не подтвердил UART-входы и захват ответов.")
                try:
                    received = bytes.fromhex(reply["serial_tx_hex"])
                except ValueError as exc:
                    raise SimulIDEError("Runner вернул неверный UART HEX.") from exc
                if not received or len(received) > 65536:
                    raise SimulIDEError("UART-ответ отсутствует или превышен лимит.")
                require_uart_transcript(received, uart["required_outputs"])
                if caps.get("uart_rx_trace") is True:
                    validate_uart_rx_trace(reply, plan["duration_s"])
                elif "uart_rx_trace" in reply:
                    raise SimulIDEError("Runner вернул события UART RX без заявленной возможности.")
                if caps.get("uart_rx_irq_trace") is True:
                    validate_uart_irq_trace(reply, plan["duration_s"], reply.get("flash_size_words"))
                elif "uart_rx_irq_trace" in reply:
                    raise SimulIDEError("Runner вернул события RX-прерываний без заявленной возможности.")
                if caps.get("uart_tx_write_trace") is True:
                    validate_uart_tx_write_trace(reply, plan["duration_s"], reply.get("flash_size_words"))
                elif "uart_tx_write_trace" in reply:
                    raise SimulIDEError("Runner вернул TX-записи без заявленной возможности.")
                if caps.get("uart_rx_enable_trace") is True:
                    validate_uart_rx_enable_trace(reply, plan["duration_s"], reply.get("flash_size_words"))
                elif "uart_rx_enable_trace" in reply:
                    raise SimulIDEError("Runner вернул RXEN-переходы без заявленной возможности.")
                if caps.get("indirect_data_pre_rxen_trace") is True:
                    validate_indirect_data_trace(reply, plan["duration_s"])
                elif "indirect_data_pre_rxen_trace" in reply:
                    raise SimulIDEError("Runner вернул наблюдения косвенной памяти без заявленной возможности.")
                if caps.get("serial_timestamps") is True:
                    uart_times.append(decode_uart_times(reply, len(received), plan["duration_s"],
                                                        uart["capture_from_s"]))
                elif "serial_tx_time_ps_le64_hex" in reply:
                    raise SimulIDEError("Runner вернул UART-метки без заявленной возможности.")
            runs.append({"label": label, "prepared": prepared, "request": request, "response": reply})
        result = compare_vcd(runs[0]["request"]["output_vcd"], runs[1]["request"]["output_vcd"],
                             tolerance_s=plan["tolerance_s"], signal_map=plan["channels"])
        for capture in (result["original"], result["reconstructed"]):
            for signal in capture["signals"].values():
                # Edge alignment tolerance must never excuse a truncated capture.
                clock_error = max(1e-9, plan["duration_s"] * 1e-6)
                if abs(signal["duration_s"] - plan["duration_s"]) > clock_error:
                    raise SimulIDEError("VCD не охватывает заявленное время симуляции; тест не подтверждён.")
        if "serial" in plan:
            if caps.get("uart_rx_trace") is True:
                result["uart_rx_original"] = runs[0]["response"]["uart_rx_trace"]
                result["uart_rx_reconstructed"] = runs[1]["response"]["uart_rx_trace"]
                result["uart_rx_note"] = ("Decoded bytes and CPU reads at the selected MCU USART receiver; "
                                          "no attribution to a particular command or Arduino software buffer.")
                for side in ("original", "reconstructed"):
                    delivery = summarize_uart_rx_delivery(result[f"uart_rx_{side}"], plan["serial"]["inputs"])
                    result[f"uart_rx_delivery_{side}"] = delivery
                    if delivery["complete"] is None:
                        raise SimulIDEError("История UART RX ограничена: доставка всех входов не подтверждена.")
                    if delivery["complete"] is False:
                        result["mismatches"].append({"signal": "UART_RX", "field": "decoder_delivery",
                                                     "firmware": side, "expected_hex": delivery["expected_hex"],
                                                     "decoded_hex": delivery["decoded_hex"],
                                                     "trace_truncated": False})
                        result["mismatch_count"] += 1
                        result["matched_observations"] = False
                result["uart_rx_delivery_note"] = ("A missing or truncated selected-USART0 decoder history "
                                                   "cannot certify a command input; aggregate ordered bytes "
                                                   "do not establish per-event causality or parser handling.")
            if caps.get("uart_rx_irq_trace") is True:
                result["uart_rx_irq_original"] = runs[0]["response"]["uart_rx_irq_trace"]
                result["uart_rx_irq_reconstructed"] = runs[1]["response"]["uart_rx_irq_trace"]
                result["uart_rx_irq_note"] = ("USART0 RX interrupt dispatch and RETI boundaries; "
                                              "entry does not prove the ISR read a byte or stored it in SRAM.")
            if caps.get("indirect_data_pre_rxen_trace") is True:
                result["indirect_data_original"] = runs[0]["response"]["indirect_data_pre_rxen_trace"]
                result["indirect_data_reconstructed"] = runs[1]["response"]["indirect_data_pre_rxen_trace"]
                result["indirect_data_note"] = ("Selected AVR indirect X/Y/Z decoder addresses before RXEN0; "
                                                "not direct memory accesses, pointer source provenance, "
                                                "an execution path, or instruction-cycle timestamps.")
            if caps.get("uart_rx_enable_trace") is True:
                result["uart_rx_enable_original"] = runs[0]["response"]["uart_rx_enable_trace"]
                result["uart_rx_enable_reconstructed"] = runs[1]["response"]["uart_rx_enable_trace"]
                result["uart_rx_enable_note"] = ("Selected AVR USART receiver RXEN changes; "
                                                 "a terminal input sent before RXEN may not be decoded.")
            if caps.get("uart_tx_write_trace") is True:
                result["uart_tx_write_original"] = runs[0]["response"]["uart_tx_write_trace"]
                result["uart_tx_write_reconstructed"] = runs[1]["response"]["uart_tx_write_trace"]
                result["uart_tx_write_note"] = ("Accepted selected-MCU USART TX register writes, including "
                                                "startup before capture_from_s; PC during write is not an "
                                                "exact source line or the terminal's decoded byte time.")
            left = bytes.fromhex(runs[0]["response"]["serial_tx_hex"])
            right = bytes.fromhex(runs[1]["response"]["serial_tx_hex"])
            result["serial_matched"] = left == right
            result["serial_original_hex"] = left.hex()
            result["serial_reconstructed_hex"] = right.hex()
            result["serial_original_text"] = left.decode("ascii", errors="replace")
            result["serial_reconstructed_text"] = right.decode("ascii", errors="replace")
            result["serial_timestamps_available"] = len(uart_times) == 2
            if uart_times:
                result["serial_original_time_ps"] = uart_times[0]
                result["serial_reconstructed_time_ps"] = uart_times[1]
                result["serial_timing_note"] = ("Decoded TX byte times in simulated ps; "
                                                "same-index comparison cannot prove command or RX causality.")
            if 'timing_tolerance_s' in plan['serial']:
                if not uart_times:
                    raise SimulIDEError('Запрошенный допуск UART требует аттестованных временных меток.')
                if left == right:
                    timing = compare_uart_byte_times(uart_times[0], uart_times[1],
                                                     plan['serial']['timing_tolerance_s'])
                    result['serial_timing'] = timing
                    if 'timing_diagnostic_from_s' in plan['serial']:
                        result['serial_post_boundary_timing'] = diagnose_uart_after_boundary(
                            uart_times[0], uart_times[1], plan['serial']['timing_tolerance_s'],
                            plan['serial']['timing_diagnostic_from_s'])
                    if not timing['matched']:
                        result['mismatches'].append({'signal': 'UART_TX', 'field': 'byte_time', **timing})
                        result['mismatch_count'] += 1
                        result['matched_observations'] = False
                else:
                    result['serial_timing'] = {'matched': None,
                                               'reason': 'Different UART bytes: no same-index timing comparison'}
            if left != right:
                first_difference = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b),
                                        min(len(left), len(right)))
                result["mismatches"].append({"signal": "UART", "field": "bytes",
                                             "first_difference_byte": first_difference,
                                             "original_length": len(left), "reconstructed_length": len(right),
                                             "original_first_difference_time_ps":
                                                 (uart_times[0][first_difference] if uart_times and first_difference < len(left) else None),
                                             "reconstructed_first_difference_time_ps":
                                                 (uart_times[1][first_difference] if uart_times and first_difference < len(right) else None),
                                             "original_prefix_hex": left[:128].hex(),
                                             "reconstructed_prefix_hex": right[:128].hex()})
                result["mismatch_count"] += 1
                result["matched_observations"] = False
        if caps.get("physical_sp_samples") is True:
            result["physical_sp_original"] = runs[0]["response"]["physical_sp_samples"]
            result["physical_sp_reconstructed"] = runs[1]["response"]["physical_sp_samples"]
            result["physical_sp_note"] = ("Minimum SP sampled after each selected MCU instruction and "
                                          "interrupt; this is not a heap watermark, SRAM collision test, "
                                          "or guarantee against transient memory corruption.")
            for name in ("original", "reconstructed"):
                sp = result[f"physical_sp_{name}"]
                if sp["outside_sram_count"]:
                    result["mismatches"].append({"signal": "physical_sp", "field": "outside_sram",
                                                 "firmware": name, "count": sp["outside_sram_count"],
                                                 "first_sp": sp["first_outside_sp"],
                                                 "first_pc_word": sp["first_outside_pc_word"],
                                                 "first_time_ps": sp["first_outside_time_ps"]})
                    result["mismatch_count"] += 1
                    result["matched_observations"] = False
        if _sha256(self.runner) != runner_digest:
            raise SimulIDEError("Runner изменился во время двух запусков; результат неопределён.")
        result.update({"runner_protocol": PROTOCOL, "runner_binary_sha256": runner_digest,
                       "runner_capabilities": caps, "scenario": plan, "runs": runs,
                       "circuit_source_sha256": template_hash, "equivalence_proven": False,
                       "scope_note": "Runner attested to isolated runs, input events and simulated time; "
                                     "this relies on the runner's correctness, not independent proof. "
                                     "Only selected connected digital channels were compared; unobserved "
                                     "behaviour and firmware equivalence remain unverified."})
        root.mkdir(parents=True, exist_ok=True)
        target = root / "report.json"
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return {"report": result, "report_path": str(target)}
