"""Compose two already isolated startup timing probes, never product output.

Both transforms fail closed on unknown generated code; they touch disjoint
regions (Flash read helper and annotated post-increment data stores).
This does not prove equivalent AVR timing or UART/interrupt behavior.
"""
from __future__ import annotations

from tools.probe_avr_copy_store import inline_postincrement_data_store
from tools.probe_avr_flash_inline import inline_flash_read_source


def combined_startup_source(source: str) -> str:
    flash_then_store = inline_postincrement_data_store(inline_flash_read_source(source))
    store_then_flash = inline_flash_read_source(inline_postincrement_data_store(source))
    if flash_then_store != store_then_flash:
        raise ValueError('Flash and copy-store transformations overlap; no combined probe built')
    return flash_then_store
