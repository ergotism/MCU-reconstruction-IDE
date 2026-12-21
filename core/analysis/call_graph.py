"""
Построение и послойная раскладка графа вызовов (Call Graph) и графа потока
управления (CFG) без Qt и без внешних библиотек (Stage 6D).

Поддерживает:
- `build_call_graph(db, raw_asm)` — узлы из `AnalysisDB.functions` (или ASM),
  рёбра из `callers`/`callees` и `db.xrefs` (`kind == "call"`).
- `filter_call_graph_neighborhood(graph, center_id, depth=2)` — сфокусированная
  окрестность функции (BFS вверх и вниз).
- `build_cfg_from_asm(raw_asm, func_name_or_addr, db=None)` — CFG базовых блоков
  AVR с переиспользованием `core.analysis.dataflow._build_cfg`.
- `build_cfg_from_rizin(agfj_entry)` — CFG из JSON `agfj` (Rizin, для ARM/RISC-V/TriCore/PPC).
- `layout_layered_graph(graph)` — детерминированная послойная раскладка с
  обработкой циклов (`is_back_edge`) и барицентрической минимизацией пересечений.
- `GraphData.to_dot()` — экспорт в формат Graphviz DOT.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core.analysis.analysis_db import AnalysisDB, normalize_address
from core.analysis.dataflow import _build_cfg, is_cond_branch, resolve_branch_target
from core.analysis.static_analyzer import ParsedInsn, _parse_asm_into_context, AnalysisContext
from core.analysis.avr_hardware_defs import HardwareDefs

_MAX_BLOCK_LINES = 12
_SKIP_MNEMS = frozenset({"sbic", "sbis", "sbrc", "sbrs", "cpse"})
_UNCOND_MNEMS = frozenset({"jmp", "rjmp", "ijmp", "eijmp", "ret", "reti"})
_CALL_MNEMS = frozenset({"call", "rcall"})


@dataclass
class GraphNode:
    node_id: str
    title: str
    subtitle: str = ""
    body_lines: List[str] = field(default_factory=list)
    address_hex: str = ""
    role: str = "normal"  # "entry" | "isr" | "library" | "user" | "normal" | "bb"
    layer: int = 0
    x: float = 0.0
    y: float = 0.0
    width: float = 190.0
    height: float = 52.0


@dataclass
class GraphEdge:
    src: str
    dst: str
    kind: str = "call"  # "call" | "uncond" | "true" | "false"
    weight: int = 1
    is_back_edge: bool = False


@dataclass
class GraphData:
    kind: str = "call"  # "call" | "cfg"
    title: str = ""
    nodes: Dict[str, GraphNode] = field(default_factory=dict)
    edges: List[GraphEdge] = field(default_factory=list)
    truncated: bool = False

    def to_dot(self) -> str:
        """Экспортирует граф в текстовый формат Graphviz DOT."""
        lines = [f'digraph "{_dot_esc(self.title or self.kind)}" {{', '  node [shape=box, fontname="Consolas"];']
        role_colors = {
            "entry": "#0EA5E9",
            "isr": "#F59E0B",
            "library": "#64748B",
            "user": "#10B981",
            "normal": "#38BDF8",
            "bb": "#6366F1",
        }
        for nid, nd in sorted(self.nodes.items()):
            lbl_parts = [nd.title]
            if nd.subtitle:
                lbl_parts.append(nd.subtitle)
            lbl_parts.extend(nd.body_lines)
            lbl = "\\l".join(_dot_esc(p) for p in lbl_parts) + ("\\l" if nd.body_lines else "")
            col = role_colors.get(nd.role, "#64748B")
            lines.append(f'  "{_dot_esc(nid)}" [label="{lbl}", color="{col}"];')
        edge_colors = {"true": "#22C55E", "false": "#EF4444", "uncond": "#94A3B8", "call": "#38BDF8"}
        for ed in self.edges:
            attrs = [f'color="{edge_colors.get(ed.kind, "#94A3B8")}"']
            if ed.is_back_edge:
                attrs.append("style=dashed")
            if ed.kind in ("true", "false"):
                attrs.append(f'label="{ed.kind[0].upper()}"')
            elif ed.weight > 1:
                attrs.append(f'label="x{ed.weight}"')
            lines.append(f'  "{_dot_esc(ed.src)}" -> "{_dot_esc(ed.dst)}" [{", ".join(attrs)}];')
        lines.append("}")
        return "\n".join(lines)


def _dot_esc(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _classify_func_role(name: str, tags: Sequence[str], _is_entry: bool) -> str:
    tset = set(tags or ())
    if name.startswith(("ISR_", "__vector_")) or "isr" in tset:
        return "isr"
    # Импортированный флаг `is_entry` ненадёжен в некоторых AnalysisDB:
    # в предоставленной базе stage6a он выставлен у 86 из 88 функций.
    # До исправления метаданных используем явные имена корней и тег `entry`,
    # чтобы не помечать все обычные функции как точки входа.
    if name in ("reset_handler", "main", "setup", "loop", "entry0") or "entry" in tset:
        return "entry"
    if "user_code" in tset:
        return "user"
    if "library" in tset or "base_sketch" in tset:
        return "library"
    return "normal"


def _parse_asm_light(raw_asm: str, db: Optional[AnalysisDB] = None) -> AnalysisContext:
    tmp_db = db if db is not None else AnalysisDB(mcu_type="atmega328p")
    ctx = AnalysisContext(
        raw_asm=raw_asm or "",
        db=tmp_db,
        mcu_type=tmp_db.mcu_type or "atmega328p",
        architecture=tmp_db.architecture or "avr",
        f_cpu=16_000_000,
        hw_defs=HardwareDefs(mcu_type=tmp_db.mcu_type or "atmega328p"),
    )
    if raw_asm and raw_asm.strip():
        _parse_asm_into_context(ctx)
    return ctx


def build_call_graph(
    db: AnalysisDB,
    raw_asm: str = "",
    *,
    max_nodes: int = 250,
    hide_isolated: bool = False,
) -> GraphData:
    """Строит ориентированный граф вызовов функций из `AnalysisDB` (и опционально ASM)."""
    gd = GraphData(kind="call", title=f"Call Graph ({db.mcu_type})")
    fn_by_addr: Dict[str, Tuple[str, str, List[str], bool]] = {}  # ah -> (eff_name, orig_name, tags, is_entry)
    name_to_addr: Dict[str, str] = {}

    for ah, fn in sorted(db.functions.items(), key=lambda kv: kv[1].address):
        rn = db.resolve_function_name(ah)
        eff = str(rn.get("name") or fn.original_name) if isinstance(rn, dict) else fn.original_name
        fn_by_addr[ah] = (eff, fn.original_name, list(fn.tags), bool(fn.is_entry))
        name_to_addr[fn.original_name] = ah
        name_to_addr[eff] = ah

    ctx = _parse_asm_light(raw_asm, db) if raw_asm else None
    if not fn_by_addr and ctx is not None:
        for ah, fname in sorted(ctx.func_name_by_addr.items()):
            fn_by_addr[ah] = (fname, fname, [], fname in ("reset_handler", "main"))
            name_to_addr[fname] = ah

    edge_weights: Dict[Tuple[str, str], int] = defaultdict(int)

    # 1) Из FunctionRecord.callees / callers
    for ah, fn in db.functions.items():
        for callee in fn.callees:
            try:
                c_ah = normalize_address(callee)[1]
            except Exception:
                c_ah = name_to_addr.get(callee, "")
            if c_ah and c_ah in fn_by_addr:
                edge_weights[(ah, c_ah)] += 1
        for caller in fn.callers:
            try:
                p_ah = normalize_address(caller)[1]
            except Exception:
                p_ah = name_to_addr.get(caller, "")
            if p_ah and p_ah in fn_by_addr and (p_ah, ah) not in edge_weights:
                edge_weights[(p_ah, ah)] += 1

    # 2) Из db.xrefs (kind == "call")
    for target_ah, items in db.xrefs.items():
        if target_ah not in fn_by_addr:
            continue
        for it in items:
            if str(it.get("kind") or "").lower() != "call":
                continue
            ff = str(it.get("from_func") or "")
            src_ah = name_to_addr.get(ff, "")
            if not src_ah and ff:
                try:
                    cand = normalize_address(ff)[1]
                    if cand in fn_by_addr:
                        src_ah = cand
                except Exception:
                    pass
            if src_ah and src_ah in fn_by_addr:
                edge_weights[(src_ah, target_ah)] += 1

    # 3) Доп. сбор `call`/`rcall` из ASM, если рёбер пока нет
    if not edge_weights and ctx is not None:
        lbl_ints: Dict[str, int] = {}
        for lbl, ah in ctx.label_to_addr.items():
            try:
                lbl_ints[lbl] = int(ah, 16)
            except ValueError:
                pass
        for ah, insns in ctx.func_insns.items():
            if ah not in fn_by_addr:
                continue
            for ins in insns:
                if ins.mnemonic in _CALL_MNEMS:
                    tgt = resolve_branch_target(ins, lbl_ints)
                    if tgt is not None:
                        _, tah = normalize_address(tgt)
                        if tah in fn_by_addr:
                            edge_weights[(ah, tah)] += 1

    connected: Set[str] = set()
    for u, v in edge_weights:
        connected.add(u)
        connected.add(v)

    ordered_addrs = sorted(fn_by_addr.keys(), key=lambda a: int(a, 16))
    if hide_isolated:
        ordered_addrs = [a for a in ordered_addrs if a in connected]
    if len(ordered_addrs) > max_nodes:
        gd.truncated = True
        # Предпочитаем entry/isr и связанные узлы
        ordered_addrs.sort(
            key=lambda a: (
                0 if _classify_func_role(fn_by_addr[a][0], fn_by_addr[a][2], fn_by_addr[a][3]) in ("entry", "isr") else 1,
                0 if a in connected else 1,
                int(a, 16),
            )
        )
        ordered_addrs = ordered_addrs[:max_nodes]

    kept = set(ordered_addrs)
    for ah in ordered_addrs:
        eff, _orig, tags, is_entry = fn_by_addr[ah]
        role = _classify_func_role(eff, tags, is_entry)
        tag_note = f" [{', '.join(tags[:2])}]" if tags else ""
        gd.nodes[ah] = GraphNode(
            node_id=ah,
            title=eff[:28],
            subtitle=f"{ah}{tag_note}",
            address_hex=ah,
            role=role,
        )

    for (u, v), w in sorted(edge_weights.items()):
        if u in kept and v in kept:
            gd.edges.append(GraphEdge(src=u, dst=v, kind="call", weight=w))

    return layout_layered_graph(gd)


def filter_call_graph_neighborhood(
    graph: GraphData,
    center_id: str,
    *,
    depth: int = 2,
    include_callers: bool = True,
    include_callees: bool = True,
) -> GraphData:
    """Возвращает подграф в радиусе `depth` переходов от узла `center_id`."""
    if center_id not in graph.nodes or depth <= 0:
        return graph
    out_adj: Dict[str, List[str]] = defaultdict(list)
    in_adj: Dict[str, List[str]] = defaultdict(list)
    for ed in graph.edges:
        out_adj[ed.src].append(ed.dst)
        in_adj[ed.dst].append(ed.src)

    visited: Set[str] = {center_id}
    if include_callees:
        q: deque[Tuple[str, int]] = deque([(center_id, 0)])
        while q:
            u, d = q.popleft()
            if d >= depth:
                continue
            for v in out_adj.get(u, ()):
                if v not in visited:
                    visited.add(v)
                    q.append((v, d + 1))
    if include_callers:
        q2: deque[Tuple[str, int]] = deque([(center_id, 0)])
        seen_up = {center_id}
        while q2:
            u, d = q2.popleft()
            if d >= depth:
                continue
            for v in in_adj.get(u, ()):
                visited.add(v)
                if v not in seen_up:
                    seen_up.add(v)
                    q2.append((v, d + 1))

    sub = GraphData(kind=graph.kind, title=f"{graph.nodes[center_id].title} (depth={depth})")
    for nid in visited:
        orig = graph.nodes[nid]
        sub.nodes[nid] = GraphNode(
            node_id=orig.node_id,
            title=orig.title,
            subtitle=orig.subtitle,
            body_lines=list(orig.body_lines),
            address_hex=orig.address_hex,
            role="entry" if nid == center_id else orig.role,
        )
    for ed in graph.edges:
        if ed.src in visited and ed.dst in visited:
            sub.edges.append(GraphEdge(src=ed.src, dst=ed.dst, kind=ed.kind, weight=ed.weight))
    return layout_layered_graph(sub)


def build_cfg_from_asm(
    raw_asm: str,
    func_name_or_addr: str,
    *,
    db: Optional[AnalysisDB] = None,
) -> GraphData:
    """Строит CFG базовых блоков AVR для одной функции из ASM-листинга."""
    ctx = _parse_asm_light(raw_asm, db)
    target_ah = ""
    query = (func_name_or_addr or "").strip()
    if query in ctx.func_insns:
        target_ah = query
    elif query in ctx.label_to_addr and ctx.label_to_addr[query] in ctx.func_insns:
        target_ah = ctx.label_to_addr[query]
    else:
        try:
            cand = normalize_address(query)[1]
            if cand in ctx.func_insns:
                target_ah = cand
        except Exception:
            pass
    if not target_ah and db is not None:
        for ah, fn in db.functions.items():
            rn = db.resolve_function_name(ah)
            eff = str(rn.get("name") or fn.original_name) if isinstance(rn, dict) else fn.original_name
            if query in (eff, fn.original_name) and ah in ctx.func_insns:
                target_ah = ah
                break

    gd = GraphData(kind="cfg", title=f"CFG: {query}")
    if not target_ah or not ctx.func_insns.get(target_ah):
        return gd

    insns: List[ParsedInsn] = [i for i in ctx.func_insns[target_ah] if not i.is_raw]
    if not insns:
        return gd

    lbl_ints: Dict[str, int] = {}
    for lbl, ah in ctx.label_to_addr.items():
        try:
            lbl_ints[lbl] = int(ah, 16)
        except ValueError:
            pass

    blocks = _build_cfg(insns, lbl_ints)
    start_to_bid = {insns[b.start].addr: b.block_id for b in blocks if b.start < len(insns)}
    fn_title = ctx.func_name_by_addr.get(target_ah, target_ah)
    if db is not None:
        rn = db.resolve_function_name(target_ah)
        if isinstance(rn, dict) and rn.get("name"):
            fn_title = str(rn["name"])
    gd.title = f"CFG: {fn_title} ({target_ah})"

    for b in blocks:
        nid = f"bb_{b.block_id}"
        b_ins = insns[b.start : b.end]
        ah = b_ins[0].addr_hex if b_ins else target_ah
        lines: List[str] = []
        for ins in b_ins[:_MAX_BLOCK_LINES]:
            op_s = f" {ins.ops_raw}" if ins.ops_raw else ""
            lines.append(f"{ins.addr_hex}: {ins.mnemonic}{op_s}"[:38])
        if len(b_ins) > _MAX_BLOCK_LINES:
            lines.append(f"... (+{len(b_ins) - _MAX_BLOCK_LINES} инстр.)")
        gd.nodes[nid] = GraphNode(
            node_id=nid,
            title=f"BB{b.block_id} @ {ah}",
            body_lines=lines,
            address_hex=ah,
            role="entry" if b.block_id == 0 else "bb",
        )

    for b in blocks:
        src = f"bb_{b.block_id}"
        last = insns[b.end - 1]
        m = last.mnemonic
        if is_cond_branch(m) and len(b.succs) == 2:
            tgt = resolve_branch_target(last, lbl_ints)
            t_bid = start_to_bid.get(tgt) if tgt is not None else None
            for sb in b.succs:
                ek = "true" if sb == t_bid else "false"
                gd.edges.append(GraphEdge(src=src, dst=f"bb_{sb}", kind=ek))
        elif m in _SKIP_MNEMS and len(b.succs) == 2:
            for idx_s, sb in enumerate(b.succs):
                ek = "false" if idx_s == 0 else "true"
                gd.edges.append(GraphEdge(src=src, dst=f"bb_{sb}", kind=ek))
        else:
            for sb in b.succs:
                ek = "uncond"
                if is_cond_branch(m) and len(b.succs) == 1:
                    tgt = resolve_branch_target(last, lbl_ints)
                    ek = "true" if (tgt is not None and start_to_bid.get(tgt) == sb) else "false"
                gd.edges.append(GraphEdge(src=src, dst=f"bb_{sb}", kind=ek))

    return layout_layered_graph(gd, node_w=240, node_h_base=36, h_gap=60, v_gap=80)


_RZ_CFG_SKIP_LINE_RE = re.compile(r"^\s*(?:;|(?:fcn|sym|sub|loc)\.[A-Za-z0-9_]+\s*\()")
_HEX_TOKEN_RE = re.compile(r"\b0x([0-9a-fA-F]+)\b")


def _clean_rizin_node_body(body: str) -> List[str]:
    raw_lines = [ln.strip() for ln in (body or "").splitlines() if ln.strip()]
    if not raw_lines:
        return []
    filtered = [ln for ln in raw_lines if not _RZ_CFG_SKIP_LINE_RE.match(ln)]
    src_lines = filtered if filtered else raw_lines
    lines = [ln[:42] for ln in src_lines[:_MAX_BLOCK_LINES]]
    if len(src_lines) > _MAX_BLOCK_LINES:
        lines.append(f"... (+{len(src_lines) - _MAX_BLOCK_LINES})")
    return lines


def build_cfg_from_rizin(agfj_entry: Dict[str, Any]) -> GraphData:
    """
    Конвертирует объект функции из Rizin CFG JSON в `GraphData`.
    Поддерживает оба формата:
    - legacy / Radare2 `agfj`: `{"name": ..., "blocks": [{"offset", "jump", "fail", "ops"}]}`;
    - Rizin 0.9+ `agf json`: `{"nodes": [{"id", "title", "body", "offset", "out_nodes"}]}`.
    """
    fname = str(agfj_entry.get("name") or agfj_entry.get("title") or "fcn")
    gd = GraphData(kind="cfg", title=f"CFG: {fname}")
    blocks = agfj_entry.get("blocks") or []

    if blocks:
        addr_to_id: Dict[int, str] = {}
        for idx, blk in enumerate(blocks):
            if not isinstance(blk, dict) or "offset" not in blk:
                continue
            addr = int(blk["offset"])
            addr_to_id[addr] = f"bb_{idx}"

        for idx, blk in enumerate(blocks):
            if not isinstance(blk, dict) or "offset" not in blk:
                continue
            addr = int(blk["offset"])
            nid = addr_to_id[addr]
            _, ah = normalize_address(addr)
            ops = blk.get("ops") or []
            lines: List[str] = []
            for op in ops[:_MAX_BLOCK_LINES]:
                if isinstance(op, dict):
                    oa = normalize_address(int(op.get("offset", addr)))[1]
                    dis = str(op.get("disasm") or op.get("opcode") or "")
                    lines.append(f"{oa}: {dis}"[:38])
            if len(ops) > _MAX_BLOCK_LINES:
                lines.append(f"... (+{len(ops) - _MAX_BLOCK_LINES})")
            gd.nodes[nid] = GraphNode(
                node_id=nid,
                title=f"BB{idx} @ {ah}",
                body_lines=lines,
                address_hex=ah,
                role="entry" if idx == 0 else "bb",
            )
            jmp = blk.get("jump")
            fail = blk.get("fail")
            if jmp is not None and int(jmp) in addr_to_id:
                gd.edges.append(GraphEdge(src=nid, dst=addr_to_id[int(jmp)], kind="true" if fail is not None else "uncond"))
            if fail is not None and int(fail) in addr_to_id:
                gd.edges.append(GraphEdge(src=nid, dst=addr_to_id[int(fail)], kind="false"))
        return layout_layered_graph(gd, node_w=240, node_h_base=36, h_gap=60, v_gap=80)

    nodes = agfj_entry.get("nodes") or []
    if not isinstance(nodes, list) or not nodes:
        return gd

    id_to_nid: Dict[Any, str] = {}
    id_to_addr: Dict[Any, int] = {}
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        raw_id = node.get("id", idx)
        id_to_nid[raw_id] = f"bb_{idx}"
        if "offset" in node and node["offset"] is not None:
            try:
                id_to_addr[raw_id] = int(node["offset"])
                continue
            except Exception:
                pass
        title_s = str(node.get("title") or "").strip()
        try:
            id_to_addr[raw_id] = int(title_s, 16)
        except ValueError:
            id_to_addr[raw_id] = idx

    entry_offset = agfj_entry.get("offset")
    min_id = min((n.get("id", i) for i, n in enumerate(nodes) if isinstance(n, dict)), default=0)

    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        raw_id = node.get("id", idx)
        nid = id_to_nid[raw_id]
        addr = id_to_addr[raw_id]
        _, ah = normalize_address(addr)
        lines = _clean_rizin_node_body(str(node.get("body") or ""))
        is_entry = (entry_offset is not None and addr == int(entry_offset)) or (entry_offset is None and raw_id == min_id)
        gd.nodes[nid] = GraphNode(
            node_id=nid,
            title=f"BB{idx} @ {ah}",
            body_lines=lines,
            address_hex=ah,
            role="entry" if is_entry else "bb",
        )

    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        raw_id = node.get("id", idx)
        src = id_to_nid[raw_id]
        outs = [o for o in (node.get("out_nodes") or ()) if o in id_to_nid]
        if len(outs) == 1:
            gd.edges.append(GraphEdge(src=src, dst=id_to_nid[outs[0]], kind="uncond"))
        elif len(outs) == 2:
            # Определяем ветку true по адресу в последней инструкции блока (например, `brcs 0x10`)
            body_lines = _clean_rizin_node_body(str(node.get("body") or ""))
            last_ln = body_lines[-1] if body_lines else ""
            hex_targets = {int(m.group(1), 16) for m in _HEX_TOKEN_RE.finditer(last_ln)}
            a0 = id_to_addr.get(outs[0])
            a1 = id_to_addr.get(outs[1])
            if a1 in hex_targets and a0 not in hex_targets:
                true_id, false_id = outs[1], outs[0]
            else:
                true_id, false_id = outs[0], outs[1]
            gd.edges.append(GraphEdge(src=src, dst=id_to_nid[true_id], kind="true"))
            gd.edges.append(GraphEdge(src=src, dst=id_to_nid[false_id], kind="false"))
        else:
            for o in outs:
                gd.edges.append(GraphEdge(src=src, dst=id_to_nid[o], kind="uncond"))

    return layout_layered_graph(gd, node_w=240, node_h_base=36, h_gap=60, v_gap=80)


def layout_layered_graph(
    graph: GraphData,
    *,
    node_w: float = 195.0,
    node_h_base: float = 52.0,
    line_h: float = 15.0,
    h_gap: float = 60.0,
    v_gap: float = 88.0,
) -> GraphData:
    """Выполняет детерминированную послойную раскладку (Sugiyama-подобную, с циклами)."""
    if not graph.nodes:
        return graph

    out_adj: Dict[str, List[str]] = defaultdict(list)
    in_deg: Dict[str, int] = {nid: 0 for nid in graph.nodes}
    for ed in graph.edges:
        if ed.src in graph.nodes and ed.dst in graph.nodes and ed.src != ed.dst:
            out_adj[ed.src].append(ed.dst)
            in_deg[ed.dst] += 1

    # 1) Назначение рангов (BFS от корней / entry-узлов с защитой от циклов)
    rank: Dict[str, int] = {}
    roots = [nid for nid, d in in_deg.items() if d == 0]
    roots.sort(key=lambda nid: (0 if graph.nodes[nid].role == "entry" else 1, nid))
    if not roots:
        roots = sorted(graph.nodes.keys(), key=lambda nid: (0 if graph.nodes[nid].role == "entry" else 1, in_deg[nid], nid))[:1]

    def _bfs_from(start_nodes: Sequence[str]) -> None:
        q: deque[str] = deque()
        for s in start_nodes:
            if s not in rank:
                rank[s] = 0
                q.append(s)
        while q:
            u = q.popleft()
            ru = rank[u]
            for v in out_adj.get(u, ()):
                if v not in rank:
                    rank[v] = ru + 1
                    q.append(v)

    _bfs_from(roots)
    # Добиваем оставшиеся циклические компоненты
    while len(rank) < len(graph.nodes):
        rem = [nid for nid in graph.nodes if nid not in rank]
        rem.sort(key=lambda nid: (in_deg[nid], nid))
        _bfs_from([rem[0]])

    # Помечаем обратные рёбра (включая self-loop)
    for ed in graph.edges:
        ed.is_back_edge = (ed.src == ed.dst) or (rank.get(ed.src, 0) >= rank.get(ed.dst, 0))

    # 2) Группировка по слоям + 2 прохода барицентрической сортировки
    layers_map: Dict[int, List[str]] = defaultdict(list)
    for nid, r in rank.items():
        graph.nodes[nid].layer = r
        layers_map[r].append(nid)
    max_layer = max(layers_map.keys())
    for r in range(max_layer + 1):
        layers_map[r].sort()

    preds_map: Dict[str, List[str]] = defaultdict(list)
    succs_map: Dict[str, List[str]] = defaultdict(list)
    for ed in graph.edges:
        if not ed.is_back_edge and ed.src in graph.nodes and ed.dst in graph.nodes:
            succs_map[ed.src].append(ed.dst)
            preds_map[ed.dst].append(ed.src)

    for _ in range(2):
        for r in range(1, max_layer + 1):
            prev_pos = {nid: i for i, nid in enumerate(layers_map[r - 1])}
            layers_map[r].sort(
                key=lambda nid: (
                    sum(prev_pos[p] for p in preds_map[nid] if p in prev_pos) / max(1, sum(1 for p in preds_map[nid] if p in prev_pos))
                    if any(p in prev_pos for p in preds_map[nid])
                    else float(len(prev_pos)),
                    nid,
                )
            )
        for r in range(max_layer - 1, -1, -1):
            next_pos = {nid: i for i, nid in enumerate(layers_map[r + 1])}
            layers_map[r].sort(
                key=lambda nid: (
                    sum(next_pos[s] for s in succs_map[nid] if s in next_pos) / max(1, sum(1 for s in succs_map[nid] if s in next_pos))
                    if any(s in next_pos for s in succs_map[nid])
                    else float(len(next_pos)),
                    nid,
                )
            )

    # 3) Координаты (x, y), центрируем каждый слой по горизонтали
    cur_y = 24.0
    for r in range(max_layer + 1):
        row = layers_map[r]
        if not row:
            continue
        row_h = 0.0
        for nid in row:
            nd = graph.nodes[nid]
            nd.width = node_w
            nd.height = node_h_base + len(nd.body_lines) * line_h
            row_h = max(row_h, nd.height)
        total_w = len(row) * node_w + (len(row) - 1) * h_gap
        cur_x = -total_w / 2.0
        for nid in row:
            nd = graph.nodes[nid]
            nd.x = cur_x
            nd.y = cur_y
            cur_x += node_w + h_gap
        cur_y += row_h + v_gap

    return graph
