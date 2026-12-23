# gui/widgets/graph_widget.py
"""Интерактивный виджет графа вызовов (Call Graph) и CFG базовых блоков (Stage 6D)."""

from __future__ import annotations

import math
from pathlib import Path
from typing import List, Optional, Tuple

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QImage, QPainter, QPainterPath, QPen, QWheelEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core.analysis.analysis_db import AnalysisDB
from core.analysis.call_graph import (
    GraphData,
    GraphEdge,
    GraphNode,
    build_call_graph,
    build_cfg_from_asm,
    filter_call_graph_neighborhood,
)
from gui.theme_manager import get_editor_palette


class _GraphView(QGraphicsView):
    """QGraphicsView с плавным масштабированием колёсиком мыши и перетаскиванием."""

    def __init__(self, scene: QGraphicsScene, parent: Optional[QWidget] = None):
        super().__init__(scene, parent)
        self.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.ViewportAnchor.AnchorViewCenter)

    def wheelEvent(self, event: QWheelEvent) -> None:
        delta = event.angleDelta().y()
        if delta == 0:
            return
        factor = 1.15 if delta > 0 else (1.0 / 1.15)
        self.apply_zoom(factor)

    def apply_zoom(self, factor: float) -> None:
        # Clamp the absolute view scale, not a separate multiplier. fitInView() can
        # make a large graph start far below 1.0; a relative 4.5x cap made it
        # impossible to zoom that graph back to readable size.
        current = abs(float(self.transform().m11())) or 1.0
        new_scale = current * factor
        if 0.015 <= new_scale <= 30.0:
            self.scale(factor, factor)

    def reset_zoom(self) -> None:
        self.resetTransform()


class _NodeItem(QGraphicsRectItem):
    """Интерактивный прямоугольный узел графа с двойным кликом."""

    def __init__(
        self,
        node: GraphNode,
        on_activate,
        on_select,
    ):
        super().__init__(0, 0, node.width, node.height)
        self.node = node
        self._on_activate = on_activate
        self._on_select = on_select
        self.setPos(node.x, node.y)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setZValue(2)
        self.setToolTip(f"{node.title}\n{node.subtitle}" if node.subtitle else node.title)

    def mousePressEvent(self, event) -> None:
        super().mousePressEvent(event)
        if self._on_select:
            self._on_select(self.node.node_id)

    def mouseDoubleClickEvent(self, event) -> None:
        super().mouseDoubleClickEvent(event)
        if self._on_activate and self.node.address_hex:
            self._on_activate(self.node.address_hex)


class GraphWidget(QWidget):
    """Панель интерактивного графа вызовов (Call Graph) и CFG функции."""

    address_selected = Signal(str)

    def __init__(self, parent: Optional[QWidget] = None, *, theme_name: str = "dark"):
        super().__init__(parent)
        self._db: Optional[AnalysisDB] = None
        self._raw_asm: str = ""
        self._theme = theme_name
        self._pal = get_editor_palette(theme_name)
        self._full_call_graph: Optional[GraphData] = None
        self._current_graph: GraphData = GraphData()
        self._edge_items: List[Tuple[GraphEdge, QGraphicsPathItem]] = []
        self._node_items: dict[str, _NodeItem] = {}
        self._selected_node_id: str = ""
        self._data_dirty = False

        self.setMinimumWidth(260)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(4)

        _btn_css = "padding: 2px 6px; font-size: 11px;"
        bar1 = QHBoxLayout()
        bar1.setSpacing(4)
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItem("Call Graph", "call")
        self.cmb_mode.addItem("CFG функции", "cfg")
        self.cmb_mode.currentIndexChanged.connect(self._on_controls_changed)

        self.cmb_func = QComboBox()
        self.cmb_func.setMinimumWidth(90)
        self.cmb_func.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cmb_func.setMinimumContentsLength(10)
        self.cmb_func.setEditable(True)
        self.cmb_func.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.cmb_func.currentIndexChanged.connect(self._on_controls_changed)

        bar1.addWidget(self.cmb_mode)
        bar1.addWidget(QLabel("Ф-ция:"))
        bar1.addWidget(self.cmb_func, 1)
        lay.addLayout(bar1)

        bar2 = QHBoxLayout()
        bar2.setSpacing(4)
        self.cmb_depth = QComboBox()
        self.cmb_depth.addItem("Весь", 0)
        self.cmb_depth.addItem("Глуб. 1", 1)
        self.cmb_depth.addItem("Глуб. 2", 2)
        self.cmb_depth.addItem("Глуб. 3", 3)
        self.cmb_depth.setCurrentIndex(2)
        self.cmb_depth.setToolTip("Глубина окрестности выбранной функции в Call Graph")
        self.cmb_depth.currentIndexChanged.connect(self._on_controls_changed)

        self.chk_hide_iso = QCheckBox("Без один.")
        self.chk_hide_iso.setToolTip("Скрыть изолированные функции без вызовов")
        self.chk_hide_iso.setChecked(True)
        self.chk_hide_iso.stateChanged.connect(self._rebuild_and_render)

        self.btn_refresh = QPushButton("Обнов.")
        self.btn_refresh.setStyleSheet(_btn_css)
        self.btn_refresh.setToolTip("Перестроить граф")
        self.btn_refresh.clicked.connect(self._rebuild_and_render)
        self.btn_focus = QPushButton("Окрестность")
        self.btn_focus.setStyleSheet(_btn_css)
        self.btn_focus.setToolTip("Оставить только соседей выбранной функции (глубина 1)")
        self.btn_focus.clicked.connect(self.focus_selected)
        self.btn_fit = QPushButton("Вписать")
        self.btn_fit.setStyleSheet(_btn_css)
        self.btn_fit.clicked.connect(self.fit_graph)
        self.btn_zoom_out = QPushButton("−")
        self.btn_zoom_out.setStyleSheet(_btn_css)
        self.btn_zoom_out.setToolTip("Уменьшить граф")
        self.btn_zoom_out.clicked.connect(lambda: self.view.apply_zoom(1.0 / 1.2))
        self.btn_zoom_in = QPushButton("+")
        self.btn_zoom_in.setStyleSheet(_btn_css)
        self.btn_zoom_in.setToolTip("Увеличить граф")
        self.btn_zoom_in.clicked.connect(lambda: self.view.apply_zoom(1.2))
        self.btn_dot = QPushButton(".dot")
        self.btn_dot.setStyleSheet(_btn_css)
        self.btn_dot.setToolTip("Экспортировать в Graphviz DOT")
        self.btn_dot.clicked.connect(self.export_dot)
        self.btn_png = QPushButton("PNG")
        self.btn_png.setStyleSheet(_btn_css)
        self.btn_png.setToolTip("Сохранить изображение графа")
        self.btn_png.clicked.connect(self.export_png)

        bar2.addWidget(self.cmb_depth)
        bar2.addWidget(self.chk_hide_iso)
        bar2.addStretch()
        bar2.addWidget(self.btn_zoom_out)
        bar2.addWidget(self.btn_zoom_in)
        bar2.addWidget(self.btn_refresh)
        bar2.addWidget(self.btn_focus)
        bar2.addWidget(self.btn_fit)
        bar2.addWidget(self.btn_dot)
        bar2.addWidget(self.btn_png)
        lay.addLayout(bar2)

        self.scene = QGraphicsScene(self)
        self.view = _GraphView(self.scene, self)
        lay.addWidget(self.view, 1)

        self.lbl_status = QLabel("Граф пуст. Выполните дизассемблирование и автоанализ.")
        self.lbl_status.setWordWrap(True)
        self.lbl_status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(self.lbl_status)

        self.apply_theme(theme_name)

    def apply_theme(self, theme_name: str) -> None:
        self._theme = theme_name
        self._pal = get_editor_palette(theme_name)
        self.scene.setBackgroundBrush(QBrush(QColor(self._pal["editor_bg"])))
        self.lbl_status.setStyleSheet(f"font-size: 11px; color: {self._pal['text_muted']};")
        self._render_graph(self._current_graph)

    def set_data(self, db: Optional[AnalysisDB], raw_asm: str) -> None:
        self._db = db
        self._raw_asm = raw_asm or ""
        self._data_dirty = True
        # The graph tab starts hidden. Constructing its scene for every analysis
        # update wastes time and memory when the user never opens the graph.
        if self.isVisible():
            self._refresh_data()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._data_dirty:
            self._refresh_data()

    def _refresh_data(self) -> None:
        self._data_dirty = False
        self._populate_func_combo()
        self._rebuild_and_render()

    def show_function_cfg(self, func_name_or_addr: str) -> None:
        """Переключает виджет в режим CFG для указанной функции."""
        if self._data_dirty:
            self._refresh_data()
        self.cmb_mode.blockSignals(True)
        self.cmb_mode.setCurrentIndex(1)
        self.cmb_mode.blockSignals(False)
        self.cmb_func.blockSignals(True)
        idx = self.cmb_func.findData(func_name_or_addr)
        if idx < 0:
            for i in range(self.cmb_func.count()):
                if func_name_or_addr in self.cmb_func.itemText(i):
                    idx = i
                    break
        if idx >= 0:
            self.cmb_func.setCurrentIndex(idx)
        else:
            self.cmb_func.setEditText(func_name_or_addr)
        self.cmb_func.blockSignals(False)
        self._on_controls_changed()

    def _populate_func_combo(self) -> None:
        prev = self.cmb_func.currentData() or self.cmb_func.currentText()
        self.cmb_func.blockSignals(True)
        self.cmb_func.clear()
        self.cmb_func.addItem("(все функции)", "")
        if self._db is not None:
            for ah, fn in sorted(self._db.functions.items(), key=lambda kv: kv[1].address):
                rn = self._db.resolve_function_name(ah)
                eff = str(rn.get("name") or fn.original_name) if isinstance(rn, dict) else fn.original_name
                self.cmb_func.addItem(f"{eff} ({ah})", ah)
        if prev:
            idx = self.cmb_func.findData(prev)
            if idx >= 0:
                self.cmb_func.setCurrentIndex(idx)
        self.cmb_func.blockSignals(False)

    def _rebuild_and_render(self) -> None:
        self._full_call_graph = None
        if self._db is not None:
            self._full_call_graph = build_call_graph(
                self._db, self._raw_asm, hide_isolated=self.chk_hide_iso.isChecked()
            )
            # Если скрытие одиночных оставило пусто, покажем все
            if not self._full_call_graph.nodes and self._db.functions:
                self._full_call_graph = build_call_graph(self._db, self._raw_asm, hide_isolated=False)
        self._on_controls_changed()

    def _on_controls_changed(self) -> None:
        mode = str(self.cmb_mode.currentData() or "call")
        is_call = mode == "call"
        self.cmb_depth.setVisible(is_call)
        self.chk_hide_iso.setVisible(is_call)

        sel_data = str(self.cmb_func.currentData() or "").strip()
        sel_text = self.cmb_func.currentText().strip()
        target = sel_data or ("" if sel_text == "(все функции)" else sel_text.split(" (")[0])

        if is_call:
            base = self._full_call_graph or GraphData(kind="call")
            depth = int(self.cmb_depth.currentData() or 0)
            if target and target in base.nodes and depth > 0:
                gd = filter_call_graph_neighborhood(base, target, depth=depth)
            else:
                gd = base
        else:
            if not target and self._db and self._db.functions:
                first_fn = min(self._db.functions.values(), key=lambda f: f.address)
                target = first_fn.address_hex
            gd = build_cfg_from_asm(self._raw_asm, target, db=self._db) if target else GraphData(kind="cfg")

        self._current_graph = gd
        self._selected_node_id = ""
        self._render_graph(gd)
        self.fit_graph()

    def _role_border_color(self, role: str) -> str:
        return {
            "entry": self._pal["accent"],
            "isr": self._pal["hl_warning"],
            "library": self._pal["text_muted"],
            "user": self._pal["hl_number"],
            "bb": self._pal["hl_label"],
            "normal": self._pal["accent_text"],
        }.get(role, self._pal["border_strong"])

    def _render_graph(self, gd: GraphData) -> None:
        self.scene.clear()
        self._edge_items.clear()
        self._node_items.clear()
        if not gd.nodes:
            self.lbl_status.setText("Нет узлов для отображения.")
            return

        title_font = QFont("Consolas", 10, QFont.Weight.Bold)
        sub_font = QFont("Consolas", 9)
        body_font = QFont("Consolas", 9)

        # 1) Рёбра
        for ed in gd.edges:
            u = gd.nodes.get(ed.src)
            v = gd.nodes.get(ed.dst)
            if u is None or v is None:
                continue
            path, tip, angle = self._edge_path(u, v, ed.is_back_edge)
            # Стрелка
            arrow_len = 8.0
            p1 = QPointF(tip.x() - arrow_len * math.cos(angle - 0.45), tip.y() - arrow_len * math.sin(angle - 0.45))
            p2 = QPointF(tip.x() - arrow_len * math.cos(angle + 0.45), tip.y() - arrow_len * math.sin(angle + 0.45))
            path.moveTo(tip)
            path.lineTo(p1)
            path.moveTo(tip)
            path.lineTo(p2)

            pitem = self.scene.addPath(path, self._edge_pen(ed, highlighted=False))
            pitem.setZValue(1)
            self._edge_items.append((ed, pitem))

        # 2) Узлы
        surf_bg = QColor(self._pal["surface_hover"])
        fg_col = QColor(self._pal["text"])
        muted_col = QColor(self._pal["text_muted"])

        for nd in gd.nodes.values():
            rect = _NodeItem(nd, self._activate_addr, self._select_node)
            rect.setBrush(QBrush(surf_bg))
            rect.setPen(QPen(QColor(self._role_border_color(nd.role)), 2.0))
            self.scene.addItem(rect)
            self._node_items[nd.node_id] = rect

            t = QGraphicsSimpleTextItem(nd.title, rect)
            t.setFont(title_font)
            t.setBrush(QBrush(fg_col))
            t.setPos(8, 6)

            y_cur = 22.0
            if nd.subtitle:
                st = QGraphicsSimpleTextItem(nd.subtitle, rect)
                st.setFont(sub_font)
                st.setBrush(QBrush(muted_col))
                st.setPos(8, y_cur)
                y_cur += 14.0

            for bl in nd.body_lines:
                bi = QGraphicsSimpleTextItem(bl, rect)
                bi.setFont(body_font)
                bi.setBrush(QBrush(fg_col))
                bi.setPos(8, y_cur)
                y_cur += 15.0

        br = self.scene.itemsBoundingRect().adjusted(-60, -60, 60, 60)
        self.scene.setSceneRect(br)
        trunc = " (усечено до лимита)" if gd.truncated else ""
        self.lbl_status.setText(
            f"{gd.title} — узлов: {len(gd.nodes)}, рёбер: {len(gd.edges)}{trunc}. "
            "Двойной клик по узлу → переход в ASM."
        )

    def _edge_pen(self, ed: GraphEdge, *, highlighted: bool) -> QPen:
        col_hex = {
            "true": self._pal["hl_number"],
            "false": self._pal["hl_warning"],
            "uncond": self._pal["text_muted"],
            "call": self._pal["accent_text"],
        }.get(ed.kind, self._pal["text_muted"])
        col = QColor(col_hex)
        if not highlighted and self._selected_node_id:
            col.setAlpha(110)
        pen = QPen(col, 3.2 if highlighted else 2.0)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        if ed.is_back_edge:
            pen.setStyle(Qt.PenStyle.DashLine)
        return pen

    @staticmethod
    def _edge_path(u: GraphNode, v: GraphNode, is_back: bool) -> Tuple[QPainterPath, QPointF, float]:
        path = QPainterPath()
        if not is_back:
            p0 = QPointF(u.x + u.width / 2.0, u.y + u.height)
            p3 = QPointF(v.x + v.width / 2.0, v.y)
            dy = max(24.0, (p3.y() - p0.y()) * 0.5)
            c1 = QPointF(p0.x(), p0.y() + dy)
            c2 = QPointF(p3.x(), p3.y() - dy)
            path.moveTo(p0)
            path.cubicTo(c1, c2, p3)
            angle = math.atan2(p3.y() - c2.y(), p3.x() - c2.x())
            return path, p3, angle
        # Обратное ребро — обходная дуга справа
        p0 = QPointF(u.x + u.width, u.y + u.height * 0.5)
        p3 = QPointF(v.x + v.width, v.y + v.height * 0.5)
        bump = max(36.0, abs(p0.y() - p3.y()) * 0.25)
        rx = max(p0.x(), p3.x()) + bump
        c1 = QPointF(rx, p0.y())
        c2 = QPointF(rx, p3.y())
        path.moveTo(p0)
        path.cubicTo(c1, c2, p3)
        angle = math.atan2(p3.y() - c2.y(), p3.x() - c2.x())
        return path, p3, angle

    def focus_selected(self) -> None:
        if not self._selected_node_id or self._current_graph.kind != "call":
            return
        idx = self.cmb_func.findData(self._selected_node_id)
        if idx < 0:
            return
        self.cmb_func.blockSignals(True)
        self.cmb_func.setCurrentIndex(idx)
        self.cmb_func.blockSignals(False)
        self.cmb_depth.setCurrentIndex(self.cmb_depth.findData(1))
        self._on_controls_changed()

    def _select_node(self, node_id: str) -> None:
        self._selected_node_id = "" if self._selected_node_id == node_id else node_id
        neighbors = {self._selected_node_id}
        for ed in self._current_graph.edges:
            if ed.src == self._selected_node_id:
                neighbors.add(ed.dst)
            if ed.dst == self._selected_node_id:
                neighbors.add(ed.src)
        for nid, item in self._node_items.items():
            item.setOpacity(1.0 if not self._selected_node_id or nid in neighbors else 0.32)
        for ed, pitem in self._edge_items:
            hl = bool(self._selected_node_id) and (ed.src == self._selected_node_id or ed.dst == self._selected_node_id)
            pitem.setPen(self._edge_pen(ed, highlighted=hl))

    def _activate_addr(self, addr_hex: str) -> None:
        self.address_selected.emit(addr_hex)

    def fit_graph(self) -> None:
        if self.scene.items():
            self.view.reset_zoom()
            self.view.fitInView(self.scene.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def export_dot(self) -> None:
        if not self._current_graph.nodes:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Экспорт графа в DOT", "graph.dot", "Graphviz DOT (*.dot);;All (*.*)")
        if not path:
            return
        try:
            Path(path).write_text(self._current_graph.to_dot(), encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Ошибка сохранения DOT", str(exc))

    def export_png(self) -> None:
        if not self._current_graph.nodes:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Экспорт графа в PNG", "graph.png", "PNG (*.png);;All (*.*)")
        if not path:
            return
        rect: QRectF = self.scene.sceneRect()
        w = max(100, min(4096, int(rect.width())))
        h = max(100, min(4096, int(rect.height())))
        img = QImage(w, h, QImage.Format.Format_ARGB32)
        img.fill(QColor(self._pal["editor_bg"]))
        painter = QPainter(img)
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            self.scene.render(painter, QRectF(0, 0, w, h), rect)
        finally:
            painter.end()
        if not img.save(path, "PNG"):
            QMessageBox.critical(self, "Ошибка сохранения PNG", f"Не удалось сохранить {path}")
