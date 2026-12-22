"""Interactive Qt view for a case-scoped evidence relationship graph."""
from __future__ import annotations

import json
import math

from PyQt6.QtCore import QPointF, Qt
from PyQt6.QtGui import QBrush, QColor, QPen, QPolygonF, QPainter
from PyQt6.QtWidgets import (
    QDialog, QGraphicsEllipseItem, QGraphicsLineItem, QGraphicsPolygonItem,
    QGraphicsScene, QGraphicsTextItem, QGraphicsView, QLabel, QTextEdit,
    QVBoxLayout, QHBoxLayout, QSplitter, QGraphicsItem,
)


NODE_COLORS = {
    "domain": "#3b82f6",
    "url": "#8b5cf6",
    "ip": "#14b8a6",
    "asn": "#f59e0b",
    "ip_prefix": "#d97706",
    "email": "#ec4899",
    "message_id": "#a855f7",
    "nameserver": "#06b6d4",
    "mail_exchange": "#0d9488",
    "dns_provider": "#f97316",
    "registrar": "#64748b",
    "network_operator": "#eab308",
    "hostname": "#22c55e",
    "file_hash": "#78716c",
}


class CaseGraphDialog(QDialog):
    def __init__(self, graph: dict, parent=None):
        super().__init__(parent)
        self.graph = graph
        self.nodes = {int(node["id"]): node for node in graph.get("nodes", [])}
        self.setWindowTitle(f"Граф доказательств — {graph.get('case_id', '')}")
        self.resize(1250, 820)

        layout = QVBoxLayout(self)
        self.summary = QLabel(
            f"Сущностей: {len(self.nodes)} | Связей: {len(graph.get('edges', []))}. "
            "Выберите узел, чтобы посмотреть его тип и доказательные связи."
        )
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.scene = QGraphicsScene(self)
        self.view = QGraphicsView(self.scene)
        self.view.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.view.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.BoundingRectViewportUpdate)
        splitter.addWidget(self.view)

        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setMinimumWidth(300)
        self.details.setPlainText("Выберите узел графа.")
        splitter.addWidget(self.details)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)

        legend = QLabel(
            "Цвет узла обозначает тип сущности. Синие/серые линии — observed; "
            "оранжевые — inferred (эвристика, не подтверждённый факт). "
            "Стрелка показывает направление связи."
        )
        legend.setWordWrap(True)
        layout.addWidget(legend)

        self.scene.selectionChanged.connect(self.show_selection)
        self.draw_graph()

    def draw_graph(self):
        self.scene.clear()
        node_ids = list(self.nodes)
        count = len(node_ids)
        if not count:
            self.scene.addText("Для этого расследования граф связей пуст.")
            return

        center = QPointF(0, 0)
        radius = max(220.0, count * 30.0)
        node_radius = 48.0
        positions = {}
        for index, node_id in enumerate(node_ids):
            angle = (2 * math.pi * index / count) - math.pi / 2
            positions[node_id] = QPointF(
                center.x() + radius * math.cos(angle),
                center.y() + radius * math.sin(angle),
            )

        for edge in self.graph.get("edges", []):
            source = positions.get(int(edge["source_entity_id"]))
            target = positions.get(int(edge["target_entity_id"]))
            if source is None or target is None:
                continue
            dx, dy = target.x() - source.x(), target.y() - source.y()
            length = math.hypot(dx, dy) or 1.0
            ux, uy = dx / length, dy / length
            start = QPointF(source.x() + ux * node_radius, source.y() + uy * node_radius)
            end = QPointF(target.x() - ux * node_radius, target.y() - uy * node_radius)
            inferred = edge.get("confidence") == "inferred"
            color = QColor("#f59e0b" if inferred else "#64748b")
            pen = QPen(color, 2 if inferred else 1.5)
            if inferred:
                pen.setStyle(Qt.PenStyle.DashLine)
            line = QGraphicsLineItem(start.x(), start.y(), end.x(), end.y())
            line.setPen(pen)
            line.setZValue(0)
            line.setToolTip(
                f"{edge['relation_type']} | {edge.get('confidence')}\n"
                f"Источник: {edge.get('artifact_type')} / {edge.get('artifact_name')}"
            )
            self.scene.addItem(line)

            arrow_len, arrow_width = 12.0, 7.0
            base = QPointF(end.x() - ux * arrow_len, end.y() - uy * arrow_len)
            perp = QPointF(-uy * arrow_width, ux * arrow_width)
            arrow = QGraphicsPolygonItem(QPolygonF([
                end, QPointF(base.x() + perp.x(), base.y() + perp.y()),
                QPointF(base.x() - perp.x(), base.y() - perp.y())
            ]))
            arrow.setBrush(QBrush(color))
            arrow.setPen(QPen(color))
            arrow.setZValue(1)
            self.scene.addItem(arrow)

            label = QGraphicsTextItem(edge["relation_type"])
            label.setDefaultTextColor(color)
            label.setScale(0.78)
            label.setPos((start.x() + end.x()) / 2, (start.y() + end.y()) / 2)
            label.setZValue(2)
            label.setToolTip(line.toolTip())
            self.scene.addItem(label)

        for node_id, node in self.nodes.items():
            point = positions[node_id]
            color = QColor(NODE_COLORS.get(node["entity_type"], "#475569"))
            circle = QGraphicsEllipseItem(
                point.x() - node_radius, point.y() - node_radius,
                node_radius * 2, node_radius * 2
            )
            circle.setBrush(QBrush(color))
            circle.setPen(QPen(QColor("#e2e8f0"), 2))
            circle.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
            circle.setData(0, node_id)
            circle.setZValue(3)
            circle.setToolTip(f"{node['entity_type']}: {node['value']}")
            self.scene.addItem(circle)

            text = QGraphicsTextItem(str(node["value"]))
            text.setDefaultTextColor(QColor("#ffffff"))
            text.setTextWidth(82)
            text.setPos(point.x() - 41, point.y() - 19)
            text.setZValue(4)
            text.setAcceptedMouseButtons(Qt.MouseButton.NoButton)
            self.scene.addItem(text)

            kind = QGraphicsTextItem(node["entity_type"])
            kind.setDefaultTextColor(QColor("#cbd5e1"))
            kind.setScale(0.8)
            kind.setPos(point.x() - 40, point.y() + 50)
            kind.setZValue(4)
            kind.setAcceptedMouseButtons(Qt.MouseButton.NoButton)
            self.scene.addItem(kind)

        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-100, -100, 100, 100))
        self.view.fitInView(self.scene.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def show_selection(self):
        selected = self.scene.selectedItems()
        if not selected:
            return
        node_id = selected[0].data(0)
        if node_id is None:
            return
        node = self.nodes.get(int(node_id))
        if not node:
            return
        related = []
        for edge in self.graph.get("edges", []):
            if int(edge["source_entity_id"]) == int(node_id):
                direction = "→"
                other_id = int(edge["target_entity_id"])
            elif int(edge["target_entity_id"]) == int(node_id):
                direction = "←"
                other_id = int(edge["source_entity_id"])
            else:
                continue
            other = self.nodes.get(other_id, {})
            related.append({
                "direction": direction,
                "relation": edge["relation_type"],
                "confidence": edge["confidence"],
                "entity": f"{other.get('entity_type', '?')}: {other.get('value', '?')}",
                "source": f"{edge.get('artifact_type')}: {edge.get('artifact_name')}",
                "source_sha256": edge.get("artifact_sha256"),
                "details": edge.get("details", {}),
            })
        payload = {
            "entity": {"id": node["id"], "type": node["entity_type"], "value": node["value"]},
            "relationships": related,
        }
        self.details.setPlainText(json.dumps(payload, ensure_ascii=False, indent=2))
