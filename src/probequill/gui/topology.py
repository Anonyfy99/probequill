"""Interactive network map built only from observed hosts.

A solid line means the host is on a directly connected subnet. A dashed line means traffic goes
through a router; intermediate hops are not measured, so none are drawn.
"""

from __future__ import annotations

import ipaddress
import math
from collections import defaultdict
from typing import Any

from PySide6.QtCore import QLineF, QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QFontMetricsF, QPainter, QPainterPath, QPen, QWheelEvent
from PySide6.QtWidgets import (
    QGraphicsItem,
    QGraphicsScene,
    QGraphicsSceneMouseEvent,
    QGraphicsView,
    QStyleOptionGraphicsItem,
    QVBoxLayout,
    QWidget,
)

from probequill.gui import theme
from probequill.gui.widgets import button, label, row
from probequill.interfaces import LocalNetwork, local_network
from probequill.models import SEVERITY_RANK

MAX_NODES = 160


class Node(QGraphicsItem):
    def __init__(
        self,
        view: TopologyWorkspace,
        kind: str,
        title: str,
        detail: str = "",
        address: str | None = None,
        severity: str | None = None,
    ) -> None:
        super().__init__()
        self.view, self.kind, self.title, self.detail = view, kind, title, detail
        self.address, self.severity = address, severity
        self.edges: list[Edge] = []
        metrics = QFontMetricsF(theme.mono())
        self.width = max(metrics.horizontalAdvance(t) for t in (title, detail)) + (
            38 if severity else 24
        )
        self.height = 42.0 if detail else 26.0
        self.setFlags(
            QGraphicsItem.GraphicsItemFlag.ItemIsMovable | QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
            | QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges
        )  # fmt: skip
        self.setZValue(1)
        self.setToolTip(f"{title}\n{detail}\nDouble-click to open in Recon" if address else title)

    def boundingRect(self) -> QRectF:
        return QRectF(-self.width / 2 - 2, -self.height / 2 - 2, self.width + 4, self.height + 4)

    def paint(
        self, painter: QPainter, _option: QStyleOptionGraphicsItem, _widget: QWidget | None = None
    ) -> None:
        box = self.boundingRect().adjusted(2, 2, -2, -2)
        path = QPainterPath()
        path.addRoundedRect(
            box,
            self.height / 2 if self.kind == "segment" else 3,
            self.height / 2 if self.kind == "segment" else 3,
        )
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillPath(path, theme.color("raised"))
        edge = (
            "accent"
            if self.isSelected() or self.kind == "self"
            else "muted"
            if self.kind == "gateway"
            else "line"
        )
        painter.setPen(QPen(theme.color(edge), 2 if self.isSelected() else 1.2))
        painter.drawPath(path)
        painter.setFont(theme.mono())
        painter.setPen(theme.color("text"))
        text = box.adjusted(12, 3, -12, -3)
        if self.severity:
            text.adjust(0, 0, -14, 0)
            painter.save()
            painter.setBrush(theme.color(self.severity))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QPointF(box.right() - 13, box.center().y()), 4.5, 4.5)
            painter.restore()
        if self.detail:
            half = text.height() / 2
            painter.drawText(
                QRectF(text.x(), text.y(), text.width(), half),
                Qt.AlignmentFlag.AlignVCenter,
                self.title,
            )
            painter.setPen(theme.color("muted"))
            painter.drawText(
                QRectF(text.x(), text.y() + half, text.width(), half),
                Qt.AlignmentFlag.AlignVCenter,
                self.detail,
            )
        else:
            painter.drawText(text, Qt.AlignmentFlag.AlignCenter, self.title)

    def itemChange(self, change: QGraphicsItem.GraphicsItemChange, value: Any) -> Any:
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for edge in self.edges:
                edge.follow()
        return super().itemChange(change, value)

    def mouseDoubleClickEvent(self, event: QGraphicsSceneMouseEvent) -> None:
        if self.address:
            self.view.host_opened.emit(self.address)
        event.accept()


class Edge(QGraphicsItem):
    def __init__(self, one: Node, two: Node, routed: bool) -> None:
        super().__init__()
        self.one, self.two, self.routed = one, two, routed
        self.line = QLineF()
        one.edges.append(self)
        two.edges.append(self)
        self.follow()

    def follow(self) -> None:
        self.prepareGeometryChange()
        self.line = QLineF(self.one.pos(), self.two.pos())

    def boundingRect(self) -> QRectF:
        return QRectF(self.line.p1(), self.line.p2()).normalized().adjusted(-2, -2, 2, 2)

    def paint(
        self, painter: QPainter, _option: QStyleOptionGraphicsItem, _widget: QWidget | None = None
    ) -> None:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(
            QPen(
                theme.color("muted"),
                1,
                Qt.PenStyle.DashLine if self.routed else Qt.PenStyle.SolidLine,
            )
        )
        painter.drawLine(self.line)


class _View(QGraphicsView):
    def wheelEvent(self, event: QWheelEvent) -> None:
        factor = 1.0015 ** event.angleDelta().y()
        if 0.15 < self.transform().m11() * factor < 4:
            self.scale(factor, factor)
        event.accept()


class TopologyWorkspace(QWidget):
    host_opened = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.report: dict[str, Any] | None = None
        self.scene = QGraphicsScene(self)
        self.canvas = _View(self.scene)
        self.canvas.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.canvas.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.caption = label("Run a scan to draw the hosts it finds.", "muted")
        self.simulated = label("Simulated network", "banner")
        self.simulated.hide()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.simulated)
        layout.addLayout(
            row(self.caption, 1, label("Solid: same subnet.  Dashed: routed, hops not measured.  Dot: highest finding severity.", "muted"),
                button("Fit", self.fit, "Show the whole map"), button("Reset layout", self.redraw))
        )  # fmt: skip
        layout.addWidget(self.canvas)

    def show_report(self, report: dict[str, Any]) -> None:
        self.report = report
        self.redraw()

    def redraw(self) -> None:
        self.scene.clear()
        if self.report is None:
            return
        synthetic = bool(self.report.get("synthetic"))
        self.simulated.setVisible(synthetic)
        network = LocalNetwork() if synthetic else local_network()
        gateway = "192.0.2.1" if synthetic else network.gateway
        alive = [
            h for h in self.report["hosts"]
            if (h.get("discovery") or {}).get("state") == "up" or any(p.get("state") in ("open", "closed") for p in h.get("ports", []))
        ]  # fmt: skip
        shown = alive[:MAX_NODES]
        worst: dict[str, str] = {}
        for finding in sorted(
            self.report.get("findings", []),
            key=lambda f: -SEVERITY_RANK.get(str(f.get("severity")), 9),
        ):
            asset = str(finding.get("asset"))
            if finding.get("severity") in SEVERITY_RANK:
                worst[asset[asset.rfind("(") + 1 :].rstrip(")")] = str(finding["severity"])

        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for host in shown:
            address = ipaddress.ip_address(host["address"])
            link = network.on_link(host["address"])
            if address.is_loopback:
                groups["This computer (loopback)"].append(host)
                continue
            cidr = next(
                (
                    c
                    for c in (link.ipv4 + link.ipv6 if link else ())
                    if address in ipaddress.ip_interface(c).network
                ),
                None,
            )
            net = (
                ipaddress.ip_interface(cidr).network
                if cidr
                else ipaddress.ip_network(
                    f"{address}/{24 if address.version == 4 else 64}", strict=False
                )
            )
            groups[str(net)].append(host)

        me = Node(self, "self", "This computer" if not synthetic else "Lab scanner")
        self.scene.addItem(me)
        offset = 0.0
        for name, hosts in groups.items():
            count = len(hosts)
            rings = math.ceil(count / 14)
            radius = max(170.0, min(count, 14) * 34.0)
            extent = radius + (rings - 1) * 120
            offset += extent + 130
            hub = Node(self, "segment", name)
            hub.setPos(offset, 0)
            self.scene.addItem(hub)
            routed = (
                not synthetic
                and "loopback" not in name
                and network.on_link(hosts[0]["address"]) is None
            )
            self._join(me, hub, routed)
            for position, host in enumerate(hosts):
                ring, slot = divmod(position, 14)
                per = min(14, count - ring * 14)
                angle = math.radians(200) + 2 * math.pi * (slot + 0.5 * (ring % 2)) / per
                opened = [p["port"] for p in host.get("ports", []) if p.get("state") == "open"]
                detail = ("gateway, " if host["address"] == gateway else "") + (
                    f"{len(opened)} open" if opened else "no open ports seen"
                )
                title = (
                    host["address"]
                    if host["target"] == host["address"]
                    else f"{host['target']} {host['address']}"
                )
                node = Node(
                    self,
                    "gateway" if host["address"] == gateway else "host",
                    title,
                    detail,
                    host["address"],
                    worst.get(host["address"]),
                )
                reach = radius + ring * 120
                node.setPos(offset + reach * 1.25 * math.cos(angle), reach * 0.8 * math.sin(angle))
                self.scene.addItem(node)
                self._join(hub, node, False)
            offset += extent
        extra = f" ({len(alive) - MAX_NODES} more not drawn)" if len(alive) > MAX_NODES else ""
        self.caption.setText(
            f"{len(shown)} responding hosts in {len(groups)} network(s){extra}"
            if shown
            else "No host responded in the last scan."
        )
        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-60, -60, 60, 60))
        self.fit()

    def _join(self, one: Node, two: Node, routed: bool) -> None:
        self.scene.addItem(Edge(one, two, routed))

    def fit(self) -> None:
        if self.scene.items():
            self.canvas.fitInView(
                self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30),
                Qt.AspectRatioMode.KeepAspectRatio,
            )
            if self.canvas.transform().m11() > 1.2:
                self.canvas.resetTransform()

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        self.fit()
