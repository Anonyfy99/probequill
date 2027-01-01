"""Network workspace: local interfaces, neighbours, and DNS record analysis."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QLineEdit, QSplitter, QVBoxLayout, QWidget

from probequill.dnstool import DNSReport, analyze_domain, system_resolver
from probequill.gui.recon import address_key
from probequill.gui.widgets import Column, Job, RecordTable, button, label, row
from probequill.interfaces import LocalNetwork, local_network, neighbor_table
from probequill.sandbox.network import DNS_ADDRESS, LAB_DOMAIN

if TYPE_CHECKING:
    from probequill.gui.main import MainWindow


def _panel(header: QWidget | None, *tables: QWidget) -> QWidget:
    panel = QWidget()
    layout = QVBoxLayout(panel)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(0)
    if header:
        layout.addWidget(header)
    split = QSplitter(Qt.Orientation.Vertical)
    for table in tables:
        split.addWidget(table)
    split.setChildrenCollapsible(False)
    layout.addWidget(split)
    return panel


class NetworkWorkspace(QWidget):
    def __init__(self, main: MainWindow) -> None:
        super().__init__()
        self.main = main
        self.interfaces = RecordTable(
            [
                Column("Interface", lambda i: i.name, 76, mono=True),
                Column(
                    "Status",
                    lambda i: "up" if i.up else "down",
                    56,
                    color=lambda i: "good" if i.up else "muted",
                ),
                Column("IPv4", lambda i: ", ".join(i.ipv4), 140, mono=True),
                Column("MAC", lambda i: i.mac, 130, mono=True),
                Column("MTU", lambda i: i.mtu, 52, right=True),
                Column("IPv6", lambda i: ", ".join(i.ipv6), 240, mono=True),
            ],
            "No interfaces were reported by the system.",
        )
        self.neighbors = RecordTable(
            [
                Column("Neighbour", lambda n: n[0], 130, lambda n: address_key(n[0]), mono=True),
                Column("MAC", lambda n: n[1], 140, mono=True),
                Column("Note", lambda n: n[2], 220),
            ],
            "The ARP cache is empty.",
        )
        self.neighbors.extra_actions = [("Scan this host", lambda n: main.prepare_scan(n[0]))]
        self.gateway = label("", "muted")
        self.interfaces.bar.addWidget(self.gateway)
        self.interfaces.bar.addWidget(
            button(
                "Scan this network", self._scan_local, "Fill in the connected subnet as the target"
            )
        )
        self.interfaces.bar.addWidget(button("Refresh", self.refresh))

        self.name = QLineEdit()
        self.name.setPlaceholderText("Domain, e.g. example.com")
        self.name.setAccessibleName("Domain")
        self.name.returnPressed.connect(self.lookup)
        self.server = QLineEdit(system_resolver() or "")
        self.server.setMaximumWidth(150)
        self.server.setAccessibleName("DNS server")
        self.lab = QCheckBox("Lab DNS server")
        self.lab.setToolTip("Query the simulated network instead of a real resolver")
        self.lab.toggled.connect(self._toggle_lab)
        self.go = button("Look up", self.lookup, primary=True)
        form = QWidget()
        form.setLayout(row(self.name, label("Server"), self.server, self.lab, self.go))
        self.records = RecordTable(
            [
                Column("Type", lambda r: r[0], 60),
                Column("Name", lambda r: r[1], 160, mono=True),
                Column("Value", lambda r: r[2], 320, mono=True),
                Column("TTL", lambda r: r[3], 60, right=True),
            ],
            "Look up a domain to list its records. Only the DNS server is contacted.",
        )
        self.notes = RecordTable(
            [
                Column("Severity", lambda n: n.severity, 96, color=lambda n: n.severity),
                Column("Observation", lambda n: n.title, 330),
                Column("Evidence", lambda n: n.evidence, 300),
            ],
            "No configuration notes.",
            search=False,
        )
        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(_panel(None, self.interfaces, self.neighbors))
        split.addWidget(_panel(form, self.records, self.notes))
        split.setSizes([560, 620])
        split.setChildrenCollapsible(False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(split)
        self.local = LocalNetwork()
        self.refresh()

    def refresh(self) -> None:
        self.local = local_network()
        self.interfaces.set_rows(
            sorted(self.local.interfaces, key=lambda i: (not i.up, not i.ipv4, i.name))
        )
        own = {a.split("/")[0] for i in self.local.interfaces for a in i.ipv4}
        self.neighbors.set_rows(
            [(ip, hw, "Default gateway" if ip == self.local.gateway else "This computer" if ip in own else
              "Randomized (private) MAC" if int(hw[:2], 16) & 2 else "") for ip, hw in neighbor_table().items()]
        )  # fmt: skip
        self.gateway.setText(f"Gateway {self.local.gateway or 'none'}")

    def _scan_local(self) -> None:
        import ipaddress

        primary = self.local.primary
        if primary is None or not primary.ipv4:
            self.main.say("No connected IPv4 network was found.")
            return
        self.main.prepare_scan(str(ipaddress.ip_interface(primary.ipv4[0]).network))

    def _toggle_lab(self, on: bool) -> None:
        self.server.setEnabled(not on)
        self.server.setText(DNS_ADDRESS if on else system_resolver() or "")
        if on:
            self.name.setText(LAB_DOMAIN)

    def lookup(self) -> None:
        name, server = self.name.text().strip(), self.server.text().strip() or None
        if not name:
            return
        transport = self.main.sandbox.network if self.lab.isChecked() else None
        self.go.setEnabled(False)
        job = Job(lambda _job: analyze_domain(name, server, transport=transport), self)
        job.done.connect(self._ready)
        job.failed.connect(self._failed)
        job.start()

    def _failed(self, error: Exception) -> None:
        self.go.setEnabled(True)
        self.main.show_error("Lookup failed", error)

    def _ready(self, report: DNSReport) -> None:
        self.go.setEnabled(True)
        self.records.set_rows(
            [(r.type_name, r.name, r.data, r.ttl) for rows in report.records.values() for r in rows]
        )
        self.notes.set_rows(report.notes)
        failed = ", ".join(f"{k}: {v}" for k, v in report.errors.items())
        origin = "simulated lab server" if self.lab.isChecked() else report.server
        self.main.say(
            f"{report.name} via {origin}." + (f" Failed lookups: {failed}" if failed else "")
        )
