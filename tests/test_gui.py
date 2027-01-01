"""Drive the real windows without a display."""

from __future__ import annotations

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QApplication

from probequill.gui import theme
from probequill.gui.main import WORKSPACES, MainWindow, configure_logging, self_test
from probequill.gui.sessions import export_report, import_report
from probequill.packets.pcapio import encode_pcap
from probequill.sandbox.traffic import CAPTURES
from probequill.store import Store


@pytest.fixture(scope="module")
def application():
    yield QApplication.instance() or QApplication([])


@pytest.fixture
def window(application, tmp_path):
    store = Store(tmp_path / "home")
    theme.apply(application, True)
    main = MainWindow(store, configure_logging(store.directory))
    main.resize(1280, 800)
    main.show()
    yield main
    main.close()
    main.deleteLater()
    application.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    store.close()


def wait(application, check, seconds=30.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        application.processEvents()
        if check():
            return True
        time.sleep(0.01)
    return False


@pytest.mark.parametrize("dark", [True, False])
@pytest.mark.parametrize("size", [(860, 560), (1280, 800), (1920, 1080)])
def test_every_workspace_fits(application, window, size, dark):
    theme.apply(application, dark)
    window.resize(*size)
    for name in WORKSPACES:
        window.show_workspace(name)
        application.processEvents()
        assert (window.width(), window.height()) == size, f"{name} forces a larger window"


def test_guide_yields_on_narrow_windows(application, window):
    window.resize(900, 600)
    application.processEvents()
    assert window.guide_dock.isHidden()
    window.resize(1300, 800)
    application.processEvents()
    assert not window.guide_dock.isHidden()


def test_lab_scan_end_to_end(application, window, tmp_path):
    scanner = window.sandbox.scanner
    scanner.target.setText("192.0.2.20")
    scanner.start()
    assert scanner.job is not None and wait(application, lambda: scanner.job is None)
    assert scanner.report["synthetic"] and scanner.findings.model.rows
    runs = [r for s in window.store.sessions() for r in window.store.runs(s.id)]
    assert len(runs) == 1 and runs[0].synthetic
    for suffix in (".pdf", ".html", ".json", ".csv", ".findings.csv", ".xml"):
        export_report(scanner.report, tmp_path / f"r{suffix}")
        assert (tmp_path / f"r{suffix}").stat().st_size > 200
    assert (tmp_path / "r.pdf").read_bytes().startswith(b"%PDF")
    assert import_report(tmp_path / "r.json")["hosts"]


def test_scan_can_be_stopped(application, window):
    scanner = window.sandbox.scanner
    scanner.target.setText("192.0.2.0/24")
    scanner.start()
    wait(application, lambda: False, 0.5)
    started = time.monotonic()
    scanner.stop()
    assert wait(application, lambda: scanner.job is None, 15) and time.monotonic() - started < 15


def test_open_capture_filter_and_save(application, window, tmp_path):
    path = tmp_path / "a.pcap"
    path.write_bytes(encode_pcap(CAPTURES["incident"][1]()))
    window.traffic.open_file(path)
    assert wait(application, lambda: len(window.traffic.packets) == len(CAPTURES["incident"][1]()))
    window.traffic.set_filter("ftp")
    assert 0 < len(window.traffic.table.model.rows) < len(window.traffic.packets)
    assert wait(application, lambda: len(window.traffic.alerts.model.rows) == 3)


def test_self_test_passes(window):
    assert self_test(window) == 0


@pytest.mark.parametrize("accepted", [True, False])
def test_real_scan_needs_confirmation(application, window, local_http, monkeypatch, accepted):
    """Loopback only. Nothing may be contacted until the authorization dialog is accepted."""
    from PySide6.QtWidgets import QDialog

    from probequill.gui import recon

    answer = QDialog.DialogCode.Accepted if accepted else QDialog.DialogCode.Rejected
    asked = []
    monkeypatch.setattr(recon.AuthorizationDialog, "exec", lambda _self: asked.append(1) or answer)
    page = window.recon
    page.target.setText("127.0.0.1")
    page.ports.setText(str(local_http))
    page.start()
    assert asked == [1] and (page.job is not None) is accepted
    if not accepted:
        assert not (window.store.directory / "audit.jsonl").exists()
        return
    assert wait(application, lambda: page.job is None)
    assert not page.report.get("synthetic")
    (host,) = page.report["hosts"]
    assert [(p["port"], p["state"]) for p in host["ports"]] == [(local_http, "open")]
    assert "completed" in (window.store.directory / "audit.jsonl").read_text()


@pytest.mark.skipif(os.name == "nt", reason="POSIX stand-in tool")
def test_live_capture_shows_packets_and_stops(application, window, monkeypatch, tmp_path):
    from probequill.packets import capture

    expected = CAPTURES["ftp-login"][1]()
    (tmp_path / "sample.pcap").write_bytes(encode_pcap(expected))
    tool = tmp_path / "tcpdump"
    tool.write_text(
        '#!/bin/sh\nwhile [ "$1" != "-w" ]; do shift; done\n'
        f'cat "{tmp_path}/sample.pcap" > "$2"\nexec sleep 60\n'
    )
    tool.chmod(0o755)
    monkeypatch.setattr(capture, "find_tool", lambda: str(tool))
    monkeypatch.setattr(capture, "needs_elevation", lambda: False)
    traffic = window.traffic
    traffic.interface.clear()
    traffic.interface.addItem("test0", "test0")
    traffic.start_capture()
    assert wait(application, lambda: len(traffic.packets) == len(expected), 10)
    traffic.stop_capture()
    assert traffic.capture is None and len(traffic.packets) == len(expected)
    assert wait(application, lambda: traffic.alerts.model.rows, 5)
