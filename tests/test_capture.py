"""Live capture plumbing. A stand-in tool replaces tcpdump, so nothing here needs root."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from probequill.errors import UsageError
from probequill.packets import capture
from probequill.packets.capture import LiveCapture, build_arguments, guard_script
from probequill.packets.pcapio import encode_pcap
from probequill.sandbox.traffic import CAPTURES

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell watchdog")
OUT = Path("/tmp/x.pcap")  # only used as text


@pytest.mark.parametrize("name", ["en0; id", "$(id)", "-w", "", "en0\nid", "a" * 40, "en0 -w x"])
def test_interface_names_are_validated(name):
    with pytest.raises(UsageError):
        build_arguments("/usr/sbin/tcpdump", name, OUT, "", 1, None)


@pytest.mark.parametrize(
    "bpf", ["port 53; id", "`id`", "$(id)", "-w /etc/x", "port 53\nid", '"', "'", "\\"]
)
def test_capture_filters_are_validated(bpf):
    with pytest.raises(UsageError):
        build_arguments("/usr/sbin/tcpdump", "en0", OUT, bpf, 1, None)


def test_tcpdump_gives_up_root():
    arguments = build_arguments("/usr/sbin/tcpdump", "en0", OUT, "port 53 or icmp", 10, "someone")
    assert arguments[arguments.index("-Z") + 1] == "someone"
    assert arguments[-1] == "port 53 or icmp"  # one argument, never re-split


@posix
def test_shell_metacharacters_stay_inert(tmp_path):
    script = guard_script(["/bin/echo", "a & b", "$(id)", "(x)"], tmp_path / "gone", 1, os.getpid())
    done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=False)
    assert done.stdout.strip() in ("a & b $(id) (x)", "")


@pytest.fixture
def fake_tool(tmp_path, monkeypatch):
    """Writes a genuine pcap, then idles like a capture on a quiet link."""
    sample = tmp_path / "sample.pcap"
    sample.write_bytes(encode_pcap(CAPTURES["ftp-login"][1]()))
    tool = tmp_path / "tcpdump"
    tool.write_text(
        f'#!/bin/sh\nwhile [ "$1" != "-w" ]; do shift; done\ncat "{sample}" > "$2"\nexec sleep 60\n'
    )
    tool.chmod(0o755)
    monkeypatch.setattr(capture, "find_tool", lambda: str(tool))
    monkeypatch.setattr(capture, "needs_elevation", lambda: False)


def wait_until(check, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.05)
    return False


@posix
def test_capture_collects_packets_then_stops_and_cleans_up(fake_tool):
    session = LiveCapture("lo0")
    assert stat.S_IMODE(session.path.parent.stat().st_mode) == 0o700
    session.start()
    packets = []
    assert wait_until(
        lambda: packets.extend(session.poll()) or len(packets) == len(CAPTURES["ftp-login"][1]())
    )
    assert session.running
    session.stop()
    assert not session.running and session.error() is None
    session.close()
    assert not session.path.parent.exists()


@posix
def test_capture_ends_at_the_time_limit(fake_tool):
    session = LiveCapture("lo0", seconds=1)
    session.start()
    assert wait_until(lambda: not session.running)
    session.close()


@posix
def test_capture_ends_when_the_application_dies(tmp_path):
    keep = tmp_path / "keep"
    keep.touch()
    dead = subprocess.Popen(["/bin/sh", "-c", "exit 0"])
    dead.wait()
    started = time.monotonic()
    subprocess.run(
        ["/bin/sh", "-c", guard_script(["/bin/sleep", "30"], keep, 60, dead.pid)],
        check=False,
        timeout=10,
    )
    assert time.monotonic() - started < 5


@posix
def test_failure_is_explained(tmp_path, monkeypatch):
    tool = tmp_path / "tcpdump"
    tool.write_text("#!/bin/sh\necho 'tcpdump: nope0: No such device exists' >&2\nexit 1\n")
    tool.chmod(0o755)
    monkeypatch.setattr(capture, "find_tool", lambda: str(tool))
    monkeypatch.setattr(capture, "needs_elevation", lambda: False)
    session = LiveCapture("nope0")
    session.start()
    assert wait_until(lambda: not session.running)
    assert "No such device" in (session.error() or "")
    session.close()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS elevation")
def test_elevated_command_is_valid_applescript(fake_tool, monkeypatch, tmp_path):
    """Compile the script without running it, so no password prompt appears."""
    monkeypatch.setattr(capture, "needs_elevation", lambda: True)
    session = LiveCapture("en0", "port 53 and (udp or tcp)")
    command = session.command()
    assert command[0] == "/usr/bin/osascript" and command[2].endswith(
        "with administrator privileges"
    )
    done = subprocess.run(
        ["/usr/bin/osacompile", "-o", str(tmp_path / "x.scpt"), "-e", command[2]],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    session.close()
