"""Live capture through the operating system's own capture tool.

ProbeQuill never runs as root. Capturing needs elevated rights on most systems, so only the small,
audited system tool (``tcpdump`` or Wireshark's ``dumpcap``) is elevated:

* It writes to a file in a private (0700) directory, and ProbeQuill parses that file unprivileged.
* ``tcpdump -Z <user>`` gives up root as soon as the capture device is open.
* The elevated command watches for a "keep running" file. Deleting it, quitting ProbeQuill, or
  reaching the packet or time limit ends the capture, so no root process is left behind.
* The password prompt belongs to the operating system. ProbeQuill never sees the password.

Everything placed in the elevated command is validated against a strict pattern and then quoted.
"""

from __future__ import annotations

import getpass
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from probequill.errors import ProbeQuillError, UsageError
from probequill.packets.pcapio import Packet, PcapTail

MAX_PACKETS = 200_000
MAX_SECONDS = 3600
_INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
_BPF = re.compile(r"[A-Za-z0-9_ .:/()\[\]&|!<>=+*-]{0,500}")
_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")


class CaptureUnavailable(ProbeQuillError):
    """Live capture cannot start on this machine."""


def find_tool() -> str | None:
    """Absolute path of the capture tool. Only system locations are searched, never the cwd."""
    places = "/usr/sbin:/sbin:/usr/bin:/bin"
    if sys.platform == "win32":
        for root in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)")):
            if root and (path := Path(root) / "Wireshark" / "dumpcap.exe").is_file():
                return str(path)
        return None
    return shutil.which("tcpdump", path=places) or shutil.which("dumpcap", path=places)


def needs_elevation() -> bool:
    """Whether the capture device is closed to the current user."""
    if sys.platform == "win32" or os.geteuid() == 0:
        return False
    if sys.platform == "darwin":
        return not os.access("/dev/bpf0", os.R_OK | os.W_OK)
    tool = find_tool()
    if tool is None or not hasattr(os, "getxattr"):
        return True
    try:
        return not os.getxattr(tool, "security.capability")
    except OSError:
        return True


def build_arguments(
    tool: str, interface: str, output: Path, bpf: str, max_packets: int, user: str | None
) -> list[str]:
    """Validated argument vector for the capture tool."""
    if not _INTERFACE.fullmatch(interface):
        raise UsageError(f"Invalid interface name {interface!r}")
    if not _BPF.fullmatch(bpf):
        raise UsageError("Capture filter contains characters that are not allowed")
    if bpf.strip().startswith("-"):
        raise UsageError("Capture filter cannot start with '-'")
    if not 1 <= max_packets <= MAX_PACKETS:
        raise UsageError(f"Packet limit must be 1-{MAX_PACKETS}")
    if Path(tool).stem == "dumpcap":
        arguments = [tool, "-P", "-q", "-i", interface, "-c", str(max_packets), "-w", str(output)]
        return arguments + (["-f", bpf] if bpf.strip() else [])
    arguments = [tool, "-n", "-U", "-i", interface, "-c", str(max_packets), "-w", str(output)]
    if user is not None:
        if not _USER.fullmatch(user):
            raise UsageError("Unsupported user name for privilege drop")
        arguments += ["-Z", user]
    return arguments + ([bpf] if bpf.strip() else [])


def guard_script(arguments: list[str], keep: Path, seconds: int, parent: int) -> str:
    """Shell text that runs the tool and stops it when asked, orphaned, or out of time."""
    return (
        f"{shlex.join(arguments)} & child=$!; n=0; "
        f"while kill -0 $child 2>/dev/null && [ -e {shlex.quote(str(keep))} ] "
        f"&& kill -0 {int(parent)} 2>/dev/null && [ $n -lt {int(seconds) * 2} ]; "
        "do sleep 0.5; n=$((n+1)); done; kill $child 2>/dev/null; wait $child"
    )


class LiveCapture:
    """One capture session. Call :meth:`poll` regularly to collect new packets."""

    def __init__(
        self, interface: str, bpf: str = "", max_packets: int = 50_000, seconds: int = 600
    ) -> None:
        tool = find_tool()
        if tool is None:
            raise CaptureUnavailable(
                "No capture tool found",
                hint="Install Wireshark (Windows) or tcpdump (Linux), or open a saved capture.",
            )
        if not 1 <= seconds <= MAX_SECONDS:
            raise UsageError(f"Time limit must be 1-{MAX_SECONDS} seconds")
        self.elevated = needs_elevation()
        self._directory = Path(tempfile.mkdtemp(prefix="probequill-capture-"))  # mode 0700
        self.path = self._directory / "capture.pcap"
        self._keep = self._directory / "running"
        self._offset = 0
        self._tail = PcapTail()
        self._process: subprocess.Popen[str] | None = None
        try:
            user = getpass.getuser() if self.elevated else None
            self.arguments = build_arguments(tool, interface, self.path, bpf, max_packets, user)
        except BaseException:
            self.close()
            raise
        self._seconds = seconds

    def command(self) -> list[str]:
        """The full command line, including the elevation prompt when one is needed."""
        if sys.platform == "win32":
            return self.arguments
        script = guard_script(self.arguments, self._keep, self._seconds, os.getpid())
        if not self.elevated:
            return ["/bin/sh", "-c", script]
        if sys.platform == "darwin":
            quoted = script.replace("\\", "\\\\").replace('"', '\\"')
            prompt = "ProbeQuill needs permission to capture network traffic."
            return [
                "/usr/bin/osascript",
                "-e",
                f'do shell script "{quoted}" with prompt "{prompt}" with administrator privileges',
            ]
        pkexec = shutil.which("pkexec", path="/usr/bin:/bin")
        if pkexec is None:
            raise CaptureUnavailable(
                "Capturing needs elevated rights and pkexec is not installed",
                hint="Grant the tool capture rights: sudo setcap cap_net_raw,cap_net_admin=eip "
                + shlex.quote(self.arguments[0]),
            )
        return [pkexec, "/bin/sh", "-c", script]

    def start(self) -> None:
        self._keep.touch(mode=0o600)
        self._process = subprocess.Popen(  # noqa: S603 - arguments validated in build_arguments
            self.command(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

    @property
    def running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def poll(self) -> list[Packet]:
        """Packets written since the last call."""
        try:
            with self.path.open("rb") as handle:
                handle.seek(self._offset)
                data = handle.read(8 << 20)
        except FileNotFoundError:
            return []
        self._offset += len(data)
        return self._tail.feed(data) if data else []

    def stop(self, timeout: float = 5.0) -> None:
        """Ask the capture to end and wait for it."""
        self._keep.unlink(missing_ok=True)
        if self._process is None:
            return
        if sys.platform == "win32":
            self._process.terminate()
        deadline = time.monotonic() + timeout
        while self.running and time.monotonic() < deadline:
            time.sleep(0.05)
        if self.running:
            self._process.terminate()

    def error(self) -> str | None:
        """Why the tool failed, once it has ended unsuccessfully without any packets."""
        if self._process is None or self.running or self._tail.count:
            return None
        text = self._process.stderr.read() if self._process.stderr else ""
        if "-128" in text or "User canceled" in text:
            return "Permission was not granted, so nothing was captured."
        lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip()
            and not re.search(r"listening on|packets? (captured|received|dropped)", line)
        ]
        return lines[-1][:300] if lines else None

    def close(self) -> None:
        """Delete the temporary capture. Copy or export it first if it is needed."""
        if self._process is not None and self.running:
            self.stop()
        shutil.rmtree(self._directory, ignore_errors=True)
