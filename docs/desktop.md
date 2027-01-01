# Desktop application

## Install on macOS (Apple Silicon)

1. Open `ProbeQuill-2.0.0-arm64.dmg` and drag **ProbeQuill** to **Applications**.
2. Start it from Applications or Spotlight. Python and a terminal are not needed.

The build is signed ad hoc, not notarized by Apple. A copy built on the same Mac opens normally.
A **downloaded** copy is blocked the first time: open System Settings > Privacy & Security and
choose **Open Anyway**. Do this only for a copy whose origin you trust. Notarization needs a paid
Apple Developer account.

An Intel Mac needs its own build (run the build command on that Mac). The minimum declared system
version is macOS 13.

## Build from source (macOS, Windows, Linux)

```bash
python -m pip install -e '.[desktop,build]'
python packaging/build.py
```

The result is in `dist/`: a `.app` and `.dmg` on macOS, a folder and archive elsewhere. Check any
build with `ProbeQuill --self-test`, which scans the lab, analyzes a capture and writes a PDF.
Windows and Linux builds are configured in CI but have not been run on those systems yet.

Without packaging, `probequill gui` starts the same application.

## Workspaces

| Workspace | Purpose |
|---|---|
| Recon | Discovery, ports, services, HTTP, TLS and findings for real, authorized targets |
| Traffic | Live capture, pcap/pcapng files, display filters, stream reassembly, alerts |
| Topology | Map drawn from the current results. Drag hosts, click one for its findings |
| Network | Interfaces, gateway, ARP neighbours, DNS records and mail-policy notes |
| Sandbox | Exercises, lab scanner, lab network with fixes and snapshots ([guide](sandbox.md)) |
| Sessions | Saved investigations, notes, run comparison, import and export |

The **Guide** panel explains the selected row: what was observed, what it may mean, and what to
check next. It is a fixed, offline rule set, not a language model. It quotes collected evidence and
says so when it has nothing to add.

Amber banners mark simulated results everywhere they appear, including exports.

## Keyboard shortcuts

On macOS, Ctrl means Command.

| Keys | Action |
|---|---|
| Ctrl+1 to Ctrl+6 | Switch workspace |
| Ctrl+L / Ctrl+R | Edit target / start scan |
| Ctrl+O | Open capture |
| Ctrl+I / Ctrl+E | Import / export results |
| Ctrl+Shift+G / A / T | Guide / Activity / light-dark theme |
| Ctrl+C in a table | Copy the selected rows |

## Display filters

Filters use Wireshark field names, for a subset of fields: `dns`, `tcp.port == 443`,
`ip.addr == 10.0.0.0/8 && !arp`, `http.request.uri contains "login"`. An unknown field is an error
with a suggestion, because a misspelled filter that matched nothing would look like "no such
traffic".

## Live capture

Reading from a network interface needs administrator rights on macOS and usually on Linux.

- ProbeQuill itself never runs as root. Only the system's `tcpdump` (or `dumpcap`) is elevated.
- The password prompt belongs to the operating system. ProbeQuill cannot see the password.
- `tcpdump` gives up root as soon as the interface is open, and writes to a private folder.
- Capture stops when you press Stop, quit, or reach 10 minutes or 50,000 packets.
- Windows needs Wireshark (Npcap and `dumpcap`) installed.

Capture only on networks where you are authorized: captures contain other people's data.

## Where data is stored

| System | Folder |
|---|---|
| macOS | `~/Library/Application Support/ProbeQuill` |
| Windows | `%LOCALAPPDATA%\ProbeQuill` |
| Linux | `~/.local/share/probequill` |

It holds the database, `audit.jsonl` and rotating JSON logs, readable only by your user. **File >
Show data folder** opens it. `PROBEQUILL_HOME` selects another folder. There is no telemetry, no
update check and no account. To uninstall, delete the application and this folder.
