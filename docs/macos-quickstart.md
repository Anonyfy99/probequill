# macOS quick start

For the desktop application, see [desktop.md](desktop.md). This page covers the command line.

```bash
cd ~/Downloads/probequill          # wherever you keep it
python3 --version                  # needs 3.11+; if older: brew install python@3.12
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
probequill doctor
```

Practice safely on your own machine:

```bash
probequill lab                     # terminal 1: emulator services on 127.0.0.1:18080-18086
probequill assess 127.0.0.1 -p 18080-18085 --udp-ports 18086 --udp-all-probes --authorized  # terminal 2
open reports/*.html                # newest report in your browser
pytest -q                          # run the test suite
```

On macOS, the `blackhole_port` timeout fixture may be skipped (macOS handles a full accept
backlog differently); the rest of the suite runs normally. The macOS application firewall may
prompt once when the lab opens listening sockets; they are bound to 127.0.0.1 only.

Only scan devices you own or are authorized to test. Keep demonstrations on loopback or an
isolated lab network.
