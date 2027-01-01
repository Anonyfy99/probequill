# Examples

| Path | What it is |
|---|---|
| `sample-reports/lab-assessment.{json,html,csv,findings.csv,xml}` | A real `probequill assess` run against the bundled **loopback emulators** (`probequill lab`) |
| `sample-reports/lab-assessment-rescan.json`, `lab-compare.json` | A second run after opening one more port, and the comparison |
| `sample-reports/nmap-lab-imported.json` | Nmap 7.94 `-sT -sV` XML of the same lab, converted with `import-nmap` |
| `sample-reports/terminal-*.txt` | Captured terminal output of those commands |
| `legacy/v0.1-sample-report.*` | A report from ProbeQuill 0.1 (schema v1), kept to test legacy loading |
| `probequill.toml.example` | Config file with a scope and a custom profile |
| `targets.example.txt` | Target-file syntax (`--targets-file`) |

The lab services are emulators, not real servers, but these reports are genuine scan output, not
hand-written data. Regenerate them:

```bash
probequill lab &
probequill assess 127.0.0.1 -p 18080-18085 --udp-ports 18086 --udp-all-probes --authorized -f all
```
