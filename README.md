# SIEM Log Monitoring Lab (Wazuh)

A small home SOC lab: a Wazuh manager collects logs from Linux and Windows endpoints, custom detection rules flag common attacks, and a Python script summarises the alerts for first-pass triage.

## What is in this repo

| Path | Purpose |
|---|---|
| `rules/local_rules.xml` | Six custom Wazuh rules mapped to MITRE ATT&CK (SSH and Windows brute force, SQL injection, path traversal, XSS, root shell through sudo) |
| `triage/wazuh_triage.py` | Reads `alerts.json` and prints a triage summary by severity, rule, agent, source IP and MITRE technique, plus a list of alerts needing review |
| `docs/lab-setup.md` | Lab layout and how to install the manager and agents |
| `docs/attack-simulations.md` | Safe, in-lab commands to generate each alert from a Kali VM |
| `docs/triage-playbook.md` | Step-by-step alert triage workflow and escalation notes |
| `sample_data/alerts.json` | Synthetic alerts for testing the triage script. This is generated test data, not output from a real Wazuh run |
| `tests/` | Unit tests for the triage script (`pytest`) |

## Lab layout

```
 Kali (attacker)  --->  Ubuntu web server  --+
 192.168.56.101         192.168.56.11 (agent)|
                        Ubuntu SSH host   ---+--->  Wazuh manager
                        192.168.56.12 (agent)|       192.168.56.10
                        Windows 10        ---+
                        192.168.56.13 (agent)
```

All machines sit on an isolated host-only network, so attack traffic never leaves the lab.

## Detection rules

| Rule ID | Level | Detects | MITRE ATT&CK |
|---|---|---|---|
| 100100 | 10 | 6+ failed SSH logins from one source in 60 s | T1110 Brute Force |
| 100101 | 10 | 6+ failed Windows logons from one address in 2 min | T1110 Brute Force |
| 100110 | 10 | SQL injection patterns in web access logs | T1190 Exploit Public-Facing Application |
| 100111 | 10 | Path traversal patterns in web access logs | T1190 Exploit Public-Facing Application |
| 100112 | 8 | Script injection (XSS) patterns in web access logs | T1059 Command and Scripting Interpreter |
| 100120 | 12 | Root shell started through sudo | T1548.003 Sudo and Sudo Caching |

Rules build on Wazuh's built-in rules (5760, 60122, 31100, 5402), so they need the matching decoders enabled. Test each one with `wazuh-logtest` on your manager before relying on it (see `docs/lab-setup.md`).

## Triage script

```bash
python3 triage/wazuh_triage.py sample_data/alerts.json
python3 triage/wazuh_triage.py /var/ossec/logs/alerts/alerts.json --min-level 10
python3 triage/wazuh_triage.py alerts.json --format json > summary.json
```

Output is Markdown by default. Alerts at level 10 and above are listed for analyst review, highest first. Lines that are not valid alert JSON are skipped and counted.

## Tests

```bash
pip install pytest
python3 -m pytest -q
```

## Tools

Wazuh, Kali Linux, Ubuntu Server, Windows 10, VirtualBox, Python 3, MITRE ATT&CK.
