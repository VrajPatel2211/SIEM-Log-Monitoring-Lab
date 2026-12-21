#!/usr/bin/env python3
"""Summarise Wazuh alerts for first-pass SOC triage.

Reads a Wazuh alerts file (one JSON object per line, as written to
/var/ossec/logs/alerts/alerts.json) and prints a summary grouped by
severity, rule, agent, source IP and MITRE ATT&CK technique, followed by
a list of alerts that need analyst review.

Usage:
    python3 triage/wazuh_triage.py alerts.json
    python3 triage/wazuh_triage.py alerts.json --min-level 10 --format json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

# Wazuh rule levels run 0-15. These buckets follow Wazuh's own guidance.
SEVERITY_BUCKETS = (
    (12, "critical"),
    (10, "high"),
    (7, "medium"),
    (4, "low"),
    (0, "informational"),
)


def severity(level: int) -> str:
    """Map a Wazuh rule level to a severity bucket."""
    for threshold, name in SEVERITY_BUCKETS:
        if level >= threshold:
            return name
    return "informational"


def load_alerts(path: Path) -> tuple[list[dict], int]:
    """Load alerts from a JSON-lines file. Returns (alerts, skipped_lines)."""
    alerts: list[dict] = []
    skipped = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if isinstance(alert, dict) and "rule" in alert:
                alerts.append(alert)
            else:
                skipped += 1
    return alerts, skipped


def _mitre_techniques(alert: dict) -> list[str]:
    mitre = alert.get("rule", {}).get("mitre", {}) or {}
    ids = mitre.get("id", []) or []
    names = mitre.get("technique", []) or []
    out = []
    for index, tech_id in enumerate(ids):
        name = names[index] if index < len(names) else ""
        out.append(f"{tech_id} {name}".strip())
    return out


def summarise(alerts: list[dict], min_level: int = 0) -> dict:
    """Build the summary structure used by both output formats."""
    kept = [a for a in alerts if int(a.get("rule", {}).get("level", 0)) >= min_level]

    by_severity: Counter = Counter()
    by_rule: Counter = Counter()
    by_agent: Counter = Counter()
    by_src: Counter = Counter()
    by_mitre: Counter = Counter()

    for alert in kept:
        rule = alert.get("rule", {})
        level = int(rule.get("level", 0))
        by_severity[severity(level)] += 1
        by_rule[(str(rule.get("id", "?")), rule.get("description", ""))] += 1
        by_agent[alert.get("agent", {}).get("name", "unknown")] += 1
        src = (alert.get("data", {}) or {}).get("srcip")
        if src:
            by_src[src] += 1
        for technique in _mitre_techniques(alert):
            by_mitre[technique] += 1

    review = sorted(
        (a for a in kept if int(a["rule"].get("level", 0)) >= 10),
        key=lambda a: (-int(a["rule"].get("level", 0)), a.get("timestamp", "")),
    )

    return {
        "total": len(kept),
        "severity": dict(by_severity),
        "top_rules": [
            {"rule_id": rid, "description": desc, "count": n}
            for (rid, desc), n in by_rule.most_common(10)
        ],
        "top_agents": by_agent.most_common(10),
        "top_source_ips": by_src.most_common(10),
        "mitre_techniques": by_mitre.most_common(),
        "needs_review": [
            {
                "timestamp": a.get("timestamp", ""),
                "level": int(a["rule"].get("level", 0)),
                "rule_id": str(a["rule"].get("id", "?")),
                "description": a["rule"].get("description", ""),
                "agent": a.get("agent", {}).get("name", "unknown"),
                "srcip": (a.get("data", {}) or {}).get("srcip", ""),
            }
            for a in review
        ],
    }


def render_markdown(summary: dict) -> str:
    lines = ["# Wazuh alert triage summary", "", f"Alerts analysed: **{summary['total']}**", ""]

    lines += ["## By severity", ""]
    for _, name in SEVERITY_BUCKETS:
        lines.append(f"- {name}: {summary['severity'].get(name, 0)}")

    lines += ["", "## Top rules", "", "| Rule | Description | Count |", "|---|---|---|"]
    for row in summary["top_rules"]:
        lines.append(f"| {row['rule_id']} | {row['description']} | {row['count']} |")

    lines += ["", "## Top agents", ""]
    lines += [f"- {name}: {count}" for name, count in summary["top_agents"]] or ["- none"]

    lines += ["", "## Top source IPs", ""]
    lines += [f"- {ip}: {count}" for ip, count in summary["top_source_ips"]] or ["- none"]

    lines += ["", "## MITRE ATT&CK techniques", ""]
    lines += [f"- {tech}: {count}" for tech, count in summary["mitre_techniques"]] or ["- none"]

    lines += ["", "## Needs analyst review (level 10 and above)", ""]
    if summary["needs_review"]:
        lines += ["| Time | Level | Rule | Description | Agent | Source IP |", "|---|---|---|---|---|---|"]
        for item in summary["needs_review"]:
            lines.append(
                f"| {item['timestamp']} | {item['level']} | {item['rule_id']} | "
                f"{item['description']} | {item['agent']} | {item['srcip']} |"
            )
    else:
        lines.append("Nothing at level 10 or above.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarise Wazuh alerts for triage.")
    parser.add_argument("alerts_file", type=Path, help="Wazuh alerts.json (JSON lines)")
    parser.add_argument("--min-level", type=int, default=0, help="ignore alerts below this rule level")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args(argv)

    if not args.alerts_file.is_file():
        print(f"error: {args.alerts_file} not found", file=sys.stderr)
        return 2

    alerts, skipped = load_alerts(args.alerts_file)
    if skipped:
        print(f"note: skipped {skipped} unreadable line(s)", file=sys.stderr)

    summary = summarise(alerts, args.min_level)
    if args.format == "json":
        print(json.dumps(summary, indent=2))
    else:
        print(render_markdown(summary), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
