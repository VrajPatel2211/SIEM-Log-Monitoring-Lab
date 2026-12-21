import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "triage"))

import wazuh_triage as wt  # noqa: E402

SAMPLE = ROOT / "sample_data" / "alerts.json"


def test_severity_buckets():
    assert wt.severity(15) == "critical"
    assert wt.severity(12) == "critical"
    assert wt.severity(10) == "high"
    assert wt.severity(7) == "medium"
    assert wt.severity(4) == "low"
    assert wt.severity(0) == "informational"


def test_load_alerts_skips_bad_lines(tmp_path):
    f = tmp_path / "a.json"
    f.write_text('{"rule": {"id": "1", "level": 3}}\nnot json\n{"no_rule": true}\n\n')
    alerts, skipped = wt.load_alerts(f)
    assert len(alerts) == 1
    assert skipped == 2


def test_summary_counts_sample_data():
    alerts, skipped = wt.load_alerts(SAMPLE)
    assert skipped == 0
    summary = wt.summarise(alerts)
    assert summary["total"] == len(alerts) > 0
    assert sum(summary["severity"].values()) == summary["total"]
    assert summary["top_rules"][0]["count"] >= summary["top_rules"][-1]["count"]


def test_min_level_filters():
    alerts, _ = wt.load_alerts(SAMPLE)
    summary = wt.summarise(alerts, min_level=10)
    assert all(item["level"] >= 10 for item in summary["needs_review"])
    assert summary["total"] < len(alerts)


def test_needs_review_sorted_highest_first():
    alerts, _ = wt.load_alerts(SAMPLE)
    levels = [i["level"] for i in wt.summarise(alerts)["needs_review"]]
    assert levels == sorted(levels, reverse=True)


def test_mitre_extraction():
    alert = {"rule": {"level": 10, "mitre": {"id": ["T1110"], "technique": ["Brute Force"]}}}
    assert wt._mitre_techniques(alert) == ["T1110 Brute Force"]


def test_markdown_and_json_render():
    alerts, _ = wt.load_alerts(SAMPLE)
    summary = wt.summarise(alerts)
    md = wt.render_markdown(summary)
    assert "# Wazuh alert triage summary" in md
    assert "## MITRE ATT&CK techniques" in md
    json.dumps(summary)  # must be serialisable


def test_cli_missing_file_returns_error(capsys):
    assert wt.main(["does-not-exist.json"]) == 2
