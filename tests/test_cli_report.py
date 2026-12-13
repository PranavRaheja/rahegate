import json
from rahegate.cli import main, run_demo
from rahegate.reporting import generate_html
from rahegate.detections import detect
from dataclasses import replace


def test_demo_complete(tmp_path):
    result = run_demo(tmp_path / "demo")
    assert result["aws_mutations"] == 0
    assert result["metrics"]["total_findings"] == 6
    assert result["metrics"]["resolved_findings"] == 1
    assert result["audit_valid"]
    assert (tmp_path / "demo" / "report.html").is_file()


def test_cli_fixture_scan(tmp_path):
    assert main(["scan-fixture", "--db", str(tmp_path / "cli.db")]) == 0
    assert main(["verify-audit", "--db", str(tmp_path / "cli.db")]) == 0
    assert main(["remediate", "--id", "not-real", "--policy", "config.policy.example.json",
                 "--operator", "alice", "--confirm-resource", "bucket", "--db", str(tmp_path / "cli.db")]) == 2


def test_html_escapes_external_text(store, snapshot, tmp_path):
    f = detect(snapshot)[0]
    f = replace(f, resource_id='<script>alert("oops")</script>')
    store.upsert(f)
    html = generate_html(store, tmp_path / "report.html").read_text()
    assert "&lt;script&gt;" in html
    assert '<script>alert("oops")</script>' not in html
