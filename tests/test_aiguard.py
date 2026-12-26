import json
from pathlib import Path

from aiguard import packages, review, scanners
from aiguard.engine import scan
from aiguard.files import collect
from aiguard.models import Finding

SAMPLES = Path(__file__).parent.parent / "samples"


def rules(findings):
    return {f.rule for f in findings}


def test_finds_planted_flaws_offline():
    findings, warnings, _ = scan(SAMPLES, use_llm=False, check_network=False)
    assert not warnings
    assert {"sql-built-from-string", "path-from-user-input", "flask-debug-enabled",
            "hardcoded-credential", "js-eval", "js-command-injection",
            "js-sql-built-from-string", "js-inner-html"} <= rules(findings)


def test_secret_values_are_redacted():
    assert "Sup3r" not in scanners.redact('DB_PASSWORD = "Sup3r$ecretPass91"')


def test_invented_and_typo_packages():
    fake = lambda eco, name: (name not in {"flask-easy-secure-auth-pro", "flask_easy_secure_auth_pro"}, None)
    found = packages.check(collect(SAMPLES), [], lookup=fake)
    assert {"package-not-found", "possible-typosquat"} <= rules(found)


def test_llm_bad_answer_is_unsure(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("x = 1\n")
    item = Finding("t", "r", "high", str(f), 1, "m")
    review.review([item], [], ask=lambda p, m: "not json")
    assert item.verdict == "unsure"


def test_llm_answer_is_attached(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("x = 1\n")
    item = Finding("t", "r", "high", str(f), 1, "m")
    answer = json.dumps({"verdict": "real", "explanation": "e", "fix": "f"})
    review.review([item], [], ask=lambda p, m: answer)
    assert (item.verdict, item.fix) == ("real", "f")


def test_report_never_contains_the_secret():
    findings, warnings, _ = scan(SAMPLES, use_llm=False, check_network=False)
    assert "Sup3r" not in str([f.to_dict() for f in findings])
