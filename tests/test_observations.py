"""The installed demo commands must emit measured, limited register projections."""

import json
import sys

import pytest

from hookpraman import scenarios
from hookpraman.__main__ import main


def _run(monkeypatch, capsys, experiment):
    monkeypatch.setattr(sys, "argv", ["hookpraman", experiment, "--json"])
    main()
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("name", ["demo", "https-demo", "restart-demo"])
def test_receipts_have_current_state(name, monkeypatch, capsys):
    """Sequence 41 in the receipt and sequence 42 on the register are distinct."""
    rows = _run(monkeypatch, capsys, name)
    steps = [(41, "new"), (42, "new"), (41, "retry")]
    if name == "restart-demo":
        steps = [
            (41, "reply lost"),
            (None, "HTTPS restarted"),
            (42, "new"),
            (41, "retry"),
            (43, "reused ID rejected"),
            (40, "late rejected"),
        ]
    old = {"sequence": 41, "status": "available", "count": 1}
    new = {"sequence": 42, "status": "out_of_service", "count": 2}
    assert rows == [
        {"sent": n, "decision": decision, "register": old if i < steps.index((42, "new")) else new}
        for i, (n, decision) in enumerate(steps)
    ]


def test_isolated_rejections_have_observed_state(monkeypatch, capsys):
    rows = _run(monkeypatch, capsys, "attacks")
    assert len(rows) == len({r["name"] for r in rows}) == 8
    for row in rows:
        assert set(row) == {"name", "expected", "reason", "register"}
        assert row["reason"] == row["expected"] != "accepted"
        assert row["register"] == {"sequence": 41, "status": "available", "count": 1}


def test_order_evidence_preserves_all_write_counts(monkeypatch, capsys):
    rows = _run(monkeypatch, capsys, "orders")
    assert [r["protected_writes"] for r in rows] == [3, 2, 2, 2, 1, 1]
    assert all(r["protected"] == 42 and r["baseline_writes"] == 3 for r in rows)
    assert sum(r["baseline"] == 42 for r in rows) == 2
    assert len({tuple(r["order"]) for r in rows}) == 6


def test_partial_results_never_print_success(monkeypatch, capsys):
    monkeypatch.setattr(scenarios, "rejection_checks", lambda _: [])
    with pytest.raises(SystemExit) as failure:
        _run(monkeypatch, capsys, "attacks")
    assert failure.value.code == 1
    assert not capsys.readouterr().out


@pytest.mark.parametrize("only", ["register", "desk"])
def test_single_worker_recovery(only, monkeypatch, capsys):
    """Replace one worker after the missing reply and complete the original sequence."""
    monkeypatch.setattr(sys, "argv", ["hookpraman", "restart-demo", "--only", only, "--json"])
    main()
    rows = json.loads(capsys.readouterr().out)
    assert [(row["sent"], row["decision"]) for row in rows] == [
        (41, "reply lost"),
        (None, f"{only} restarted"),
        (42, "new"),
        (41, "retry"),
        (43, "reused ID rejected"),
        (40, "late rejected"),
    ]
    assert [row["register"] for row in rows] == [
        {"sequence": 41, "status": "available", "count": 1}
    ] * 2 + [{"sequence": 42, "status": "out_of_service", "count": 2}] * 4
