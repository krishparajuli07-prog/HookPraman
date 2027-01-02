"""The release comparison must bind observations to one published source revision."""

import json
import runpy
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "verify_release.py"
release = runpy.run_path(str(TOOL))


def test_published_revision_and_exact_tree(tmp_path):
    local, public, tree = "a" * 40, "b" * 40, "c" * 40
    result = {"commit": local, "tree": tree, "provenance": {"branch_commit": public}}
    path = tmp_path / "reference.json"
    path.write_text(json.dumps(result))
    assert release["reference_for"](path, public, tree) == result
    for revision, other in ((local, tree), (public, "d" * 40)):
        with pytest.raises(SystemExit, match="commit or tree"):
            release["reference_for"](path, revision, other)
    del result["provenance"]
    path.write_text(json.dumps(result))
    assert release["reference_for"](path, local, tree) == result


@pytest.mark.parametrize("value", ["", "[]", "null", "{}", '{"commit":42,"provenance":null}'])
def test_bad_reference_is_not_echoed(tmp_path, value):
    path = tmp_path / "bad.json"
    path.write_text(value)
    with pytest.raises(SystemExit, match="^Cannot read the reference report.$"):
        release["reference_for"](path, "a" * 40, "b" * 40)


@pytest.mark.parametrize(
    "field,value",
    [
        ("passed", 1),
        ("skipped", 1),
        ("checks", []),
        ("observations", {}),
        ("observations", {"demo": [{"writes": True}]}),
    ],
)
def test_compare_is_strict_but_allows_other_platforms(field, value):
    report = {
        "os": "debian",
        "passed": 2,
        "skipped": 0,
        "checks": ["demo"],
        "observations": {"demo": [{"writes": 1}]},
    }
    release["compare"](report, {**report, "os": "other"})
    with pytest.raises(SystemExit, match=field):
        release["compare"]({**report, field: value}, report)


def test_wrong_distribution_stops_before_install(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", [str(TOOL), "--cachyos-fish", "--compare", "example.json"])
    monkeypatch.setattr("platform.freedesktop_os_release", lambda: {"ID": "debian"})
    with pytest.raises(SystemExit, match="requires CachyOS"):
        release["main"]()
    assert not capsys.readouterr().out


def test_missing_fish_cannot_pass(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(SystemExit, match="Fish is required"):
        release["fish_version"]()


def test_fish_argument_boundaries():
    path = Path("/a path/(synthetic)/bin/python")
    args = ("hookpraman", "restart-demo", "--only", "desk", "--json")
    direct = release["command"](path, args, False)
    wrapped = release["command"](path, args, True)
    assert wrapped[:3] == ["fish", "--no-config", "-c"]
    assert str(path) not in wrapped[3]
    assert wrapped[4:] == direct == [str(path), "-I", "-m", *args]
