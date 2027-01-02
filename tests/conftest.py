import os
from pathlib import Path

import pytest

from hookpraman.lab import Lab


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    """Isolate test trust anchors and persistent state."""
    return Lab.fresh(tmp_path / "register.db")


class RequiredIntegration:
    """A green release run requires a passing call for each integration boundary."""

    def __init__(self):
        self.pending = {
            "tests/test_checkpoint.py::test_restart_requires_current_register",
            "tests/test_checkpoint.py::test_live_register_loss",
            "tests/test_checkpoint.py::test_earlier_versions_cannot_undo_revocation",
            "tests/test_checkpoint.py::test_checkpoint_failure_rolls_back_receipt",
            "tests/test_checkpoint.py::test_parallel_retry_and_read_only_history",
            "tests/test_services.py::test_only_one_reply_is_lost",
            "tests/test_observations.py::test_single_worker_recovery[register]",
            "tests/test_observations.py::test_single_worker_recovery[desk]",
            "tests/test_admission.py::test_expired_while_waiting",
            *{
                f"tests/test_admission.py::test_revoked_while_waiting[{ca}-{number}]"
                for ca in ("issuer", "root")
                for number in (41, 42)
            },
            *{
                f"tests/test_admission.py::test_refusal_keeps_new_floor[{condition}]"
                for condition in ("revoked", "late", "missing_peer")
            },
            "tests/test_https.py::test_https_services",
            "tests/test_services.py::test_lost_reply_after_restart",
            "tests/test_services.py::test_supervisor_error_stops_workers",
            "tests/test_services.py::test_live_revocation_and_service_separation",
            "tests/test_services.py::test_partial_crl_refresh_blocks_retry_and_new_write",
            "tests/test_console.py::test_two_users_and_isolated_checks",
            "tests/test_terminal.py::test_console_stop_and_reopen",
            "tests/test_terminal.py::test_no_echo_fallback",
            "tests/test_terminal.py::test_redirected_prompts_refused[init]",
            "tests/test_terminal.py::test_redirected_prompts_refused[console]",
            "tests/test_observations.py::test_receipts_have_current_state[restart-demo]",
        }

    def pytest_runtest_logreport(self, report):
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.pending.discard(report.nodeid)

    def pytest_sessionfinish(self, session, exitstatus):
        if self.pending and exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

    def pytest_terminal_summary(self, terminalreporter):
        if self.pending:
            terminalreporter.write_sep("=", "Required integration tests without a pass")
            for node in sorted(self.pending):
                terminalreporter.write_line(node)


def pytest_addoption(parser):
    parser.addoption("--require-integration", action="store_true", help="enforce release checks")


def pytest_configure(config):
    if os.environ.get("GITHUB_ACTIONS") == "true" or config.getoption("--require-integration"):
        config.pluginmanager.register(RequiredIntegration())
