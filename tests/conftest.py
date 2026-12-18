"""Pytest wiring for the SecAudit suite.

Besides the ``--requires-device`` option and the ``device`` marker, the
session hooks keep the suite hermetic to the operator shell.  The two path
overrides ``SECAUDIT_WORK_DIR`` / ``SECAUDIT_REPORTS_DIR`` are a legitimate
deployment feature — the CLI writes them from ``--work-dir`` /
``--reports-dir`` so child processes inherit the resolved trees — but
``lib.common.paths`` gives them precedence over the config each caller
passes, so an ambient export would silently redirect tests that point the
pipeline at a temporary directory into the operator's real work/reports
trees.  ``pytest_sessionstart`` therefore strips exactly those two variables
and ``pytest_sessionfinish`` restores the pre-session state when the run
ends (a variable that was absent at session start is restored as absent, so
a leaky test cannot leave one behind).  Opt-in gates such as
``SECAUDIT_SMOKE``, ``SECAUDIT_DEVICE`` and the iOS device pair
(``SECAUDIT_IOS_DEVICE`` / ``SECAUDIT_IOS_IPA``) select test populations
rather than redirect paths and are never touched; tests that set the
overrides *inside* a test are unaffected because the scrub runs only once
per session.
"""
from __future__ import annotations

import os

# Path redirects only.  The opt-in gates (SECAUDIT_SMOKE, SECAUDIT_DEVICE,
# SECAUDIT_IOS_DEVICE / SECAUDIT_IOS_IPA) decide which tests run and must
# stay visible to the suite.
_AMBIENT_PATH_VARS = ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR")

_saved_ambient_path_env: dict[str, str | None] = {}


def scrub_ambient_path_env() -> dict[str, str | None]:
    """Remove the ambient work/reports path overrides from ``os.environ``.

    Returns the pre-scrub state for every tracked variable — its value, or
    ``None`` when it was absent — so :func:`restore_ambient_path_env` can
    reinstate that state exactly.
    """
    saved = {name: os.environ.get(name) for name in _AMBIENT_PATH_VARS}
    for name in _AMBIENT_PATH_VARS:
        os.environ.pop(name, None)
    return saved


def restore_ambient_path_env(saved: dict[str, str | None]) -> None:
    """Reinstate the state :func:`scrub_ambient_path_env` captured.

    A ``None`` entry means the variable was absent before the scrub, so it
    is removed again rather than invented.
    """
    for name, value in saved.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def pytest_addoption(parser):
    parser.addoption(
        "--requires-device",
        action="store_true",
        default=False,
        help="run integration tests that require a live Android device/emulator",
    )


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "device: mark test as requiring a live Android device/emulator"
    )
    config.addinivalue_line(
        "markers",
        "ios-device: mark test as requiring a live iOS device with a Frida-Gadget build",
    )


def pytest_sessionstart(session):
    """Scrub ambient path redirects once, before any test module is collected."""
    _saved_ambient_path_env.update(scrub_ambient_path_env())


def pytest_sessionfinish(session, exitstatus):
    """Restore the pre-session environment when the run ends."""
    restore_ambient_path_env(_saved_ambient_path_env)
