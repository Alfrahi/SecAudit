import pytest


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
