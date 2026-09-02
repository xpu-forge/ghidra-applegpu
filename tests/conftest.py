"""Pytest configuration and fixtures for Apple GPU module tests."""

import os
import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNELS_DIR = os.path.join(REPO_ROOT, "test", "kernels")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "slow: heavy test (e.g. extra Ghidra headless JVM); skipped unless "
        "--runslow is given",
    )


def pytest_addoption(parser):
    parser.addoption(
        "--runslow",
        action="store_true",
        default=False,
        help="run tests marked @pytest.mark.slow",
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--runslow"):
        return
    skip_slow = pytest.mark.skip(reason="need --runslow to run")
    for item in items:
        if "slow" in item.keywords:
            item.add_marker(skip_slow)


@pytest.fixture
def repo_root():
    return REPO_ROOT


@pytest.fixture
def kernels_dir():
    return KERNELS_DIR


@pytest.fixture
def scripts_dir():
    return SCRIPTS_DIR
