"""Pytest configuration and fixtures for Apple GPU module tests."""
import os
import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNELS_DIR = os.path.join(REPO_ROOT, "test", "kernels")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")


@pytest.fixture
def repo_root():
    return REPO_ROOT


@pytest.fixture
def kernels_dir():
    return KERNELS_DIR


@pytest.fixture
def scripts_dir():
    return SCRIPTS_DIR
