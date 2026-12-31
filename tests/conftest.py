"""Fixtures shared by all tests."""

import gc
from collections.abc import Iterator

import pytest

from muninn import Muninn


@pytest.fixture
def steady_timing() -> Iterator[None]:
    """Keep parser loading and garbage collection pauses out of timings."""
    Muninn().load_builtin_parsers()
    gc.disable()
    yield
    gc.enable()
