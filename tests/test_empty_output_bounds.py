"""Empty-output patterns never run on long replies."""

import time

import pytest

from muninn import Muninn


@pytest.mark.usefixtures("steady_timing")
@pytest.mark.parametrize(
    ("os", "command", "reply"),
    [
        ("nxos", "show hardware rate-limiter", "a " * 20000 + "not runnin"),
        (
            "nxos",
            "show hardware rate-limiter",
            "R-L Class Config Allowed Dropped Total" + " " * 20000 + "x",
        ),
        ("nxos", "show hardware rate-limiter", "Units for Config:" + " " * 20000 + "x"),
        ("nxos", "show environment", "No power info," + " " * 20000 + "x"),
        (
            "nxos",
            "show logging",
            "Facility Default Severity Current Session Severity" + " " * 20000 + "x",
        ),
        (
            "ios",
            "show ip route summary",
            "IP routing table name is " + " " * 1400 + "#",
        ),
        (
            "ios",
            "show ip route summary",
            "IP routing table name is " + " " * 20000 + "#",
        ),
        ("ios-xe", "show memory", "Processor " + " a" * 3000 + " 7F 100 50 50 40 30"),
    ],
)
def test_long_replies_are_quick(os: str, command: str, reply: str) -> None:
    """A long reply that almost matches doesn't make the pattern backtrack."""
    start = time.perf_counter()
    try:
        Muninn().parse(os, command, reply)
    except Exception:  # noqa: BLE001, S110 - only the time matters
        pass
    assert time.perf_counter() - start < 1
