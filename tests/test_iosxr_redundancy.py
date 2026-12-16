"""Exercise IOS-XR redundancy transitions using the command reference fixtures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr/show_redundancy"
READY = (FIXTURES / "001_ncs_standby/input.txt").read_text()
SINGLE = (FIXTURES / "002_asr9k_no_partner/input.txt").read_text()


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Load the built-in parsers once."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime


def test_separate_nodes(runtime: Muninn) -> None:
    """Neither a missing peer nor past readiness changes another node's state."""
    output = READY.replace("is ready", "is not ready") + SINGLE
    nodes = runtime.parse("ios-xr", "show redundancy", output)["nodes"]
    assert nodes["0/RP0/CPU0"]["standby_ready"] is False
    assert nodes["0/RP0/CPU0"]["nsr_ready"] is True
    assert nodes["0/RSP1/CPU0"] == {"role": "ACTIVE", "has_partner": False}


def test_nsr_unavailable(runtime: Muninn) -> None:
    """NSR readiness is independent of standby readiness."""
    output = READY.replace("is NSR-ready", "is not NSR-ready")
    nodes = runtime.parse("ios-xr", "show redundancy", output)["nodes"]
    assert nodes["0/RP0/CPU0"]["standby_ready"] is True
    assert nodes["0/RP0/CPU0"]["nsr_ready"] is False


@pytest.mark.parametrize(
    "output",
    [
        READY + READY,
        READY.split("Reload and boot info")[1],
        READY.replace("in 0/RP1", "in 0/RP2"),
        SINGLE.replace("0/RSP1/CPU0 has", "0/RSP0/CPU0 has"),
    ],
)
def test_bad_section(runtime: Muninn, output: str) -> None:
    """Reject duplicate, missing or conflicting node identities."""
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show redundancy", output)
