"""Check NX-OS inactive features and empty tables at the runtime boundary."""

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


@pytest.mark.parametrize(
    ("command", "text"),
    [
        (
            "show environment",
            "Temperature:\n----\nModule Sensor MajorThresh MinorThres CurTemp Status"
            "\n(Celsius) (Celsius) (Celsius)\n-----",
        ),
        ("show logging", "Not running"),
        ("show logging", "Facility   Default Severity    Current Session Severity"),
        ("show hardware rate-limiter", "% Not active"),
        (
            "show hardware rate-limiter",
            "Module: 1\n  R-L Class   Config   Allowed   Dropped   Total\n +---+---+",
        ),
        (
            "show bfd neighbors",
            "OurAddr NeighAddr LD/RD RH/RS Holdown(mult) State Int Vrf Type BSID",
        ),
    ],
)
def test_empty(command: str, text: str) -> None:
    """Recognize only complete empty replies."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("nxos", command, text)


def test_bad_rate_limit() -> None:
    """Unexpected output must still surface as a parse failure."""
    with pytest.raises(ParseError):
        Muninn().parse("nxos", "show hardware rate-limiter", "Module: 1\nbad row")
