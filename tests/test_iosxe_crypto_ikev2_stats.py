"""IOS-XE `show crypto ikev2 stats` output without the lines some releases omit."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

COMMAND = "show crypto ikev2 stats"
CAPTURE = (
    Path(__file__).parent / "parsers/iosxe/show_crypto_ikev2_stats/001_basic/input.txt"
).read_text()
QUEUE = "Total init sa request rejected due to queue limit"
STRENGTH = "SA Strength Enforcement Rejects"


def _without(*labels: str) -> str:
    """Return the capture without the lines that start with these labels."""
    lines = CAPTURE.splitlines(keepends=True)
    kept = [line for line in lines if not line.startswith(labels)]
    assert len(kept) < len(lines)
    return "".join(kept)


@pytest.mark.parametrize(
    ("labels", "missing"),
    [
        ((QUEUE,), {"init_sa_rejected_queue_limit"}),
        ((STRENGTH,), {"sa_strength_enforcement_rejects"}),
        (
            (QUEUE, STRENGTH, "Sessions with Quantum", "PPK "),
            {
                "init_sa_rejected_queue_limit",
                "sa_strength_enforcement_rejects",
                "quantum_resistance",
                "ppk_identity_mismatch",
                "ppk_retrieve_failure",
                "ppk_authentication_failure",
            },
        ),
    ],
)
def test_omitted_lines(labels: tuple[str, ...], missing: set[str]) -> None:
    """Leave out only the fields whose lines are not printed."""
    full = Muninn().parse("ios-xe", COMMAND, CAPTURE)
    result = Muninn().parse("ios-xe", COMMAND, _without(*labels))
    assert result == {key: full[key] for key in full if key not in missing}
    assert missing <= full.keys()


def test_other_counters_stay_required() -> None:
    """Raise an error when a counter that every release prints is missing."""
    with pytest.raises(ParseError, match="deleted_sessions_cert_revoked"):
        Muninn().parse("ios-xe", COMMAND, _without("Total Deleted sessions"))
