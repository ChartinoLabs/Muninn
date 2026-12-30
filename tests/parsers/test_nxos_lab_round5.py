"""Check NX-OS 10.5 replies using lab captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import EmptyOutputError

_FIXTURES = Path(__file__).parent / "nxos"


@pytest.mark.parametrize(
    ("command", "output"),
    [
        (
            "show monitor session 1",
            "Note: No SPAN configuration is present in the system for session 1",
        ),
        ("show monitor session all", "Note: There are no sessions configured"),
        ("show vpc orphan-ports", "ERROR: Peer-link not present"),
        (
            "show vpc orphan-ports",
            "Note: \n--------::Going through port database. "
            "Please be patient.::--------",
        ),
    ],
)
def test_nothing_reported(runtime: Muninn, command: str, output: str) -> None:
    """Replies without entries are empty rather than unreadable."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("nxos", command, output)


def test_all_monitor_sessions(runtime: Muninn) -> None:
    """Each session block is read separately."""
    expected = {}
    text = ""
    for number, case in (("1", "002_error_state"), ("2", "001_source")):
        folder = _FIXTURES / f"show_monitor_session_{number}" / case
        block = (folder / "input.txt").read_text()
        expected |= runtime.parse("nxos", f"show monitor session {number}", block)[
            "sessions"
        ]
        text += block[block.rindex("session " + number + "\n") :] + "\n"
    result = runtime.parse("nxos", "show monitor session all", text)
    assert list(expected) == ["1", "2"]
    assert result["sessions"] == expected


def test_monitor_session_lists(runtime: Muninn) -> None:
    """An unset filter is omitted, and printed PFC ports are expanded."""
    text = (_FIXTURES / "show_monitor_session_1/002_error_state/input.txt").read_text()
    command = "show monitor session 1"
    assert "filter_vlans" not in runtime.parse("nxos", command, text)["sessions"]["1"]
    text = text.replace("filter not specified", "10-20").replace(
        "PFC On Interfaces :", "PFC On Interfaces : Eth1/4"
    )
    session = runtime.parse("nxos", command, text)["sessions"]["1"]
    assert session["filter_vlans"] == ["10-20"]
    assert session["pfc_on_interfaces"] == ["Ethernet1/4"]
