"""Exercise overlapping LSPs, reoptimization and repeated RSVP rows."""

import pytest

from muninn import Muninn, ParseError

TUNNELS = "show mpls traffic-eng tunnels"


def test_repeated_display_name() -> None:
    """Brief output cannot distinguish two senders using the same name."""
    output = "PRIMARY 10.99.0.1 up up\nPRIMARY 10.99.0.1 down down"
    data = Muninn().parse("ios-xr", TUNNELS + " brief", output)
    assert data["PRIMARY"]["10.99.0.1"]["state"] == ["up", "down"]


def test_overlapping_lsps() -> None:
    """A make-before-break transition must not silently overwrite an LSP."""
    output = (
        "PRIMARY 2 10.99.0.1 10.99.0.2 up Inact Tail\n"
        "PRIMARY 3 10.99.0.1 10.99.0.2 down Inact Tail"
    )
    data = Muninn().parse("ios-xr", TUNNELS + " tabular", output)
    assert data["remote"]["Tail"]["10.99.0.2"]["10.99.0.1"]["PRIMARY"]["state"] == [
        "up",
        "down",
    ]


def test_selected_option_changes() -> None:
    """Active option and path weight do not describe configured path options."""
    before = (
        "Name: tunnel-te1  Destination: 10.99.0.2\n"
        "    path option 10,  type dynamic (Basis for Setup, path weight 1)\n"
        "    path option 20,  type explicit SECOND"
    )
    after = before.replace(" (Basis for Setup, path weight 1)", "")
    after += " (Basis for Setup, path weight 20)"
    runtime = Muninn()
    first = runtime.parse("ios-xr", TUNNELS, before)["heads"]["tunnel-te1"]
    second = runtime.parse("ios-xr", TUNNELS, after)["heads"]["tunnel-te1"]
    assert first.pop("option_status") == {
        "10": {"basis_for_setup": True, "path_weight": 1}
    }
    assert second.pop("option_status") == {
        "20": {"basis_for_setup": True, "path_weight": 20}
    }
    assert first == second


def test_repeated_neighbor() -> None:
    """Merge disjoint links and reject conflicting peers on the same link."""
    first = "Global Neighbor: 10.99.0.2\n  10.99.1.2  GigabitEthernet0/0/0/0\n"
    second = "Global Neighbor: 10.99.0.2\n  10.99.2.2  GigabitEthernet0/0/0/1\n"
    runtime = Muninn()
    merged = runtime.parse("ios-xr", "show rsvp neighbors", first + second)
    assert len(merged["10.99.0.2"]["interfaces"]) == 2
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr", "show rsvp neighbors", first + second.replace("/1", "/0")
        )
