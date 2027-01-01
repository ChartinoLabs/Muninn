"""Check SD-WAN tunnel and session identity across encapsulations."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    os = "iosxe" if "sdwan" in command else "viptela"
    root = Path(__file__).parent / os / command.replace(" ", "_")
    return next(root.glob(f"{case}_*/input.txt")).read_text().rstrip()


@pytest.mark.parametrize(
    "command", ["show sdwan bfd sessions", "show sdwan tunnel statistics table"]
)
def test_port_change_is_not_a_new_entry(runtime: Muninn, command: str) -> None:
    """A repeated key must raise even if the endpoint and port change."""
    text = _capture(command, "003")
    other = (
        text.splitlines()[-1]
        .replace("12366", "12346")
        .replace("10.10.0.22", "10.10.0.23")
    )
    with pytest.raises(ParseError, match="Duplicate.*ipsec"):
        runtime.parse("iosxe", command, text + "\n" + other)


def test_viptela_encapsulations(runtime: Muninn) -> None:
    """The shared parser also distinguishes encapsulations after a command echo."""
    command = "show bfd sessions"
    text = _capture(command)
    other = text.splitlines()[-1].replace("ipsec", "gre")
    result = runtime.parse("viptela", command, text + "\n" + other)
    sessions = result["sessions"]["172.16.241.2"]["private1"]["mpls"]
    assert set(sessions) == {"gre", "ipsec"}


@pytest.mark.parametrize(
    ("os", "command", "value"),
    [
        ("iosxe", "show sdwan bfd sessions", "12366"),
        ("viptela", "show bfd sessions", "12346"),
        ("viptela", "show bfd sessions", "30001001"),
        ("iosxe", "show sdwan tunnel statistics table", "1358"),
        ("iosxe", "show sdwan tunnel statistics table", "150.0.5.1"),
        ("iosxe", "show sdwan tunnel statistics table", "20.0.0.20"),
        ("iosxe", "show sdwan tunnel statistics bfd", "299689"),
        ("iosxe", "show sdwan tunnel statistics", "294813"),
    ],
)
def test_unreadable_value(runtime: Muninn, os: str, command: str, value: str) -> None:
    """An invalid identifier or counter must identify the unreadable row."""
    text = _capture(command).replace(value, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse(os, command, text)


@pytest.mark.parametrize(
    ("os", "command"),
    [
        ("iosxe", "show sdwan tunnel statistics"),
        ("iosxe", "show sdwan tunnel statistics bfd"),
        ("iosxe", "show sdwan tunnel statistics table"),
        ("iosxe", "show sdwan bfd sessions"),
        ("viptela", "show bfd sessions"),
    ],
)
def test_unrelated_lines(runtime: Muninn, os: str, command: str) -> None:
    """Unrelated lines anywhere in a report leave every value in its record."""
    text = _capture(command)
    edited = "\nfuture-field 1\n".join(["", *text.splitlines(), ""])
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)


def test_ipv6_multicast_columns(runtime: Muninn) -> None:
    """Distinguish all four counters, which are zero in the captured table."""
    command = "show sdwan tunnel statistics table"
    text = _capture(command, "003").rsplit(None, 4)[0] + " 1 200 3 400"
    result = runtime.parse("iosxe", command, text)
    entry = result["tunnels"]["1.1.1.12"]["default"]["default"]["ipsec"]
    assert (entry["tx_ipv6_mcast_pkts"], entry["tx_ipv6_mcast_octets"]) == (1, 200)
    assert (entry["rx_ipv6_mcast_pkts"], entry["rx_ipv6_mcast_octets"]) == (3, 400)
    with pytest.raises(ParseError, match="ipsec.*unreadable"):
        runtime.parse("iosxe", command, text.removesuffix("400") + "unreadable")


def test_invalid_tunnel_header(runtime: Muninn) -> None:
    """An unreadable second header must not attach its counters to GRE."""
    command = "show sdwan tunnel statistics"
    text = _capture(command, "002").replace("12366 12366", "12366 bad")
    with pytest.raises(ParseError, match="tunnel stats ipsec.*12366 bad"):
        runtime.parse("iosxe", command, text)


@pytest.mark.parametrize(
    ("command", "note"),
    [
        ("show sdwan bfd sessions", "1.1.1.12 2 sessions established on this router"),
        (
            "show sdwan tunnel statistics table",
            "peer 10.10.0.21 10.10.0.22 is reachable through this tunnel",
        ),
    ],
)
def test_address_in_status_line(runtime: Muninn, command: str, note: str) -> None:
    """A status message can contain identifiers from the table."""
    text = _capture(command, "003")
    assert runtime.parse("iosxe", command, text + "\n" + note) == runtime.parse(
        "iosxe", command, text
    )


@pytest.mark.parametrize(
    "command", ["show sdwan bfd sessions", "show sdwan tunnel statistics table"]
)
def test_missing_first_column(runtime: Muninn, command: str) -> None:
    """A row missing its first identifier must not vanish beside a valid row."""
    lines = _capture(command, "003").splitlines()
    lines[-1] = lines[-1].split(maxsplit=1)[1]
    with pytest.raises(ParseError, match="12366"):
        runtime.parse("iosxe", command, "\n".join(lines))


def test_sparse_session(runtime: Muninn) -> None:
    """A blank multiplier leaves the interval and uptime in their own columns."""
    command = "show sdwan bfd sessions"
    text = _capture(command, "003").replace("gre    7", "gre     ")
    result = runtime.parse("iosxe", command, text)
    gre = result["sessions"]["1.1.1.12"]["default"]["default"]["gre"]
    assert "detect_multiplier" not in gre
    assert gre["tx_interval_msec"] == 1000 and gre["uptime"] == "NA"


def test_unreported_uptime(runtime: Muninn) -> None:
    """Keep the transition count after a multiword placeholder."""
    command = "show sdwan bfd sessions"
    text = _capture(command, "003").replace("NA ", "not set ")
    result = runtime.parse("iosxe", command, text)
    gre = result["sessions"]["1.1.1.12"]["default"]["default"]["gre"]
    assert "uptime" not in gre and gre["transitions"] == 1


def test_unlabelled_counters(runtime: Muninn) -> None:
    """Extra values on the earlier layout have no IPv6 multicast heading."""
    command = "show sdwan tunnel statistics table"
    text = _capture(command)
    assert runtime.parse("iosxe", command, text + " 1 2 3 4") == runtime.parse(
        "iosxe", command, text
    )


def test_sparse_ipv6_multicast(runtime: Muninn) -> None:
    """Keep RX packets after a blank TX counter and omit unavailable octets."""
    command = "show sdwan tunnel statistics table"
    text = _capture(command, "003").removesuffix("0      0       0      0")
    result = runtime.parse("iosxe", command, text + "-              3")
    entry = result["tunnels"]["1.1.1.12"]["default"]["default"]["ipsec"]
    assert {k: v for k, v in entry.items() if "ipv6_mcast" in k} == {
        "rx_ipv6_mcast_pkts": 3
    }


def test_sparse_tunnel_boundary(runtime: Muninn) -> None:
    """Extra space in a second header must not merge two partial records."""
    command = "show sdwan tunnel statistics"
    gre, ipsec = _capture(command, "002").split("tunnel stats ipsec")
    text = "\n".join(gre.splitlines()[:2]) + "\ntunnel  stats ipsec"
    text += ipsec.splitlines()[0] + "\n" + ipsec.splitlines()[-1]
    tunnels = runtime.parse("iosxe", command, text)["tunnels"]["10.10.0.21"][
        "10.10.0.22"
    ]
    assert tunnels["gre"]["0"]["0"] == {"system_ip": "1.1.1.12"}
    assert tunnels["ipsec"]["12366"]["12366"] == {"rx_ipv6_mcast_octets": 0}
