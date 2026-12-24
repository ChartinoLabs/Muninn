"""SD-WAN record boundaries and collision handling."""

from pathlib import Path

import pytest

from muninn import OS, Muninn, ParseError

_APP = "app-route stats remote-system-ip 23.0.0.23"


def _capture(command: str) -> str:
    directory = "show_sdwan_" + command.replace(" ", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob("001_*/input.txt")
    ).read_text()


def test_tunnel_identifiers(runtime: Muninn) -> None:
    """Keep tunnels that differ only by port or color."""
    header = "app-route statistics "
    block = header + _capture(_APP).split(header, 2)[1]
    filtered = runtime.parse(
        OS.CISCO_IOSXE, "show sdwan app-route stats remote-color biz-internet", block
    )
    assert filtered == runtime.parse(
        OS.CISCO_IOSXE, "show sdwan app-route stats", block
    )
    output = (
        block
        + block.replace("12346 12346", "12346 12366")
        + block.replace("biz-internet", "bronze")
    )
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan app-route stats", output)
    ports = result["tunnels"]["150.0.5.1"]["150.0.3.1"]["ipsec"]["12346"]
    assert set(ports) == {"12346", "12366"}
    assert set(ports["12346"]["paths"]["public-internet"]) == {"biz-internet", "bronze"}
    with pytest.raises(ParseError, match="Duplicate tunnel"):
        runtime.parse(OS.CISCO_IOSXE, "show sdwan app-route stats", block + block)


def test_tloc_peers(runtime: Muninn) -> None:
    """A second received path can inherit the TLOC header."""
    output = _capture("omp tlocs")
    path = output.split("RECEIVED FROM:", 1)[1].split("-----", 1)[0]
    output += "\n" + path.replace("0.0.0.0", "10.220.100.4")
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan omp tlocs", output)
    assert set(
        result["tlocs"]["10.220.100.30"]["default"]["ipsec"]["received_from"]
    ) == {
        "10.220.100.3",
        "10.220.100.4",
    }
    with pytest.raises(ParseError, match="Duplicate TLOC peer"):
        runtime.parse(
            OS.CISCO_IOSXE,
            "show sdwan omp tlocs",
            output.replace("10.220.100.4", "10.220.100.3"),
        )


@pytest.mark.parametrize("command", ["control summary", _APP, "omp tlocs"])
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Identify unexpected data after valid records."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse(
            OS.CISCO_IOSXE, "show sdwan " + command, _capture(command) + "\nbad row"
        )


def test_missing_paths(runtime: Muninn) -> None:
    """Keep header identities when paths or attributes are absent."""
    header = _capture(_APP).splitlines()[1].replace("ipsec", "other")
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan app-route stats", header)
    assert (
        "paths"
        not in result["tunnels"]["150.0.5.1"]["150.0.3.1"]["other"]["12346"]["12346"]
    )
    output = _capture("omp tlocs").split("Attributes:", 1)[0]
    for block in (output, output.split("RECEIVED FROM:", 1)[0]):
        result = runtime.parse(OS.CISCO_IOSXE, "show sdwan omp tlocs", block)
        entry = result["tlocs"]["10.220.100.10"]["default"]["ipsec"]
        if block == output:
            assert "attributes" not in entry["received_from"]["0.0.0.0"]
        else:
            assert "received_from" not in entry


def test_wrapped_lists(runtime: Muninn) -> None:
    """Preserve wrapped groups, status codes and SLA indices."""
    output = (
        _capture("omp tlocs")
        .replace("C,Red,R", "Not Running,\n Red,R")
        .replace("[ 0 ]", "[ 0\n 42 ]")
    )
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan omp tlocs", output)
    path = result["tlocs"]["10.220.100.10"]["default"]["ipsec"]["received_from"][
        "0.0.0.0"
    ]
    assert path["status"] == ["Not Running", "Red", "R"]
    assert path["attributes"]["groups"] == [0, 42]
    output = _capture(_APP).split("interval 0", 1)[0].replace("0,1", "0,\n 1")
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan " + _APP, output)
    paths = result["tunnels"]["150.0.5.1"]["150.0.3.1"]["ipsec"]["12346"]["12346"][
        "paths"
    ]
    stats = paths["public-internet"]["biz-internet"]
    assert stats["sla_class_index"] == [0, 1]
    assert "intervals" not in stats


def test_control_summary_table(runtime: Muninn) -> None:
    """Read every instance of the table layout and reject other rows."""
    command = "show sdwan control summary"
    output = (
        Path(__file__).parent
        / "iosxe/show_sdwan_control_summary/002_lab_edge1_table/input.txt"
    ).read_text()
    result = runtime.parse(OS.CISCO_IOSXE, command, output + "\n1  2  1  2  3")
    assert result["control_summary"] == {
        "0": {"vbond_counts": 1, "vmanage_counts": 0, "vsmart_counts": 1},
        "1": {
            "vbond_counts": 2,
            "vmanage_counts": 1,
            "vsmart_counts": 2,
            "valid_controller_counts": 3,
        },
    }
    for row, message in (("bad row", "bad row"), ("0  1  0  1  -", "Duplicate")):
        with pytest.raises(ParseError, match=message):
            runtime.parse(OS.CISCO_IOSXE, command, output + "\n" + row)
