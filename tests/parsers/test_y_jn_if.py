"""Edge cases for Junos interface tables using edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "juniper_junos"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


def test_down_and_missing_description(runtime: Muninn) -> None:
    """Preserve link states and omit the unreported description."""
    output = _capture("show_interfaces_descriptions").replace(
        "up    up   none/100G/in/hktGCS002_ge-0/0/0", "up    down   --"
    )
    result = runtime.parse("junos", "show interfaces descriptions", output)
    assert result["interfaces"]["ge-0/0/0"] == {
        "admin_status": "up",
        "link_status": "down",
    }


def test_partial_interface_and_prompts(runtime: Muninn) -> None:
    """An incomplete interface has no inferred counters or logical units."""
    output = _capture("show_interfaces_statistics").split(
        "        Interface index:", 1
    )[0]
    output = output.replace("link is Up", "link is Testing")
    result = runtime.parse(
        "junos",
        "show interfaces statistics",
        "{master}\n" + output + "\n{primary:node0}",
    )
    assert result["interfaces"]["ge-0/0/0"] == {
        "admin_status": "Enabled",
        "link_status": "Testing",
    }


@pytest.mark.parametrize(
    ("directory", "command", "before", "after"),
    [
        ("show_interfaces_terse", "show interfaces terse", "ge-0/0/2", "ge-0/0/1"),
        (
            "show_interfaces_extensive",
            "show interfaces extensive",
            "1900",
            "unreadable",
        ),
        (
            "show_interfaces_diagnostics_optics",
            "show interfaces diagnostics optics",
            "Lane 1",
            "Lane 0",
        ),
        (
            "show_interfaces_queue_ge-0_0_2",
            "show interfaces queue ge-0/0/2",
            "Medium-low",
            "Low",
        ),
    ],
)
def test_invalid_row(
    runtime: Muninn, directory: str, command: str, before: str, after: str
) -> None:
    """Report the offending line for bad counters or duplicate keys."""
    output = _capture(directory)
    row = next(line for line in output.splitlines() if before in line)
    with pytest.raises(ParseError) as exc:
        runtime.parse("junos", command, output.replace(before, after, 1))
    assert row.replace(before, after, 1).strip() in str(exc.value)


@pytest.mark.parametrize("empty", ["N/A", "   "])
def test_absent_lacp_counter(runtime: Muninn, empty: str) -> None:
    """A placeholder in one column leaves the adjacent counters intact."""
    output = _capture("show_lacp_statistics_interfaces_ae0").replace("286", empty)
    output = output.replace("ge-0/0/7", "ge-0/0/7.123456789\n                ")
    result = runtime.parse("junos", "show lacp statistics interfaces ae0", output)
    assert (
        result["aggregated_interfaces"]["ae0"]["ge-0/0/7.123456789"]["lacp_tx"] == 124
    )
    assert result["aggregated_interfaces"]["ae0"]["ge-0/0/6"] == {
        "lacp_tx": 291,
        "unknown_rx": 0,
        "illegal_rx": 0,
    }


def test_lacp_alias_compatibility(runtime: Muninn) -> None:
    """The released parser tolerates banners, extra lines, and repeated roles."""
    raw = _capture("show_lacp_interfaces_ae4")
    expected = runtime.parse("junos", "show lacp interfaces", raw)
    actor = next(line for line in raw.splitlines() if "Actor" in line)
    edited = "banner\n" + raw.replace(actor, actor + "\nextra\n" + actor)
    for command in ("show lacp interfaces", "show lacp interfaces ae4"):
        assert runtime.parse("junos", command, edited) == expected


def test_blank_states_and_wrapping(runtime: Muninn) -> None:
    """A blank link column must not absorb the start of a description."""
    raw = _capture("show_interfaces_descriptions").replace("up    up", "up      ", 1)
    raw = raw.replace("ge-0/0/1        ", "ge-0/0/1.123456789\n" + " " * 24)
    ports = runtime.parse("junos", "show interfaces descriptions", raw)["interfaces"]
    assert ports["ge-0/0/0"] == {
        "admin_status": "up",
        "description": "none/100G/in/hktGCS002_ge-0/0/0",
    }
    assert ports["ge-0/0/1.123456789"]["description"].startswith("YW7079")


def test_terse_continuations(runtime: Muninn) -> None:
    """Wider state words on a unit do not move its continuation columns."""
    raw = _capture("show_interfaces_terse").replace("up    up", "up    idle")
    ports = runtime.parse("junos", "show interfaces terse", raw)["interfaces"]
    addresses = ports["lo0.0"]["protocols"]["inet"]["addresses"]
    assert addresses["10.11.11.11"]["remote_address"] == "0/0"
    with pytest.raises(ParseError, match="Missing protocol"):
        runtime.parse("junos", "show interfaces terse", raw.replace("inet ", "-- ", 1))
    with pytest.raises(ParseError, match="Missing local"):
        runtime.parse("junos", "show interfaces terse", raw.replace("10.1.1.1 ", "-- "))
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(
            "junos", "show interfaces terse", raw + "\n             broken row"
        )


def test_output_only_policer(runtime: Muninn) -> None:
    """Distinguish a blank input column from a blank output column."""
    name = "GE_1M-ge-0/0/2.0-log_int-i"
    raw = _capture("show_interfaces_policers_ge-0_0_2").replace(
        name, " " * len(name), 1
    )
    raw = raw.replace("__default_arp_policer__", "")
    data = runtime.parse("junos", "show interfaces policers ge-0/0/2", raw)
    protocols = data["interfaces"]["ge-0/0/2.0"]["protocols"]
    assert protocols["inet"] == {"output_policer": name[:-1] + "o"}
    assert protocols["multiservice"] == {}


def test_monitor_prompt_and_wrap(runtime: Muninn) -> None:
    """Missing elapsed time and terminal prompts do not hide packet counts."""
    raw = _capture("monitor_interface_traffic").replace("Seconds: 44", "Seconds: --")
    raw = raw.replace("5641273", " " * 7)
    raw = raw.replace("lc-0/0/0", "lc-0/0/0.1234567\n                 ")
    raw = (
        "{master}\nuser@router> monitor interface traffic\n"
        + raw
        + "\n{primary:node0}\nuser@router>"
    )
    data = runtime.parse(
        "junos", "monitor interface traffic", raw.replace("\n", "\r\n")
    )
    assert "seconds" not in data
    port = data["interfaces"]["ge-0/0/0"]
    assert "input_packets" not in port and port["output_packets"] == 3945678
    assert data["interfaces"]["lc-0/0/0.1234567"]["output_packets"] == 0


def test_classifier_columns(runtime: Muninn) -> None:
    """Indexes may be placeholders and an empty type must not consume the index."""
    raw = _capture("show_class-of-service_interface_ge-0_0_2")
    raw = raw.replace("Index: 150", "Index: --").replace("Index: 335", "Index: -")
    raw = raw.replace("dscp-ipv6  ", "           ")
    raw = raw.replace(
        "ipprec-compatibility   ip",
        "ipprec-compatibility-long\n" + " " * 55 + "ip",
    ).replace("13", "N/A")
    data = runtime.parse("junos", "show class-of-service interface ge-0/0/2", raw)
    port = data["interfaces"]["ge-0/0/2"]
    unit = port["logical_interfaces"]["ge-0/0/2.0"]
    assert "interface_index" not in port and "index" not in unit
    assert unit["objects"]["dscp-ipv6-compatibility"] == {
        "object": "Classifier",
        "index": 9,
    }
    assert "index" not in unit["objects"]["ipprec-compatibility-long"]
    with pytest.raises(ParseError, match="broken object row"):
        runtime.parse(
            "junos",
            "show class-of-service interface ge-0/0/2",
            raw + "\nbroken object row",
        )


def test_extensive_columns(runtime: Muninn) -> None:
    """Sparse directional counts and queue settings keep their printed meaning."""
    raw = _capture("show_interfaces_extensive").replace("2230", "    ")
    raw = raw.replace("950000000", " " * 9)
    raw = raw.replace("low    none", "       strict", 1).replace("low    none", "low")
    raw = raw.replace("half-life: 0", "half-life: --").replace("Incomplete", "N/A")
    data = runtime.parse("junos", "show interfaces extensive ge-0/0/0", raw)
    port = data["interfaces"]["ge-0/0/0"]
    assert port["mac_statistics"]["Total octets"] == {"transmit": 404}
    queues = port["cos_information"]["transmit_queues"]
    assert "bandwidth_bps" not in queues["0"] and queues["0"]["buffer_percent"] == 95
    assert queues["0"]["limit"] == "strict" and "priority" not in queues["0"]
    assert queues["3"]["priority"] == "low" and "limit" not in queues["3"]
    assert "half_life_seconds" not in port["damping"]
    assert "negotiation_status" not in port["autonegotiation"]


def test_bundle_placeholders_and_generations(runtime: Muninn) -> None:
    """Keep repeated generations in CLI order and omit absent identifiers."""
    raw = _capture("show_interfaces_ae0_extensive").replace("Index 332", "Index -")
    raw = raw.replace("127  2c", "N/A  2c").replace(
        "Generation: 8338", "Generation: --"
    )
    raw = raw.replace("Aggregate member links: 2", "Aggregate member links: --")
    data = runtime.parse("junos", "show interfaces ae0 extensive", raw)
    unit = data["interfaces"]["ae0"]["logical_interfaces"]["ae0.0"]
    assert "index" not in unit and "aggregate_member_links" not in unit
    assert "system_priority" not in unit["links"]["ge-0/0/6.0"]["actor"]
    protocols = unit["protocols"]
    assert protocols["multiservice"]["generations"] == [8340, 4863]
    assert protocols["inet6"]["generations"] == [4862]
    assert "generation" not in protocols["inet6"]["addresses"]["2001:10::1"]


def test_queue_without_rate(runtime: Muninn) -> None:
    """A missing rate does not remove the packet count."""
    raw = _capture("show_interfaces_queue_ge-0_0_2").replace("Bronze-FC", "--")
    raw = raw.replace("1470816406                     0 pps", "1470816406", 1)
    data = runtime.parse("junos", "show interfaces queue ge-0/0/2", raw)
    queue = data["interfaces"]["ge-0/0/2"]["queues"]["0"]
    assert "forwarding_classes" not in queue
    assert (
        queue["queued"]["packets"] == 1470816406 and "rate_pps" not in queue["queued"]
    )


def test_logical_description_and_services(runtime: Muninn) -> None:
    """A trailing comma cannot swallow flags and services cannot absorb stray rows."""
    raw = _capture("show_interfaces_statistics").replace(
        "Flags: SNMP-Traps", "Description: uplink,\n            Flags: SNMP-Traps", 1
    )
    data = runtime.parse("junos", "show interfaces statistics", raw)
    unit = data["interfaces"]["ge-0/0/0"]["logical_interfaces"]["ge-0/0/0.0"]
    assert unit["description"] == "uplink," and unit["encapsulation"] == "ENET2"
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(
            "junos",
            "show interfaces statistics",
            raw.replace("ssh telnet", "ssh telnet\nbroken row"),
        )


def test_invalid_optics_placeholder(runtime: Muninn) -> None:
    """Validate measurement labels even when the reading is absent."""
    raw = _capture("show_interfaces_diagnostics_optics")
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(
            "junos", "show interfaces diagnostics optics", raw + "\nbroken row: --"
        )
