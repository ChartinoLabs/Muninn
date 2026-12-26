"""Check IOS-XE platform software variants against modified CLI captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

_PREFIX = "show platform software "
_STEERING = "steering-policy forwarding-manager "
_SWITCH = _STEERING + "switch 1 "
_STEERING_FORMS = (
    "F0 cell-info",
    "F0 policy-summary",
    "F0 policy-aom-info",
    "F0 service-all",
    "R0 permissions ipv4 3053 4003",
    "r0 service-id 3861840337",
)


def _capture(command: str, case: str = "001") -> str:
    name = (_PREFIX + command).replace(" ", "_").replace("/", "_")
    directory = Path(__file__).parent / "iosxe" / name
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize("suffix", _STEERING_FORMS)
def test_steering_variants(runtime: Muninn, suffix: str) -> None:
    """The forms without a switch include both policy summary layouts."""
    command = _SWITCH + suffix
    output = _capture(command)
    plain = _STEERING + suffix.replace("policy-aom-info", "policy-summary")
    expected = runtime.parse("iosxe", _PREFIX + command, output)
    assert runtime.parse("iosxe", _PREFIX + plain, output) == expected


@pytest.mark.parametrize(
    "command",
    [
        "process list RP active name fman",
        "punt-policer",
        "route-map R0 map",
        "nat66 rp active prefix-translation",
        "sdwan multicast remote-nodes vrf 101",
        "sdwan multicast replicators vrf 101",
        "sdwan service-chain database",
        "sdwan service-chain database summary",
        "sdwan service-chain stats detail",
        "status control-processor brief",
        *(_SWITCH + suffix for suffix in _STEERING_FORMS),
        "subslot 0/1 module firmware",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Include the unexpected row in the public parse error."""
    output = _capture(command) + "\nbroken data row"
    with pytest.raises(ParseError, match="broken data row"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_duplicate_family(runtime: Muninn) -> None:
    """A pair can repeat across families, but each family must be unique."""
    command = "sdwan service-chain stats detail"
    output = _capture(command, "002").replace("HA Pair 1: IPv6", "HA Pair 1: IPv4", 1)
    with pytest.raises(ParseError, match="HA Pair 1: IPv4"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_duplicate_sequence(runtime: Muninn) -> None:
    """The platform command must not overwrite an earlier route-map sequence."""
    command = "route-map R0 map"
    output = _capture(command)
    repeated = output.split("\n", 1)[1]
    with pytest.raises(ParseError, match="route-map AAA, permit, sequence 100"):
        runtime.parse("iosxe", _PREFIX + command, output + "\n" + repeated)


def test_down_chain(runtime: Muninn) -> None:
    """A down chain can have no services and an unassigned label."""
    command = "sdwan service-chain database"
    output = _capture(command).split("Services:")[0]
    output = output.replace("Up", "Down").replace("0x80041B", "N/A")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["vrfs"]["101"]["SC1"] == {"state": "Down"}


def test_repeated_process_name(runtime: Muninn) -> None:
    """Keep each PID and omit unavailable counters."""
    command = "process list RP active name fman"
    output = _capture(command).replace("fman_fp_image", "fman_rp").replace("7351", "--")
    processes = runtime.parse("iosxe", _PREFIX + command, output)["processes"][
        "fman_rp"
    ]
    assert set(processes) == {"5935", "20506"}
    assert "user_time" not in processes["5935"]


def test_released_route_map_tolerance(runtime: Muninn) -> None:
    """Keep the released command's treatment of extra lines and repeated entries."""
    output = _capture("route-map R0 map").split("\n", 1)[1]
    expected = runtime.parse("iosxe", "show route-map all", output)
    extended = output.replace("sequence 100", "sequence 100 (active)")
    extended = extended.replace("Match clauses:", "description: test\n  Match clauses:")
    legacy = f"show route-map all\n{output}\n{extended}\nR1#"
    assert runtime.parse("iosxe", "show route-map all", legacy) == expected


def test_platform_route_map_header(runtime: Muninn) -> None:
    """Allow an unfamiliar action while requiring a complete sequence number."""
    command = "route-map R0 map"
    output = _capture(command).replace("permit", "defer")
    entry = runtime.parse("iosxe", _PREFIX + command, output)["route_maps"]["AAA"]
    assert entry["100"]["action"] == "defer"
    with pytest.raises(ParseError, match="100oops"):
        runtime.parse("iosxe", _PREFIX + command, output.replace("100", "100oops"))


def test_signed_priority(runtime: Muninn) -> None:
    """Scheduling priority can be negative."""
    command = "process list RP active name fman"
    output = _capture(command).replace("Priority         : 20", "Priority         : -5")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["processes"]["fman_rp"]["5935"]["priority"] == -5


def test_punt_description_boundary(runtime: Muninn) -> None:
    """A number in the description must not fill a blank rate."""
    command = "punt-policer"
    output = _capture(command).replace(
        "IPv4 Options                  4000", "IPv4 Options 2".ljust(34)
    )
    output = output.replace("Layer2 control and legacy", " " * 25)
    causes = runtime.parse("iosxe", _PREFIX + command, output)["punt_causes"]
    assert causes["2"]["description"] == "IPv4 Options 2"
    assert "config_rate_pps" not in causes["2"]["normal"]
    assert causes["2"]["high"]["config_rate_pps"] == 3000
    assert "description" not in causes["3"]


def test_sparse_transport(runtime: Muninn) -> None:
    """Canonicalize padded interfaces even when address or state is missing."""
    command = "sdwan service-chain database"
    output = _capture(command).replace("GigabitEthernet3", "Gi3   ")
    output = output.replace("192.168.40.42", "", 1).replace("): Down", "):", 1)
    chain = runtime.parse("iosxe", _PREFIX + command, output)["vrfs"]["101"]["SC1"]
    pair = chain["services"]["IDS"]["1"]["ha_pairs"]["1"]
    assert pair["tx"] == {"interface": "GigabitEthernet3"}
    assert pair["rx"]["state"] == "Down"


def test_partial_service(runtime: Muninn) -> None:
    """A service can lack selector and RLOC details."""
    command = _SWITCH + "r0 service-id 3861840337"
    output = _capture(command).split("Service Selector:")[0]
    services = runtime.parse("iosxe", _PREFIX + command, output)["vrfs"]["0"]
    assert services["3861840337"] == {"firewall_mode": "Routed"}


@pytest.mark.parametrize(
    ("command", "name", "width"),
    [
        ("sdwan service-chain database summary", "SC1", 6),
        (_SWITCH + "F0 policy-summary", "Contract1-01", 37),
        (_SWITCH + "F0 policy-aom-info", "contract_4_28eadb333777_v0", 34),
    ],
)
@pytest.mark.parametrize("wrap", [False, True])
def test_long_name(
    runtime: Muninn, command: str, name: str, width: int, wrap: bool
) -> None:
    """Keep the identifier and following column separate at a line or cell boundary."""
    output = _capture(command)
    new_name = name.ljust(width, "X")
    prefix = new_name + ("\n" + " " * width if wrap else "")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    entries = result["vrfs"]["101"] if "vrfs" in result else result["policies"]
    entries[new_name] = entries.pop(name)
    changed = output.replace(name.ljust(width), prefix)
    assert runtime.parse("iosxe", _PREFIX + command, changed) == result


@pytest.mark.parametrize(
    ("command", "line", "value"),
    [
        ("nat66 rp active prefix-translation", 5, "2001:101:0:1::/96"),
        ("punt-policer", 10, "298852"),
        ("sdwan multicast remote-nodes vrf 101", 11, "1/1"),
        ("sdwan multicast replicators vrf 101", 4, "489"),
        ("sdwan service-chain database summary", 4, "1014"),
        ("status control-processor brief", 3, "0.60"),
        ("status control-processor brief", 7, "(18%)"),
        ("status control-processor brief", 12, "0.30"),
        (_SWITCH + "F0 policy-summary", 4, "2"),
        (_SWITCH + "F0 policy-aom-info", 3, "1895"),
        (_SWITCH + "F0 service-all", 5, "255"),
        (_SWITCH + "r0 service-id 3861840337", 8, "4097"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, line: int, value: str) -> None:
    """Compare a blank cell with an explicit placeholder at the same position."""
    output = _capture(command)
    row = output.splitlines()[line - 1]
    start = row.rindex(value)
    blank = row[:start] + " " * len(value) + row[start + len(value) :]
    dash = row[:start] + "-" + row[start + len(value) :]
    expected = runtime.parse("iosxe", _PREFIX + command, output.replace(row, dash))
    assert (
        runtime.parse("iosxe", _PREFIX + command, output.replace(row, blank))
        == expected
    )


def test_invalid_cpu_slot(runtime: Muninn) -> None:
    """An unreadable slot must not own the following CPU rows."""
    command = "status control-processor brief"
    output = _capture(command).replace("RP0    0", "???    0")
    with pytest.raises(ParseError, match=r"\?\?\?    0"):
        runtime.parse("iosxe", _PREFIX + command, output)
