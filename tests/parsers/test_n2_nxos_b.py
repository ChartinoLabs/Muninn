"""Exercise NX-OS variants, malformed rows, and whole empty replies."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, FeatureNotEnabledError, Muninn, ParseError

_FIXTURES = Path(__file__).parent / "nxos"


def _capture(command: str) -> str:
    directory = _FIXTURES / command.replace(" ", "_").replace("/", "_").replace(":", "")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show forwarding ipv4 recursive",
        "show interface counters table",
        "show icam scale multicast-routing",
        "show incompatibility nxos bootflash:/nxos.9.3.7.bin",
        "show macsec mka statistics",
        "show forwarding distribution multicast route",
        "show l2 mroute",
    ],
)
def test_invalid_row(runtime: Muninn, command: str) -> None:
    """An unreadable final row must not disappear."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("nxos", command, _capture(command) + "\nbroken row")


def test_dotted_as(runtime: Muninn) -> None:
    """Keep dotted AS numbers when there is no repair path."""
    command = "show forwarding route 123.1.1.0/24 detail module 8"
    text = _capture(command).split("Repair path")[0]
    routes = runtime.parse("nxos", command, text.replace("65002", "1.101"))["routes"]
    path = routes["123.1.1.0/24"]["next_hops"]["10.4.0.2"]["Ethernet8/4"]
    assert path["orig_as"] == "1.101"
    assert "repair_path" not in path


@pytest.mark.parametrize(
    ("command", "reply", "error"),
    [
        (
            "show incompatibility nxos bootflash:/nxos.9.3.7.bin",
            "Checking incompatible configuration(s):\n"
            "---------------------------------------\n"
            "No incompatible configurations\n\n"
            "Checking dynamic incompatibilities:\n"
            "-----------------------------------\nNo incompatible configurations\n",
            EmptyOutputError,
        ),
        (
            "show ip static-route multicast vrf all",
            'Mstatic-route for VRF "default"(1)\nIPv4 Multicast Static Routes:\n\n'
            'Mstatic-route for VRF "management"(2)\nIPv4 Multicast Static Routes:',
            EmptyOutputError,
        ),
        (
            "show macsec mka statistics",
            "# show macsec mka statistics\n"
            "-----------------------------------\nMacsec is shutdown\n"
            "-----------------------------------\n#",
            FeatureNotEnabledError,
        ),
        (
            "show macsec mka statistics interface Ethernet1/97/2",
            "-----------------------------------\nMacsec is shutdown\n"
            "-----------------------------------\n#",
            FeatureNotEnabledError,
        ),
    ],
)
def test_empty_replies(
    runtime: Muninn, command: str, reply: str, error: type[EmptyOutputError]
) -> None:
    """Only the complete empty or shutdown reply warrants a special error."""
    with pytest.raises(error):
        runtime.parse("nxos", command, reply)
    with pytest.raises(ParseError):
        runtime.parse("nxos", command, reply + "\nbroken row")
    if error is EmptyOutputError:
        with pytest.raises(error):
            runtime.parse("nxos", command, f"sw# {command}\r\n{reply}\r\nsw#")


def test_released_feature_keeps_ignoring_unmatched_lines(runtime: Muninn) -> None:
    """Keep the released show feature behavior for unrelated text."""
    text = _capture("show feature")
    expected = runtime.parse("nxos", "show feature", text)
    assert runtime.parse("nxos", "show feature", text + "\nextra text") == expected


def test_limit_gaps(runtime: Muninn) -> None:
    """Keep the current behavior separate from an unreported action."""
    command = "show mac address-table limit"
    text = _capture(command).replace(
        "Flood         Flooding", "              Flooding", 1
    )
    vlans = runtime.parse("nxos", command, text)["vlans"]
    assert "configured_action" not in vlans["1"]
    assert vlans["1"]["currently"] == "Flooding Unknown SA"


def test_wrapped_rtp_flow(runtime: Muninn) -> None:
    """Read counters below a long VRF name with no loss end."""
    command = "show flow rtp errors active ipv4"
    text = _capture(command).replace("1 minutes", "- minutes").replace("N/A", "")
    text = text.replace("default 12", "long_customer_vrf\n    12")
    result = runtime.parse("nxos", command, text)
    assert "flow_timeout_minutes" not in result
    flows = result["address_families"]["IPV4"]["long_customer_vrf"]["flows"]
    flow = flows["46.1.0.200"]["239.1.2.3"]["18004"]["18016"]
    assert flow["packet_count"] == 12 and "loss_end" not in flow


def test_continuation_path(runtime: Muninn) -> None:
    """Keep VNI data on the correct next hop."""
    command = "show forwarding ipv4 vrf all"
    text = _capture(command).replace(
        "501001", "--\n        10.4.1.3 nve1 vni: 501001", 1
    )
    slot = runtime.parse("nxos", command, text)["slots"]["1"]
    table = slot["vrfs"]["VRF_Flow1_1"]["tables"]["base"]
    hops = table["10.1.1.1/32"]["next_hops"]
    assert "vni" not in hops["10.4.1.2"]
    assert hops["10.4.1.3"]["vni"] == 501001


def test_recursive_next_hop_without_interface(runtime: Muninn) -> None:
    """Keep a second link-local hop with no port."""
    command = "show forwarding ipv4 recursive"
    text = _capture(command).rstrip() + "\n                     fe80::2"
    slot = runtime.parse("nxos", command, text)["slots"]["1"]
    table = slot["vrfs"]["default"]["tables"]["base"]
    assert table["4.4.4.2/32"]["next_hops"]["fe80::2"] == {}


def test_capacity_placeholder(runtime: Muninn) -> None:
    """Keep the reservation even when the size is unavailable."""
    command = "show forwarding route summary"
    text = _capture(command).replace("16k LPM", "N/A LPM")
    table = runtime.parse("nxos", command, text)["modes"]["3"]["tables"]["LPM table"]
    assert "size_k" not in table and "reservation" in table


def test_route_placeholders(runtime: Muninn) -> None:
    """Omit missing path counts, dates, and MAC addresses."""
    command = "show forwarding route 123.1.1.0/24 detail module 8"
    text = _capture(command).replace("paths: 1", "paths: -")
    text = text.replace("Wed Jul 11 19:00:12 2018", "--").replace("0018.bad8.4dfd", "-")
    route = runtime.parse("nxos", command, text)["routes"]["123.1.1.0/24"]
    assert route.keys() == {"next_hops"}
    assert "dmac" not in route["next_hops"]["10.4.0.2"]["Ethernet8/4"]


def test_scale_gaps(runtime: Muninn) -> None:
    """Keep scale values aligned across blank cells and placeholders."""
    command = "show icam scale multicast-routing"
    text = (
        _capture(command).replace("8192", "    ", 1).replace("80 percent", "- percent")
    )
    result = runtime.parse("nxos", command, text.replace("2026-09-10 12:03:32", "N/A"))
    assert result["thresholds"]["Info"] == {"source": "default"}
    route = result["features"]["Multicast Routes"]
    assert "verified_scale" not in route and route["config_scale"] == 8192
    assert "polled_timestamp" not in route


def test_install_column_gaps(runtime: Muninn) -> None:
    """Keep proposed versions and compatibility reasons in their columns."""
    command = "show install all status"
    text = _capture(command).replace("9.3(7)", "      ", 1)
    image = runtime.parse("nxos", command, text)["images"]["1"]["nxos"]
    assert image == {"new_version": "9.3(7)", "upgrade_required": "no"}
    text = (
        _FIXTURES / "show_install_all_status/003_compatibility/input.txt"
    ).read_text()
    result = runtime.parse("nxos", command, text.replace("none", "    "))
    assert result["compatibility"]["1"]["reason"] == "default upgrade is not hitless"


def test_rate_gaps(runtime: Muninn) -> None:
    """Allow full-width descriptions with internal and trailing gaps."""
    command = "show interface counters table"
    text = _capture(command).replace("N/A          ", "production123", 1)
    text = text.replace("0.0       0.0%", "          3.5%", 1).replace(
        "0.0%\n", "\n", 1
    )
    port = runtime.parse("nxos", command, text)["interfaces"]["Ethernet1/1"]
    assert port == {
        "description": "production123",
        "interval": "30/30",
        "rx_percent": 3.5,
        "tx_mbps": 0.0,
    }


def test_brief_wrapped_port(runtime: Muninn) -> None:
    """Keep frame counts aligned after a wrapped interface name."""
    command = "show interface spo512 counters brief"
    text = _capture(command).replace("SPo512", "Ethernet1/1.4094\r\n      ")
    port = runtime.parse("nxos", command, text.replace("3586", "    ", 1))[
        "interfaces"
    ]["Ethernet1/1.4094"]
    counters = port["intervals"]["30"]
    assert (
        "input_total_frames" not in counters and counters["output_total_frames"] == 3586
    )


def test_multicast_missing_index(runtime: Muninn) -> None:
    """Keep the outgoing list when its index is unavailable."""
    command = "show forwarding distribution multicast route"
    text = (
        _capture(command)
        .replace("groups: 11", "groups: --")
        .replace("Index: 18", "Index: --")
    )
    table = runtime.parse("nxos", command, text)["address_families"]["IPv4"]["1"]
    assert "total_groups" not in table
    route = table["routes"]["239.0.2.30/32"]["*"]
    assert "outgoing_interface_list_index" not in route
    assert route["outgoing_interfaces"]["Vlan361"]["flag"] == "VPC"


def test_invalid_install_operation(runtime: Muninn) -> None:
    """Report a malformed line immediately after a step timestamp."""
    command = "show install all status"
    text = _capture(command).replace("Performing runtime checks.", "broken row")
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("nxos", command, text)


def test_isis_vrf(runtime: Muninn) -> None:
    """A single detail VRF has the same LSP keys as the all-VRF capture."""
    command = "show isis hostname detail vrf all"
    text = _capture(command).split("\n\nIS-IS Process:", 2)
    single = "\n\nIS-IS Process:".join(text[:2])
    result = runtime.parse("nxos", command, single)
    named = command.replace("all", "osatm")
    assert runtime.parse("nxos", named, single.replace(command, named)) == result
