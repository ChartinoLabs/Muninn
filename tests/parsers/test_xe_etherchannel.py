"""Edge cases derived from IOS-XE EtherChannel and discovery captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "value"),
    [
        (
            "show etherchannel 1 detail",
            "show_etherchannel_1_detail/001_bundled",
            "Tw1/0/14      SA",
        ),
        ("show lacp neighbor detail", "show_lacp_neighbor_detail/001_partners", "100 "),
        ("show pagp counters", "show_pagp_counters/001_two_groups", "60 "),
        ("show udld Gi1/0/7", "show_udld_Gi1_0_7/002_neighbor", "42600"),
        ("show lldp errors", "show_lldp_errors/001_errors", "30"),
        (
            "show etherchannel swport load-balance",
            "show_etherchannel_swport_load-balance/001_source_mac",
            "IPv6:",
        ),
    ],
)
def test_unreadable_row(command: str, case: str, value: str) -> None:
    """An unreadable row must be reported even when other rows are valid."""
    text = _capture(case).replace(value, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn().parse("iosxe", command, text)


def test_duplicate_port() -> None:
    """A repeated port must not replace its earlier counters."""
    text = _capture("show_pagp_counters/001_two_groups").replace("Gi0/2", "Gi0/1")
    with pytest.raises(ParseError, match="Gi0/1"):
        Muninn().parse("iosxe", "show pagp counters", text)


def test_down_member() -> None:
    """Keep unfamiliar states and omit placeholders on a down member."""
    text = _capture("show_interface_Gi2_0_13_etherchannel/002_down")
    text = text.replace("down ", "suspended ").replace("32768", "N/A")
    result = Muninn().parse("iosxe", "show interface Gi2/0/13 etherchannel", text)
    local = result["local"]["GigabitEthernet2/0/13"]
    assert local["state"] == "suspended"
    assert "priority" not in local
    assert "port_channel" not in result
    assert "partner" not in result


def test_partner_age_and_missing_id() -> None:
    """A textual age and an unset ID leave later columns aligned."""
    text = _capture("show_pagp_neighbor/001_partners")
    text = text.replace("ecbd.1dff.5f89", "not set", 1).replace("22s", "never")
    result = Muninn().parse("iosxe", "show pagp neighbor", text)
    partner = result["channel_groups"]["14"]["GigabitEthernet1/0/7"]
    assert partner["age_seconds"] == "never"
    assert "device_id" not in partner
    assert partner["flags"] == "SC"


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show udld", "show_udld/011_iol_final"),
        ("show etherchannel load-balance", "show_etherchannel_load-balance/001_basic"),
    ],
)
def test_released_commands(command: str, case: str) -> None:
    """Preserve released results and tolerance of unrecognized lines."""
    text = _capture(case)
    parser = Muninn()
    expected = parser.parse("iosxe", command, text)
    assert parser.parse("iosxe", command, text + "\nUnrecognized: value") == expected
    if command == "show udld":
        assert "neighbors" not in expected["interfaces"]["Ethernet0/1"]


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show etherchannel protocol", "show_etherchannel_protocol/002_mixed"),
        ("show cdp traffic", "show_cdp_traffic/001_versions"),
        ("show lldp traffic", "show_lldp_traffic/001_traffic"),
        ("show udld Gi1/0/7", "show_udld_Gi1_0_7/002_neighbor"),
    ],
)
def test_prompts(command: str, case: str) -> None:
    """Surrounding CLI text and CRLF do not change the result."""
    text = _capture(case)
    wrapped = f"sw1# {command}\n{text}\nsw1#".replace("\n", "\r\n")
    parser = Muninn()
    assert parser.parse("iosxe", command, wrapped) == parser.parse(
        "iosxe", command, text
    )


@pytest.mark.parametrize("separator", ["", "\n     "])
def test_full_or_wrapped_names(separator: str) -> None:
    """Read adjacent and wrapped interface and partner names."""
    text = _capture("show_lacp_internal/001_two_groups")
    text = text.replace("Gi2       SA", f"Gi1/0/1234{separator}SA")
    groups = Muninn().parse("iosxe", "show lacp internal", text)["channel_groups"]
    assert groups["1"]["GigabitEthernet1/0/1234"]["flags"] == "SA"
    text = _capture("show_pagp_neighbor/001_partners")
    name = "distribution-switch01"
    text = text.replace("R4                   ", name + separator, 1)
    groups = Muninn().parse("iosxe", "show pagp neighbor", text)["channel_groups"]
    port = groups["14"]["GigabitEthernet1/0/7"]
    assert port["name"] == name
    assert port["device_id"] == "ecbd.1dff.5f89"


def test_sparse_tables() -> None:
    """Missing middle and final cells leave later fields in their own columns."""
    text = _capture("show_pagp_internal/001_two_groups")
    text = text.replace("128", "   ").replace("Any      11", "Any")
    groups = Muninn().parse("iosxe", "show pagp internal", text)["channel_groups"]
    port = groups["2"]["GigabitEthernet1/0"]
    assert port["flags"] == "S C" and port["timers"] == "H"
    assert port["learning_method"] == "Any"
    assert "priority" not in port and "group_ifindex" not in port
    text = _capture("show_pagp_counters/001_two_groups")
    text = text.replace("52       0       0       0", "         7       2")
    groups = Muninn().parse("iosxe", "show pagp counters", text)["channel_groups"]
    assert groups["1"]["GigabitEthernet0/1"] == {
        "information_sent": 60,
        "flush_sent": 7,
        "flush_received": 2,
    }


def test_sparse_detail() -> None:
    """Read partial numeric fields and retain the matching port load and state."""
    text = _capture("show_etherchannel_1_detail/001_bundled")
    text = text.replace("Ports: 2", "Ports: not set").replace("18s", "-s")
    text = text.replace("  0     00", "        00").replace(
        "Active             0", "Idle"
    )
    result = Muninn().parse("iosxe", "show etherchannel 1 detail", text)
    name = "TwoGigabitEthernet1/0/14"
    assert "num_ports" not in result and result["max_ports"] == 16
    assert "age_seconds" not in result["ports"][name]["partner"][name]
    assert result["port_channels"]["Port-channel1"]["ports"][name] == {
        "load": "00",
        "ec_state": "Idle",
    }


def test_partial_lacp_neighbor() -> None:
    """A missing load percentage, priority, or flag leaves the other fields intact."""
    text = _capture("show_lacp_neighbor_detail/001_partners")
    text = (
        text.replace("5%/1%", "-%/1%")
        .replace("100 ", "    ")
        .replace("18s        FA", "18s")
    )
    result = Muninn().parse("iosxe", "show lacp neighbor detail", text)
    assert "five_seconds_percent" not in result["load"]
    assert result["load"]["five_seconds_interrupt_percent"] == 1
    port = result["channel_groups"]["1"]["GigabitEthernet0/0/1"]
    assert port["oper_key"] == "0x1" and port["age_seconds"] == 18
    assert "priority" not in port and "flags" not in port


def test_partial_aggregate() -> None:
    """An aggregate may lack the configured list or individual quantities."""
    text = _capture("show_interface_Po1_etherchannel/001_buckets")
    text = text.replace("contains 4", "contains -").replace("index: 0", "index: N/A")
    text = text.replace("Bucket 3\n", "Bucket -\n")
    result = Muninn().parse("iosxe", "show interface Po1 etherchannel", text)
    name = "TenGigabitEthernet0/0/0"
    assert "num_configured_interfaces" not in result
    assert "index" not in result["configured_interfaces"][name]
    assert result["buckets"][name] == [0, 1, 2]
    partial = text[text.index("Active Member") :]
    result = Muninn().parse("iosxe", "show interface Po1 etherchannel", partial)
    assert result["active_members"][name]["lacp_mode"] == "Active"


def test_placeholder_units_and_addresses() -> None:
    """Omit missing values while keeping the entry they belong to."""
    text = _capture("show_udld_Gi1_0_7/002_neighbor").replace("42600", "-")
    result = Muninn().parse("iosxe", "show udld Gi1/0/7", text)
    peer = result["interfaces"]["GigabitEthernet1/0/7"]["neighbors"]["1"]
    assert "expiration_time_ms" not in peer
    text = _capture("show_etherchannel_swport_load-balance/001_source_mac")
    text = text.replace("src-mac", "-").replace("IPv6: Source MAC address", "IPv6:")
    result = Muninn().parse("iosxe", "show etherchannel swport load-balance", text)
    assert "method" not in result and result["per_protocol"]["IPv6"] == {}


@pytest.mark.parametrize(
    ("command", "case", "old", "new"),
    [
        (
            "show pagp counters",
            "show_pagp_counters/001_two_groups",
            "Channel group: 2",
            "",
        ),
        (
            "show lacp internal",
            "show_lacp_internal/001_two_groups",
            "Gi2",
            "Flags: S - invalid\nGi2",
        ),
        (
            "show lacp internal",
            "show_lacp_internal/001_two_groups",
            "Gi2",
            "Gi7 nonsense\nGi2",
        ),
        (
            "show lacp neighbor detail",
            "show_lacp_neighbor_detail/001_partners",
            "00127,6487.88ff.68ef",
            "invalid",
        ),
        (
            "show etherchannel 1 detail",
            "show_etherchannel_1_detail/001_bundled",
            "Minimum Links: 0",
            "Minimum Links: -\nMinimum Links: 1",
        ),
        (
            "show udld Gi1/0/7",
            "show_udld_Gi1_0_7/002_neighbor",
            "interval: Unknown",
            "interval: Unknown\nNeighbor fast-hello interval: 1 ms",
        ),
        (
            "show interface Po1 etherchannel",
            "show_interface_Po1_etherchannel/001_buckets",
            "LACP Mode: Active",
            "LACP Mode: -\nLACP Mode: Active",
        ),
        (
            "show lacp neighbor detail",
            "show_lacp_neighbor_detail/001_partners",
            "100                  0x1             0x3F",
            "-  -  -\nPort Priority        Oper Key        Port State\n100 0x1 0x3F",
        ),
    ],
)
def test_invalid_sections(command: str, case: str, old: str, new: str) -> None:
    """Reject orphan rows, malformed fields, and duplicates after placeholders."""
    with pytest.raises(ParseError):
        Muninn().parse("iosxe", command, _capture(case).replace(old, new, 1))


def test_extra_method_row() -> None:
    """Report the unexpected row even when it precedes the method."""
    text = _capture("show_etherchannel_swport_load-balance/001_source_mac")
    text = text.replace("src-mac", "bad row\nsrc-mac")
    with pytest.raises(ParseError, match="bad row"):
        Muninn().parse("iosxe", "show etherchannel swport load-balance", text)
