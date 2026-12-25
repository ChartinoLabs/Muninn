"""Edge cases from IOS-XE IS-IS and CLNS captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "text"),
    [
        ("show isis node", "LSP index: 1"),
        ("show isis rib", "repair source: R2"),
        ("show isis ipv6 rib", "via FE80"),
        ("show isis database verbose", "Metric: 10"),
        ("show isis lsp-log", "00:25:46"),
        ("show isis adjacency stagger", "Adjacency stagger"),
        ("show isis teapp", "Affinity:"),
        ("show isis teapp policy", "Tunnel70550"),
        ("show clns interface", "Checksums enabled"),
        ("show clns neighbors detail", "R2_xr"),
        ("show clns protocol", "Distance for L2 CLNS routes"),
        ("show clns traffic", "Level-1 CSNPs"),
    ],
)
def test_unreadable_row(command: str, text: str) -> None:
    """Surface unreadable rows even when another entry parses."""
    rows = _capture(command).splitlines()
    rows[next(i for i, row in enumerate(rows) if text in row)] = "bad row"
    with pytest.raises(ParseError, match="bad row"):
        Muninn.parse("iosxe", command, "\n".join(rows))


def test_down_neighbor() -> None:
    """Keep a down neighbor with no timer or detail lines."""
    command = "show clns neighbors detail"
    rows = _capture(command).splitlines()
    end = next(i for i, row in enumerate(rows) if row.startswith("R2_xr"))
    output = "\n".join(rows[: end + 1]).replace("Up     26", "Down   -")
    result = Muninn.parse("iosxe", command, output)
    entry = result["tags"]["test"]["R2_xr"]["interfaces"]["GigabitEthernet2.115"][
        "L1L2"
    ]
    assert entry["state"] == "Down"
    assert "holdtime" not in entry and "uptime" not in entry


def test_duplicate_interface() -> None:
    """Reject a repeated interface without losing parallel adjacencies."""
    command = "show isis adjacency stagger"
    output = _capture(command, "003").replace("Tu34", "Tu32")
    with pytest.raises(ParseError, match="Duplicate.*Tunnel32"):
        Muninn.parse("iosxe", command, output)


def test_header_only() -> None:
    """Match whole empty replies and reject malformed rows after them."""
    neighbors = "show clns neighbors detail"
    ipv6 = "show isis ipv6 rib"
    ipv4 = "show isis rib flex-algo"
    for command, output in (
        (neighbors, _capture(neighbors).split("R2_xr")[0]),
        (ipv6, _capture(ipv6).splitlines()[0]),
        (
            ipv4 + " 128",
            _capture(ipv4).split("Repair path attributes")[0] + "Flex-algo 128",
        ),
    ):
        with pytest.raises(EmptyOutputError):
            Muninn.parse("iosxe", command, output)
        with pytest.raises(EmptyOutputError):
            Muninn.parse("iosxe", command, f"R1>{command}\r\n{output}\r\nR1>")
        with pytest.raises(ParseError, match="bad row"):
            Muninn.parse("iosxe", command, output + "\nbad row")


def test_argument_forms() -> None:
    """Resolve the other filters without taking piped commands."""
    for base, suffix in (
        ("show isis rib", "flex-algo 128"),
        ("show isis rib", "flex-algo 128 40.0.0.2"),
        ("show isis ipv6 rib", "12:12::/64"),
    ):
        output = _capture(base)
        assert Muninn.parse("iosxe", f"{base} {suffix}", output) == Muninn.parse(
            "iosxe", base, output
        )
        with pytest.raises(ParserNotFoundError):
            Muninn.parse("iosxe", f"{base} {suffix} | include via", output)


def test_clns_interface_registration() -> None:
    """Both CLNS interface captures show the unfiltered command."""
    command = "show clns interface"
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command + " GigabitEthernet2", _capture(command))


def test_topology_compatibility() -> None:
    """Both registrations retain the released parser's tolerance of extra rows."""
    command = "show isis topology"
    output = _capture(command + " level-2")
    expected = Muninn.parse("iosxe", command, output)
    repeated = output + "\n" + output + "\nR1#"
    for suffix in ("", " level-2"):
        assert Muninn.parse("iosxe", command + suffix, repeated) == expected


def test_neighbor_columns() -> None:
    """Keep type and state in place across blank SNPA, timer and protocol cells."""
    command = "show clns neighbors detail"
    text = _capture(command).replace(
        "R2_xr           ", "edge-router-long-name\n                "
    )
    text = text.replace("R3_nx           ", "edge-router-0003", 1)
    text = text.replace("fa16.3eff.9418", " " * 14, 1).replace(
        "Up     26        L1L2 M-ISIS", "Dormant          L1L2"
    )
    tag = Muninn.parse("iosxe", command, text)["tags"]["test"]
    assert "edge-router-0003" in tag
    adj = tag["edge-router-long-name"]["interfaces"]["GigabitEthernet2.115"]["L1L2"]
    assert adj["state"] == "Dormant"
    assert not {"snpa", "holdtime", "protocol"} & adj.keys()


def test_stagger_columns() -> None:
    """Keep synchronization fields aligned when the timer or request size is absent."""
    command = "show isis adjacency stagger"
    text = _capture(command, "002").replace(
        "Full    NewCfg  yes  yes   0", "Idle            yes  no"
    )
    text = text.replace("R2              ", "long-router-hostname \\\n                ")
    nbrs = Muninn.parse("iosxe", command, text)["tags"]["1"]["neighbors"]
    assert nbrs["long-router-hostname"]["Ethernet0/0"] == {
        "type": "L1L2",
        "state": "Idle",
        "csnp_received": "yes",
        "initial_flood": "no",
    }
    text = _capture(command, "004").replace("51 sec", "-- sec")
    entry = Muninn.parse("iosxe", command, text)["tags"]["1"]["neighbors"]["Upa"]
    assert "timer_expire_seconds" not in entry["TenGigabitEthernet0/0/5"]


def test_lsp_log_columns() -> None:
    """An interface-shaped trigger is still a trigger in a blank-interface row."""
    command = "show isis lsp-log"
    text = _capture(command).replace("CONFIG", "IPV6").replace("NEWADJ DIS", "")
    levels = Muninn.parse("iosxe", command, text)["tags"]["VRF1"]
    assert levels["1"][0]["triggers"] == ["IPV6", "OTVINFOCHG"]
    assert levels["2"][1]["interface"] == "GigabitEthernet4"
    assert "triggers" not in levels["2"][1]


def test_policy_columns() -> None:
    """Keep each sparse continuation row with the wrapped endpoint."""
    command = "show isis teapp policy"
    text = _capture(command).replace(
        "L1/R5.00           Tunnel70546",
        "L1/long-router-name.00\n                                   Tunnel70546",
    )
    text = text.replace(
        "Tunnel70550                         0", "Tunnel70550                          "
    )
    text = text.replace("0                SS:n 1w2d", "0                     1w2d", 1)
    text = text.replace("SS:n 1w2d", "SS:n", 1)
    entries = Muninn.parse("iosxe", command, text)["tags"]["1"]
    assert entries["5.5.5.5"]["interfaces"]["Tunnel70550"] == {
        "attributes": "SS:n",
        "last_updated": "1w2d",
    }
    assert entries["15.0.0.15"]["interfaces"]["Tunnel69562"] == {
        "metric": 0,
        "last_updated": "1w2d",
    }
    assert entries["16.0.0.16"]["interfaces"]["Tunnel69563"] == {
        "metric": 0,
        "attributes": "SS:n",
    }


def test_policy_metric_mode() -> None:
    """The legend defines None as a metric mode."""
    command = "show isis teapp policy 5.5.5.5"
    text = _capture(command).replace("Flags: 1", "Flags: --")
    entry = Muninn.parse("iosxe", command, text)["tags"]["1"]["5.5.5.5"]["no_interface"]
    assert entry["metric_mode"] == "None" and "flags" not in entry


def test_teapp_empty_sections() -> None:
    """Retain an application even when both interface sections have no rows."""
    command = "show isis teapp"
    text = (
        _capture(command)
        .split("Interface(hdl")[0]
        .replace("Router ID:1.1.1.1", "Router ID:-")
    )
    entry = Muninn.parse("iosxe", command, text + "ISIS TE Attr PM Information:")[
        "tags"
    ]["1"]
    assert entry == {
        "performance": {},
        "topologies": {"0x0": {"SRTE": {"enabled": 1, "interfaces": {}}}},
    }


def test_clns_protocol_columns() -> None:
    """Reject malformed area addresses and omit placeholder protocol names."""
    command = "show clns protocol"
    text = _capture(command).replace("IP - IPv6", "IP - -")
    result = Muninn.parse("iosxe", command, text)
    assert result["tags"]["<Null Tag>"]["interfaces"]["Loopback0"] == ["IP"]
    with pytest.raises(ParseError, match="bad"):
        Muninn.parse("iosxe", command, text.replace("47.0002", "bad"))


def test_database_local_marker() -> None:
    """A long LSP ID can touch the local marker."""
    command = "show isis database verbose"
    text = _capture(command).replace("R1.00-00            *", "long-router-name.00-00*")
    entry = Muninn.parse("iosxe", command, text)["tags"]["1"]["Level-1"][
        "long-router-name.00-00"
    ]
    assert entry["is_local"]


def test_strict_sid_source() -> None:
    """Do not silently discard unexpected text on a strict SID."""
    command = "show isis rib 15.0.0.15"
    text = _capture(command).replace(
        "L:0\n     label:", "L:0, from stray\n     label:", 1
    )
    with pytest.raises(ParseError, match="from stray"):
        Muninn.parse("iosxe", command, text)


@pytest.mark.parametrize(
    ("command", "old", "new", "key"),
    [
        ("show isis node", "metric 0 flag", "metric - flag", "metric"),
        ("show isis node", "IP router ID: 1.1.1.1", "IP router ID: -", "address"),
        ("show isis rib", "metric:25", "metric:N/A", "metric"),
        ("show isis rib", "[115/L1/20]", "[--/L1/20]", "distance"),
        ("show isis ipv6 rib", "metric 20 tag", "metric - tag", "metric"),
        ("show isis ipv6 rib", "tag 0", "tag N/A", "tag"),
        ("show isis lsp-log", "01:13:52        5", "01:13:52        -", "count"),
        ("show isis database verbose", "1130/*", "--/*", "holdtime"),
        ("show isis database verbose", "Metric: 10", "Metric: -", "metric"),
        ("show isis teapp", "Min:30", "Min:N/A", "min"),
        ("show clns interface", "MTU 1497", "MTU --", "mtu"),
        ("show clns protocol", "routes: 110", "routes: -", "distance_l2_clns"),
        ("show clns traffic", "0/200", "N/A/200", "update_process_queue_depth"),
    ],
)
def test_numeric_placeholders(command: str, old: str, new: str, key: str) -> None:
    """Only the missing value disappears, including in compound fields."""
    text = _capture(command)
    original = Muninn.parse("iosxe", command, text)
    result = Muninn.parse("iosxe", command, text.replace(old, new, 1))
    assert _missing_keys(original, result) == [key]


def _missing_keys(before: object, after: object) -> list[str]:
    """Compare the whole result, allowing only omissions."""
    if isinstance(before, dict):
        assert isinstance(after, dict) and after.keys() <= before.keys()
        missing = list(before.keys() - after.keys())
        for name, value in after.items():
            missing.extend(_missing_keys(before[name], value))
        return missing
    if isinstance(before, list):
        assert isinstance(after, list)
        return [
            k for a, b in zip(before, after, strict=True) for k in _missing_keys(a, b)
        ]
    assert before == after
    return []


def test_rib_sid_status() -> None:
    """Separate the binding status from a missing index."""
    command = "show isis rib"
    text = _capture(command, "002").replace(
        "SID index 4 - Bound", "SID index -- - Rejected"
    )
    process = Muninn.parse("iosxe", command, text)["processes"]["1"]
    route = process["topologies"]["0"]["routes"]["4.4.4.4/32"]
    assert "prefix_sid_index" not in route
    assert route["prefix_sid_status"] == "Rejected"


def test_ipv6_repair_id() -> None:
    """Preserve repair nodes even if the forwarding ID is unavailable."""
    command = "show isis ipv6 rib"
    text = _capture(command, "002").replace("SRv6-Fwd-Id 25165856", "SRv6-Fwd-Id -")
    process = Muninn.parse("iosxe", command, text)["processes"]["1"]
    repair = process["routes"]["FCCC:CCC1:AA33::/48"]["paths"][0]["repair_path"]
    assert "srv6_fwd_id" not in repair and "R7" in repair["q_nodes"]
