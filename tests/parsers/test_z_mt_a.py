"""RouterOS row handling and command variants."""

from pathlib import Path

import pytest

from muninn import CommandRejectedError, Muninn, ParseError

_FIXTURES = Path(__file__).parent / "mikrotik_routeros"


def _capture(case: str) -> str:
    return (_FIXTURES / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("interface ethernet print", "interface_ethernet_print/001_ports"),
        ("interface print detail", "interface_print_detail/001_vrfs"),
        ("system clock print", "system_clock_print/001_timezone"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, case: str) -> None:
    """Fail with the unreadable line even after successful rows."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("routeros", command, _capture(case) + "\n9 broken row")


def test_duplicate_interface(runtime: Muninn) -> None:
    """Different positions cannot disambiguate two identical names."""
    text = _capture("interface_ethernet_print/001_ports")
    with pytest.raises(ParseError, match="Duplicate.*ether1"):
        runtime.parse(
            "mikrotik", "interface ethernet print", text.replace("ether2", "ether1")
        )


def test_quoted_name(runtime: Muninn) -> None:
    """A quoted name can include spaces and what looks like an assignment."""
    text = _capture("interface_print_detail/001_vrfs")
    text = text.replace('name="ether1"', 'name="Gi0/1 type=uplink"', 1)
    result = runtime.parse("routeros", "interface print detail without-paging", text)
    assert result["interfaces"]["Gi0/1 type=uplink"]["type"] == "ether"


def test_monitor_state(runtime: Muninn) -> None:
    """Preserve unfamiliar link states and leave absent rates out."""
    text = _capture("interface_ethernet_monitor_ether30_once/001_no_link")
    text = text.replace("no-link", "waiting").replace("ether30", "Lo0")
    result = runtime.parse("routeros", "interface ethernet monitor Lo0 once", text)
    port = result["interfaces"]["Lo0"]
    assert port["status"] == "waiting"
    assert "rate" not in port


@pytest.mark.parametrize(
    "reply",
    [
        "bad command name poe (line 1 column 21)",
        "bad command name po (line 1 column 7)",
    ],
)
def test_poe_rejected(runtime: Muninn, reply: str) -> None:
    """Both captured command rejections are distinct from empty tables."""
    with pytest.raises(CommandRejectedError):
        runtime.parse(
            "mikrotik", "interface ethernet poe print", reply + "\r\n[admin@mt] >"
        )


def test_terminal_boundaries(runtime: Muninn) -> None:
    """Ignore only the command echo and trailing prompt, including CRLF."""
    text = _capture("interface_ethernet_print/001_ports")
    cmd = "interface ethernet print"
    prompt = "[admin@MikroTik] >"
    terminal = f"{prompt} /{cmd}\n{text}{prompt}".replace("\n", "\r\n")
    assert runtime.parse("routeros", cmd, terminal) == runtime.parse(
        "routeros", cmd, text
    )
    with pytest.raises(ParseError, match="MikroTik"):
        runtime.parse("routeros", cmd, text.replace(" 1 R", f"{prompt}\n 1 R"))


@pytest.mark.parametrize("separator", ["", "\n              "])
def test_full_width_name(runtime: Muninn, separator: str) -> None:
    """Keep the first MTU digit separate even for a full or wrapped name."""
    text = _capture("interface_ethernet_print/001_ports")
    name = "trunk-A1" + ("-uplink" if separator else "")
    text = text.replace("ether1  ", name + separator).replace("switch1", "", 1)
    port = runtime.parse("routeros", "interface ethernet print", text)["interfaces"][
        name
    ]
    assert port["mtu"] == 1500 and "switch" not in port


def test_filled_middle_column(runtime: Muninn) -> None:
    """A full account name must not become part of the address."""
    text = _capture("user_active_print/001_sessions").replace(
        "user1      ", "user1234567"
    )
    session = runtime.parse("routeros", "user active print", text)["sessions"][0]
    assert session["name"] == "user1234567" and session["address"] == "1.2.3.4"


def test_wrapped_detail(runtime: Muninn) -> None:
    """Reassemble a quoted name and indented properties, including missing counts."""
    text = _capture("interface_print_detail/001_vrfs")
    text = text.replace('name="ether1"', 'name="WAN\n        uplink"', 1)
    text = text.replace(' ifname="eth0"', '\n        ifname="eth0"').replace(
        "link-downs=166", "link-downs=--"
    )
    port = runtime.parse("routeros", "interface print detail", text)["interfaces"][
        "WAN uplink"
    ]
    assert port["ifname"] == "eth0" and "link_downs" not in port


def test_number_in_comment_block(runtime: Muninn) -> None:
    """Do not swallow an invalid numbered row as a comment continuation."""
    text = _capture("interface_bonding_print_detail/002_multiline")
    with pytest.raises(ParseError, match="9 broken row"):
        runtime.parse(
            "routeros",
            "interface bonding print detail",
            text.replace("and other things", " 9 broken row"),
        )


def test_quoted_members(runtime: Muninn) -> None:
    """Each member can have its own quotes and embedded spaces."""
    text = _capture("interface_bonding_print_detail/001_basic")
    text = text.replace("sfp-sfpplus7,sfp-sfpplus8", '"WAN A","WAN B"')
    bond = runtime.parse("routeros", "interface bonding print detail", text)
    assert bond["interfaces"]["bond1"]["slaves"] == ["WAN A", "WAN B"]


def test_literal_text(runtime: Muninn) -> None:
    """A user name or log message can equal a placeholder."""
    text = _capture("interface_ethernet_monitor_ether30_once/001_no_link")
    text = text.replace("ether30", "none").replace("no-link", "unknown")
    result = runtime.parse("routeros", "interface ethernet monitor none once", text)
    assert result["interfaces"]["none"]["status"] == "unknown"
    log = _capture("log_print_detail_without-paging/001_events")
    result = runtime.parse(
        "routeros", "log print detail", log.replace("lte1 link up", "-")
    )
    assert result["entries"][-2]["message"] == "-"


def test_unavailable_measurements(runtime: Muninn) -> None:
    """Omit unavailable parts of a measurement and keep adjacent values."""
    text = _capture("tool_speed-test_192.168.88.1/001_throughput")
    text = text.replace("52.4ms", "-").replace("0% (0/200)", "-- (-/200)")
    text = text.replace("remote-cpu-load:25%", "remote-cpu-load:--")
    result = runtime.parse("routeros", "tool speed-test 192.168.88.1", text)
    assert result["ping"] == {"avg": "86.1ms", "max": "246ms"}
    assert result["loss"] == {"sent": 200}
    assert result["tcp_upload"] == {"rate": "920Mbps", "local_cpu_load": "30%"}


def test_profile_wrap(runtime: Muninn) -> None:
    """Keep task names intact and leave unavailable usage out."""
    text = _capture("tool_profile/001_tasks")
    name = "a" * 26
    text = text.replace("spi", name + "\n   ").replace("1%", "--")
    assert runtime.parse("routeros", "tool profile", text)["tasks"][name] == {}


def test_no_board(runtime: Muninn) -> None:
    """A negative routerboard answer has no firmware block."""
    text = _capture("system_routerboard_print/001_revision").splitlines()[0]
    result = runtime.parse(
        "routeros", "system routerboard print", text.replace("yes", "no")
    )
    assert result == {"routerboard": False}


def test_wide_numbers(runtime: Muninn) -> None:
    """Right-aligned numbers can extend to the left of their headings."""
    text = _capture("interface_ethernet_print/001_ports").replace(" 1500", "10218", 1)
    ports = runtime.parse("routeros", "interface ethernet print", text)["interfaces"]
    assert ports["ether1"]["mtu"] == 10218
    profile = _capture("tool_profile/001_tasks").replace("    1%", "100.0%")
    tasks = runtime.parse("routeros", "tool profile", profile)["tasks"]
    assert tasks["spi"] == {"usage": "100.0%"}


@pytest.mark.parametrize(
    "row",
    [" 9    this is a garbage garbage garbage garbage", "              1500 stray"],
)
def test_invalid_table_data(runtime: Muninn, row: str) -> None:
    """Do not accept a bad MAC or a continuation of a complete row."""
    text = _capture("interface_ethernet_print/001_ports")
    with pytest.raises(ParseError, match=row.strip()):
        runtime.parse("routeros", "interface ethernet print", text + row)


def test_terse_name_across_lines(runtime: Muninn) -> None:
    """Keep the complete name when a terse row wraps before the next field."""
    text = _capture("interface_print_terse_without-paging/002_indices")
    text = text.replace("name=ether1 ", "name=ether1\n     uplink ", 1)
    result = runtime.parse("routeros", "interface print terse", text)
    assert result["interfaces"]["ether1 uplink"]["default_name"] == "ether1"


def test_loss_and_rate(runtime: Muninn) -> None:
    """Keep the available count and reject a load printed in the rate slot."""
    text = _capture("tool_speed-test_192.168.88.1/001_throughput")
    text = text.replace("0/200", "0/N/A")
    result = runtime.parse("routeros", "tool speed-test 192.168.88.1", text)
    assert result["loss"] == {"percent": "0%", "lost": 0}
    with pytest.raises(ParseError, match="local-cpu-load"):
        runtime.parse(
            "routeros", "tool speed-test 192.168.88.1", text.replace("921Mbps ", "")
        )


@pytest.mark.parametrize(
    ("case", "before", "after", "key"),
    [
        ("system_clock_print/001_timezone", "+03:00", "--", "gmt_offset"),
        ("system_resource_print/001_legacy", "572180", "-", "write_sect_total"),
        (
            "interface_bonding_print_detail/001_basic",
            "min-links=0",
            "min-links=--",
            "min_links",
        ),
        ("interface_ethernet_print/001_ports", "1500", "   -", "mtu"),
        ("interface_lte_apn_print_terse/001_default", "telstra.internet", '""', "apn"),
        (
            "interface_ethernet_poe_print_without-paging/002_voltage",
            "10 no",
            "-- no",
            "poe_priority",
        ),
        (
            "snmp_community_print_without-paging/001_default",
            "::/0",
            "    ",
            "addresses",
        ),
        ("interface_vlan_print_detail/003_multiline", "mtu=1574", "mtu=-", "mtu"),
        (
            "interface_wireguard_print_terse_without-paging/001_tunnels",
            "13231",
            "--",
            "listen_port",
        ),
    ],
)
def test_omitted_values(
    runtime: Muninn, case: str, before: str, after: str, key: str
) -> None:
    """Only the unavailable field should go away."""
    cmd = case.split("/")[0].replace("_", " ")
    text = _capture(case)
    expected = runtime.parse("routeros", cmd, text)
    row = expected
    if not cmd.startswith("system"):
        collection = next(iter(expected.values()))
        row = next(iter(collection.values()))
    del row[key]
    assert runtime.parse("routeros", cmd, text.replace(before, after, 1)) == expected
