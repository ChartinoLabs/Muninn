"""Check FED Insight command boundaries and edits to captured tables."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_PREFIX = "show platform hardware fed "
_ROOT = Path(__file__).parent / "iosxe"


def _capture(name: str, case: str = "*") -> str:
    (path,) = _ROOT.glob(
        f"show_platform_hardware_fed_*_insight_{name}/{case}/input.txt"
    )
    return path.read_text()


def test_down_port(runtime: Muninn) -> None:
    """A down port can omit a reading or have a placeholder."""
    output = _capture("ifm_port_status_305").replace("EN-UP", "EN-DOWN")
    output = output.replace("link_state: UP", "link_state: DOWN")
    output = output.replace("mtu: 1522", "mtu: N/A").replace("speed: 1.0", "")
    cmd = _PREFIX + "switch standby fwd-asic insight ifm_port_status(305)"
    port = runtime.parse("iosxe", cmd, output)["ports"]["305"]
    assert port["link_state"] == "DOWN"
    assert port["status"] == "EN-DOWN"
    assert "mtu" not in port and "speed" not in port


@pytest.mark.parametrize("bad", ["broken row", "| missing columns |"])
def test_bad_row(runtime: Muninn, bad: str) -> None:
    """Malformed data between valid rows must be reported."""
    lines = _capture("vrf_ports").splitlines()
    lines.insert(5, bad)
    cmd = _PREFIX + "switch 7 fwd-asic insight vrf_ports"
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", cmd, "\n".join(lines))
    assert bad in str(exc.value)


def test_unrecognized_label(runtime: Muninn) -> None:
    """Report a malformed continuation even when the first row is intact."""
    output = _capture("ifm_port_status_305").replace("mtu:", "bad_field:")
    cmd = _PREFIX + "switch 2 fwd-asic insight ifm_port_status(305)"
    with pytest.raises(ParseError, match="bad_field"):
        runtime.parse("iosxe", cmd, output)


def test_duplicate_member(runtime: Muninn) -> None:
    """The same member index cannot occur twice within a group."""
    lines = _capture("l2m_group_members").splitlines()
    lines.insert(5, lines[3])
    cmd = _PREFIX + "switch active fwd-asic insight l2m_group_members(26393)"
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("iosxe", cmd, "\n".join(lines))


def test_mode_and_switch(runtime: Muninn) -> None:
    """A standby lookup reaches the same parser as the switch form."""
    output = _capture("vrf_properties")
    suffix = " fwd-asic insight vrf_properties()"
    standby = runtime.parse("iosxe", _PREFIX + "standby" + suffix, output)
    assert standby == runtime.parse("iosxe", _PREFIX + "switch 4" + suffix, output)


@pytest.mark.parametrize(
    "query", ["vrf_properties(1)", "ifm_port_status()", "l2m_routes(1|include)"]
)
def test_unsupported_forms(runtime: Muninn, query: str) -> None:
    """Do not consume empty arguments, filters, or pipes without a matching form."""
    cmd = _PREFIX + "switch active fwd-asic insight " + query
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", cmd)


@pytest.mark.parametrize(
    "query",
    ["ifm_lag_status(41)", "ifm_lag_members(41)", "l2_mirror_command_erspan(2)"],
)
def test_switch_required(runtime: Muninn, query: str) -> None:
    """Two switch placeholders still require the switch keyword."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates(
            "iosxe", _PREFIX + "active fwd-asic insight " + query
        )


def test_wrapped_cookie(runtime: Muninn) -> None:
    """Rejoin an interface split across terminal lines inside its column."""
    output = _capture("ifm_port_anlt_status_305").replace(
        "Gi2/0/9", "HundredGigabitEthernet2/0/\n19"
    )
    cmd = _PREFIX + "switch 2 fwd-asic insight ifm_port_anlt_status(305)"
    port = runtime.parse("iosxe", cmd, output)["ports"]["1910"]
    assert port["sysport_cookie"] == "HundredGigabitEthernet2/0/19"
    assert port["serdes"] == "0/0/29-29"


def test_sparse_membership(runtime: Muninn) -> None:
    """Blank STP columns retain their positions without a table size."""
    output = _capture("ifm_ingress_vlan_member_tbl_100_12").replace("524288", "-")
    cmd = _PREFIX + "switch 1 fwd-asic insight ifm_ingress_vlan_member_tbl(100,12)"
    for values, expected in [
        ("               1", {"stp_state_block": "1"}),
        ("0", {"stp_learn_type": "0"}),
    ]:
        result = runtime.parse("iosxe", cmd, output.replace("0              1", values))
        assert result["vlans"]["100"]["12"] == expected
        assert "number_of_entries" not in result


def test_partial_nexthop(runtime: Muninn) -> None:
    """Omit absent payload fields and preserve the reported half of a pair."""
    output = _capture("l3u_nexthop_8").split("l3_sa_vlan_or_l2_dlp_attr:")[0]
    output = output.replace("l2_port: 0/0x0", "").replace(
        "eve_vid1: 0/0x0", "eve_vid1: -/0x0"
    )
    cmd = _PREFIX + "switch active fwd-asic insight l3u_nexthop(8)"
    result = runtime.parse("iosxe", cmd, output)
    assert "l3_sa_vlan_or_l2_dlp_attr" not in result
    assert "l2_port" not in result["nh_payload"]
    assert result["nh_payload"]["eve_vid1"] == {"hex": "0x0"}


def test_missing_user_data(runtime: Muninn) -> None:
    """Keep a local prefix when only its user data is missing."""
    output = _capture("vrf_for_us_routes").replace("99559565091352", "--")
    cmd = _PREFIX + "switch active fwd-asic insight vrf_for_us_routes"
    vrfs = runtime.parse("iosxe", cmd, output)["objects"]["53"]["vrfs"]
    assert vrfs["0"]["4"]["0.0.0.0/32"] == {}
    assert vrfs["2"]["4"]["0.0.0.0/32"]["user_data"] == "99559565093784"


def test_nested_placeholders(runtime: Muninn) -> None:
    """Missing values inside printed mappings leave adjacent fields intact."""
    output = _capture("ifm_lag_members_41").replace(
        "'sysport_gid': 44", "'sysport_gid': None"
    )
    cmd = _PREFIX + "switch 1 fwd-asic insight ifm_lag_members(41)"
    member = runtime.parse("iosxe", cmd, output)["members"]["41"]["0"]
    assert member["sysport"] == {"sysport_cookie": "GigabitEthernet1/0/4"}
    output = _capture("vrf_ports_detail").replace("{'val': 3}", "{'val': None}", 1)
    cmd = _PREFIX + "switch active fwd-asic insight vrf_ports_detail"
    port = runtime.parse("iosxe", cmd, output)["vrfs"]["2"]["4099"]
    assert "l3_ac_ing_vlan_tag1" not in port and port["l3_ac_egr_vlan_tag1"] == 3


@pytest.mark.parametrize("query", ["ipsec_session_oid", "ipsec_tunnels"])
def test_ipsec_without_device_id(runtime: Muninn, query: str) -> None:
    """An absent ID leaves the table intact, including the original SPI spelling."""
    output = (
        _capture(query)
        .replace("device id: 0", "")
        .replace("3229334400,", "0xC07BBF80,")
    )
    result = runtime.parse(
        "iosxe", _PREFIX + "active fwd-asic insight " + query, output
    )
    assert "device_id" not in result
    if query == "ipsec_tunnels":
        assert result["tunnels"]["4160"]["ingress_sa_spi"] == ["0xC07BBF80"]
    else:
        assert result["sessions"]["2109"]["security_associations"] == ["0xC07BBF80"]


def test_plus_in_algorithm(runtime: Muninn) -> None:
    """Only the joined borders separate the two tables."""
    output = _capture("ipsec_security_association", "001_basic").replace(
        "AES_GCM_256", "NEW++"
    )
    cmd = _PREFIX + "switch 1 fwd-asic insight ipsec_security_association"
    entries = runtime.parse("iosxe", cmd, output)["associations"]
    assert entries["INGRESS"]["3229334400"]["algorithm"] == "NEW++"
    assert entries["EGRESS"]["1122018512"]["algorithm"] == "NEW++"


@pytest.mark.parametrize("kind", ["an37_", "anlt_", "err_", "serdes_", ""])
def test_speed_word(runtime: Muninn, kind: str) -> None:
    """A speed can still be negotiating when a port is down."""
    name = f"ifm_port_{kind}status"
    output = _capture(name + "_305").replace("1.0", "AUTO")
    cmd = _PREFIX + f"switch 2 fwd-asic insight {name}(305)"
    ports = runtime.parse("iosxe", cmd, output)["ports"]
    port = ports["1910"] if kind else ports["305"]
    if kind == "serdes_":
        port = port["0"]
        assert port["serdes_speed"] == "AUTO"
    assert port.get("speed", port.get("port_speed")) == "AUTO"


def test_missing_dev_id(runtime: Muninn) -> None:
    """A missing device ID leaves the remaining IDs in order."""
    output = _capture("l2m_routes").replace("dev_id: 1", "dev_id: N/A")
    cmd = _PREFIX + "switch active fwd-asic insight l2m_routes"
    assert runtime.parse("iosxe", cmd, output)["dev_ids"] == ["0", "2", "3"]
