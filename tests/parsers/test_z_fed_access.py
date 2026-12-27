"""Regression tests for Catalyst FED access and security tables."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_PREFIX = "show platform software fed "
_STATS = "switch active security-fed arp-snoop statistics"


def _capture(command: str) -> str:
    directory = (_PREFIX + command).replace(" ", "_")
    path = Path(__file__).parent / "iosxe" / directory
    return next(path.glob("001_*/input.txt")).read_text()


def test_duplicate_punt_oid(runtime: Muninn) -> None:
    """Repeated names can coexist until the OID also repeats."""
    output = _capture(_STATS).replace("1376", "1442")
    with pytest.raises(ParseError, match="Duplicate entry: ARP Snoop Port.*1442"):
        runtime.parse("iosxe", _PREFIX + _STATS, output)


def test_malformed_acl_position(runtime: Muninn) -> None:
    """A bad position before a valid second ACL must identify the damaged row."""
    command = "switch active security-fed dhcp-snoop vlan 20 detail"
    output = _capture(command).replace("1439", "unreadable", 1)
    with pytest.raises(ParseError, match="UDP.*unreadable"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_unreported_hit_counter(runtime: Muninn) -> None:
    """A missing count leaves the OID intact."""
    output = _capture(_STATS).replace("75", "N/A")
    result = runtime.parse("iosxe", _PREFIX + _STATS, output)
    entries = result["punt_entries"]["ARP Snoop Port"]
    assert entries == {"1442": {}, "1376": {"packet_hits": 71}}


def test_port_state(runtime: Muninn) -> None:
    """Preserve unrecognized state words on the standby form."""
    output = _capture("active sgacl port").replace("Pending", "Down")
    result = runtime.parse("iosxe", _PREFIX + "standby sgacl port", output)
    assert result["ports"]["HundredGigabitEthernet0/26"]["interface_state"] == "Down"


@pytest.mark.parametrize(
    ("command", "printed", "invalid"),
    [
        ("switch active security-fed arp if 1180", "FALSE", "No"),
        ("switch active security-fed arp vlan 50", "TRUE", "True"),
        ("switch active security-fed dhcp-snoop vlan 20 detail", "FALSE", "0"),
        ("switch active security-fed sisf if-id all", "TRUE on ASIC", "bad on ASIC"),
        ("switch 1 security-fed sisf vlan all", "TRUE", "Enabled"),
        ("active security-fed storm-control if-id 0x478", "Exists : No", "Exists : N"),
        ("switch active access-security table summary", "No ", "bad "),
        ("switch active sgacl bd-mapping", "Yes", "TRUE"),
        ("active sgacl port", "No", "Auto"),
        ("switch active sgacl port", "No          No", "No          bad"),
    ],
)
def test_invalid_flag(
    runtime: Muninn, command: str, printed: str, invalid: str
) -> None:
    """Each flag accepts only its own pair of printed states."""
    output = _capture(command)
    assert printed in output
    with pytest.raises(ParseError, match="Expected (TRUE or FALSE|Yes or No)") as exc:
        runtime.parse("iosxe", _PREFIX + command, output.replace(printed, invalid, 1))
    assert invalid.strip() in str(exc.value)


def test_sisf_membership(runtime: Muninn) -> None:
    """Keep the programming qualifier independent of the membership flag."""
    command = "switch active security-fed sisf if-id all"
    ports = runtime.parse("iosxe", _PREFIX + command, _capture(command))["interfaces"]
    member = ports["GigabitEthernet1/0/13"]
    assert member["etherchannel_member"] is True
    assert member["etherchannel_member_qualifier"] == "Not programmed"
    assert member["sisf_enable"] is False
    other = ports["GigabitEthernet1/0/4"]
    assert other["etherchannel_member"] is False
    assert "etherchannel_member_qualifier" not in other


@pytest.mark.parametrize("placeholder", ["", "--", "not set"])
def test_unreported_sisf_flags(runtime: Muninn, placeholder: str) -> None:
    """Keep the ASIC mask and qualifier when the flags are unavailable."""
    command = "switch active security-fed sisf if-id all"
    output = _capture(command).replace("TRUE on ASIC", f"{placeholder} on ASIC", 1)
    output = output.replace("TRUE (Not programmed)", f"{placeholder} (Not programmed)")
    ports = runtime.parse("iosxe", _PREFIX + command, output)["interfaces"]
    port = ports["GigabitEthernet1/0/4"]
    assert "interface_local" not in port
    assert port["interface_local_asic"] == "0x1"
    member = ports["GigabitEthernet1/0/13"]
    assert "etherchannel_member" not in member
    assert member["etherchannel_member_qualifier"] == "Not programmed"


def test_sgacl_flags(runtime: Muninn) -> None:
    """Preserve explicit false and omit placeholders alongside a multi-state word."""
    command = "switch active sgacl port"
    output = _capture(command).replace(
        "No      No          No          No", "Yes No - Yes", 1
    )
    port = runtime.parse("iosxe", _PREFIX + command, output)["ports"][
        "TenGigabitEthernet1/0/1"
    ]
    assert port["status"] == "Enabled"
    assert port["trust"] is True and port["propagate"] is False
    assert "ingress_cache" not in port and port["egress_cache"] is True


@pytest.mark.parametrize("placeholder", ["", "N/A", "--", "not set", "unknown"])
def test_snooping_flags(runtime: Muninn, placeholder: str) -> None:
    """A missing switch profile must not hide a disabled snooping flag."""
    command = "switch active security-fed arp vlan 50"
    output = _capture(command).replace("TRUE", placeholder, 1).replace("TRUE", "FALSE")
    vlan = runtime.parse("iosxe", _PREFIX + command, output)["vlans"]["50"]
    assert "punject_switch_profile" not in vlan
    assert vlan["arp_snoop_enable"] is False


@pytest.mark.parametrize("selector", ["active", "standby", "switch 3", "switch active"])
def test_ipsg_registration(runtime: Muninn, selector: str) -> None:
    """The two overlapping IPSG command families resolve to a single parser."""
    command = _PREFIX + selector + " security-fed ipsg if-id 0x43e"
    assert len(runtime.registry.get_parser_candidates("iosxe", command)) == 1


@pytest.mark.parametrize("family", ["arp-snoop", "sisf"])
def test_unproven_clear(runtime: Muninn, family: str) -> None:
    """Counter captures do not establish the reply to a clear operation."""
    command = _PREFIX + f"switch active security-fed {family} statistics clear"
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", command)


@pytest.mark.parametrize(
    ("command", "cell"),
    [
        ("active sgacl port", "Pending"),
        ("switch active sgacl port", "No "),
        ("switch active sgacl vlan", "Success"),
        ("switch active sgacl bd-mapping", "0x0000000000000000"),
        ("switch active access-security auth-acl summary", "497"),
        ("switch active access-security dc-table summary", "152725830"),
        ("switch active access-security mac-client-table summary", "1076"),
        ("switch active access-security table usage", "47"),
        ("switch active security-fed dhcp-snoop vlan 20 detail", "0x00000000"),
        ("switch active security-fed dhcp-snoop vlan vlan-id 10", "trust"),
        ("switch active security-fed sisf if-id all", "ICMPv6"),
        ("switch active security-fed sis-redirect acl all", "0xbf020069"),
        ("active security-fed sis-redirect firewall all", "0x79cb08b3e908"),
        ("switch 3 security-fed ipsg if-id 0x43e", "1086"),
        ("switch 3 security-fed ipsg if-id 0x4eb detail", "None"),
        ("switch 2 security-fed ipv6sg if-id 0x49f", "None"),
        (_STATS, "75"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, cell: str) -> None:
    """A blank must omit the same field as an explicit placeholder."""
    output = _capture(command)
    assert cell in output
    blank = output.replace(cell, " " * len(cell), 1)
    marked = output.replace(cell, "-".ljust(len(cell)), 1)
    assert runtime.parse("iosxe", _PREFIX + command, blank) == runtime.parse(
        "iosxe", _PREFIX + command, marked
    )


@pytest.mark.parametrize("separator", ["\n", ""])
def test_long_port(runtime: Muninn, separator: str) -> None:
    """Read the full name even when the state touches it or wraps."""
    command = _PREFIX + "active sgacl port"
    output = _capture("active sgacl port")
    long_port = "HundredGigabitEthernet0/26" + separator
    edited = output.replace("HundredGigE0/26            ", long_port)
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, output
    )


def test_wrapped_indexed_port(runtime: Muninn) -> None:
    """Keep the printed client index with the continuation."""
    command = "switch active access-security dc-table summary"
    output = _capture(command).replace("Gi2/0/10", "GigabitEthernet2/0/10\n")
    clients = runtime.parse("iosxe", _PREFIX + command, output)["default_clients"]
    assert clients["GigabitEthernet2/0/10"]["0"]["packets"] == 152725830


def test_omitted_trust_report(runtime: Muninn) -> None:
    """An absent trust table differs from an explicitly empty one."""
    command = "switch active security-fed dhcp-snoop vlan vlan-id 100"
    output = _capture(command).split("Valid Snooping")[0]
    assert runtime.parse("iosxe", _PREFIX + command, output) == {
        "vlan": 100,
        "dhcp_snooping": "disabled",
    }


def test_unreported_port_fields(runtime: Muninn) -> None:
    """Omit blank PM fields without dropping platform flags."""
    command = "switch active security-fed pm if-id 0x456"
    output = _capture(command).replace("0000000000000456", "-")
    output = output.replace("Logical ID: 0", "Logical ID: --").replace(
        "Time = 0", "Time ="
    )
    port = runtime.parse("iosxe", _PREFIX + command, output)
    assert "iif_id" not in port and "psec_inactivity_time" not in port
    assert "accsec_logical_id" not in port["l2_port_platform"]["0"]


def test_unreported_arp_fields(runtime: Muninn) -> None:
    """Keep a disabled port when its numbers are unavailable."""
    command = "switch active security-fed arp if 1180"
    output = _capture(command).replace("1180", "-").replace("ref_cnt = 0", "ref_cnt =")
    port = runtime.parse("iosxe", _PREFIX + command, output)["interfaces"][
        "GigabitEthernet3/0/10"
    ]
    assert "if_id" not in port and "ref_cnt" not in port


def test_unreported_speed(runtime: Muninn) -> None:
    """Accept an unavailable speed without a unit."""
    command = "active security-fed storm-control if-id 0x478"
    output = _capture(command).replace("10000000000 BitsPerSecond", "N/A")
    port = runtime.parse(
        "iosxe", _PREFIX + command, output.replace("0000000000000478", "-")
    )
    assert "speed_bps" not in port and "iif_id" not in port


def test_source_guard_missing_handle(runtime: Muninn) -> None:
    """Omit missing handle pairs and preserve the multiword type."""
    command = "switch 3 security-fed ipsg if-id 0x4eb detail"
    output = _capture(command).replace("1259 [0x4eb]", "-")
    binding = runtime.parse("iosxe", _PREFIX + command, output)["vlans"]["200"][
        "100.200.0.4"
    ]
    assert binding["type"] == "Mac IP" and binding["action"] == "Permit"
    assert "ip_handle" not in binding and "mac_handle" not in binding


def test_service_in_two_vrfs(runtime: Muninn) -> None:
    """Keep the next hop with the matching VRF."""
    command = (
        "switch active security-fed sis-redirect firewall service-id 3861840337 detail"
    )
    output = _capture(command)
    second = output.replace(": 0\n", ": 5\n").replace("60.60.60.62", "60.60.60.63")
    vrfs = runtime.parse("iosxe", _PREFIX + command, output + "\n" + second)["vrfs"]
    assert vrfs["0"]["3861840337"]["next_hop"] == "60.60.60.62"
    assert vrfs["5"]["3861840337"]["next_hop"] == "60.60.60.63"


def test_wireless_client_without_ipv4_acl(runtime: Muninn) -> None:
    """A long IPv6 ACL name must stay in its own column."""
    command = "switch active security-fed wrclients if_id 0x27fda427"
    output = _capture(command)
    name = output.split()[-1]
    edited = output.replace(name, " " * len(name), 1)
    clients = runtime.parse("iosxe", _PREFIX + command, edited)["clients"]
    client = clients["0x27fda427"]["0000.0033.3333"]
    assert "ipv4_cgacl_name" not in client
    assert client["ipv6_cgacl_name"] == name


def test_unreported_hardware_mapping(runtime: Muninn) -> None:
    """Keep each ASIC even if one has no final state."""
    command = "show platform hardware fed switch active sgacl table vlan-mapping 30"
    path = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    output = next(path.glob("001_*/input.txt")).read_text().replace("Yes", "", 1)
    asics = runtime.parse("iosxe", command, output)["vlans"]["30"]
    assert asics == {"0": {"0": {}}, "1": {"0": {"vrf_mapped": True}}}


def test_sparse_resources(runtime: Muninn) -> None:
    """Read an ASIC without a TCAM block or a reported maximum."""
    command = "show platform hardware fed switch 1 sgacl resource usage"
    path = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    output = next(path.glob("001_*/input.txt")).read_text().split("Total")[0]
    result = runtime.parse("iosxe", command, output.replace("8192", "    "))
    asic = result["asics"]["0"]
    assert "sgacl_tcam_entries" not in asic
    assert asic["entries"]["CTS Cell Matrix Entries"] == {
        "used": 2,
        "percent_used": 0,
        "state": "Normal",
    }
