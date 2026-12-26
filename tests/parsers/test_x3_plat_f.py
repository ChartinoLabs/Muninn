"""Exercise IOS-XE platform software variations using captured output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_PREFIX = "show platform software "


def _capture(command: str) -> str:
    directory = (_PREFIX + command).replace(" ", "_").replace("/", "_")
    folder = Path(__file__).parent / "iosxe" / directory
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("install-manager RP active operation history summary", "op_commit"),
        ("interface fp active name NVI0", "Max fragments: 32"),
        ("interface fp active name NVI0", "Dirty:"),
        ("interface fp active name Port-channel32", "ID: 15, link"),
        ("interface switch active F0 brief", "CEOBC"),
        ("iomd 1/0 macsec interface 3 brief", "50331759"),
        ("iomd 1/0 macsec interface 10 detail", "key_len: 32"),
        ("iomd 1/0 macsec interface 10 detail", "Install Rx Count"),
        ("iomd 1/0 macsec interface 10 detail", "DeviceID 31"),
        ("ip FP active cef summary", "Default"),
        ("ipsec switch 1 f0 flow all", "Flow id: 141"),
        ("ipsec switch 3 f0 sadb all", "vir-tun-int"),
        ("ipsec fp active inventory", "peer count"),
        ("ipsec policy statistics", "PAL_CFLOW"),
        ("l2vpn fp active atom", "AToM Cross-Connect xid"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, marker: str) -> None:
    """Reject unreadable rows and collisions, identifying the offending line."""
    lines = _capture(command).splitlines()
    index = next(i for i, line in enumerate(lines) if marker in line)
    for row in (lines[index], "unreadable row"):
        output = "\n".join([*lines[:index], row, *lines[index:]])
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", _PREFIX + command, output)
        assert row.strip() in str(exc.value)


def test_partial_interface(runtime: Muninn) -> None:
    """A down interface can lack channels, feature details, and an MTU."""
    command = "interface f0 name HundredGigE2/0/22"
    raw = _capture(command).partition("TX channel")[0]
    raw = raw.replace("22, ID:", "22,\n  ID:")
    output = raw.replace("enabled", "administratively down").replace("1500", "N/A")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    entry = result["interfaces"]["HundredGigabitEthernet2/0/22"]
    assert entry["state"] == "administratively down"
    assert "mtu" not in entry and "tx_channel_id" not in entry


@pytest.mark.parametrize("link", ["--", ""])
def test_bucket_without_link(runtime: Muninn, link: str) -> None:
    """A missing link does not erase the bucket ID."""
    command = "interface fp active name Port-channel32"
    raw = _capture(command).replace(
        "ID: 1, link: GigabitEthernet0/0/1", f"ID: 1, link: {link}"
    )
    entry = runtime.parse("iosxe", _PREFIX + command, raw)["interfaces"][
        "Port-channel32"
    ]
    assert entry["ether_channel"]["buckets"]["1"] == {}


def test_macsec_line_card(runtime: Muninn) -> None:
    """The general line-card form also handles partial channel indices."""
    raw = _capture("iomd 1/0 macsec interface 10 detail").replace(
        "vport idx: 0", "vport idx: --"
    )
    raw = raw.replace("rule_info[0]: 0", "rule_info[0]: N/A")
    result = runtime.parse(
        "iosxe", _PREFIX + "iomd 2/0 macsec interface 10 detail", raw
    )
    channel = result["subports"]["0"]["Tx"]["0"]
    assert channel["rule_info"] == {"1": 0}
    assert channel["rule_index"] == -1 and "vport_index" not in channel


def test_cef_tables(runtime: Muninn) -> None:
    """A second table for the VRF keeps its own state and prefix count."""
    raw = _capture("ip FP active cef summary")
    row = raw.splitlines()[-1].replace("0           IPv4", "2           IPv4")
    row = row.replace("159874", "--").replace("created", "pending")
    result = runtime.parse("iosxe", _PREFIX + "ip RP active cef summary", raw + row)
    tables = result["vrfs"]["Default"]["IPv4"]
    assert tables["0"]["prefixes"] == 159874
    assert tables["2"]["state"] == "pending" and "prefixes" not in tables["2"]


@pytest.mark.parametrize("selector", ["1 f0 flow all", "3 f0 sadb all"])
def test_ipsec_forms(runtime: Muninn, selector: str) -> None:
    """The captures only show the command with a location."""
    command = "ipsec switch " + selector
    raw = _capture(command)
    short = _PREFIX + "ipsec " + selector
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", short, raw.replace("switch ", ""))


def test_ipsec_states(runtime: Muninn) -> None:
    """Preserve unfamiliar state words and omit placeholder counts."""
    command = "ipsec switch 3 f0 sadb all"
    raw = _capture(command).replace("true        2", "pending     not set")
    entry = runtime.parse("iosxe", _PREFIX + command, raw)["objects"]["42"]
    assert entry["complete"] == "pending" and "ref_count" not in entry
    command = "ipsec switch 1 f0 flow all"
    raw = _capture(command).replace("FALSE", "inherited").replace("active", "idle")
    flow = runtime.parse("iosxe", _PREFIX + command, raw)["flows"]["141"]
    assert flow["use_path_mtu"] == "inherited" and flow["object_state"] == "idle"


def test_unfinished_operation(runtime: Muninn) -> None:
    """Keep the operation when its duration and end time are unavailable."""
    command = "install-manager chassis active r0 operation history summary"
    raw = _capture(command).replace("OK", "In progress")
    raw = raw.replace("00:00:11", "--").replace("2023-02-27 09:02:54", "not set")
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    entry = result["operations"]["2023_02_27_09_02_43_op_commit"]
    assert entry["status"] == "In progress"
    assert "duration" not in entry and "end_time" not in entry


def test_blank_operation_times(runtime: Muninn) -> None:
    """Blank duration and end time leave the status in its own column."""
    command = "install-manager chassis active r0 operation history summary"
    raw = _capture(command).replace("00:00:11", " " * 8)
    raw = raw.replace("2023-02-27 09:02:54", "")
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    entry = result["operations"]["2023_02_27_09_02_43_op_commit"]
    assert entry["status"] == "OK"
    assert "duration" not in entry and "end_time" not in entry


def test_interface_columns(runtime: Muninn) -> None:
    """Read wrapped names and independently missing ID columns."""
    command = "interface switch active F0 brief"
    name = "FourHundredGigabitEthernet1/0/1.1234"
    raw = _capture(command).replace("Loopback999999" + " " * 22, name)
    raw = raw.replace("Port-channel241", name[:-1] + "5\n" + " " * 15)
    raw = raw.replace("43                43", "43").replace(
        "44                44", " " * 18 + "45"
    )
    entries = runtime.parse("iosxe", _PREFIX + command, raw)["interfaces"]
    assert entries[name] == {"id": 42, "qfp_id": 42}
    assert entries["CEOBC"] == {"id": 43}
    assert entries[name[:-1] + "5"] == {"qfp_id": 45}


def test_wrapped_members(runtime: Muninn) -> None:
    """Accept member continuations and a final prompt after the log time."""
    command = "interface fp active name Port-channel32"
    raw = _capture(command)
    wrapped = raw.replace("1, GigabitEthernet0", "1,\n  GigabitEthernet0")
    assert runtime.parse(
        "iosxe", _PREFIX + command, wrapped + "\nR1#"
    ) == runtime.parse("iosxe", _PREFIX + command, raw)


def test_macsec_cells(runtime: Muninn) -> None:
    """Allow unreported indices and ciphers but reject extra columns."""
    command = "iomd 1/0 macsec interface 3 brief"
    raw = _capture(command).replace("50331759/ 2/ 1", "--").replace("GCM_AES_128", "")
    entry = runtime.parse("iosxe", _PREFIX + command, raw)["channels"]["Tx"]["3/11"][
        "0"
    ]
    assert entry == {"prev_an": 3, "cur_an": 0, "sci": "f87a41252702008b"}
    with pytest.raises(ParseError, match="extra"):
        runtime.parse("iosxe", _PREFIX + command, raw.replace("--", "--|extra"))


@pytest.mark.parametrize(
    ("command", "label"),
    [
        ("iomd 1/0 macsec interface 10 detail", "key_len"),
        ("ipsec switch 1 f0 flow all", "object state"),
    ],
)
def test_duplicate_unset_field(runtime: Muninn, command: str, label: str) -> None:
    """An unreported value still occupies its field."""
    raw = _capture(command).replace(f"{label}:", f"{label}: --\n{label}:", 1)
    with pytest.raises(ParseError, match=label):
        runtime.parse("iosxe", _PREFIX + command, raw)


@pytest.mark.parametrize("name", ["verylongvrfname17", "wrapped-forwarding-vrf\n"])
def test_sparse_cef_vrf(runtime: Muninn, name: str) -> None:
    """Keep the same table ID distinct under adjacent and wrapped VRF names."""
    command = "ip FP active cef summary"
    raw = _capture(command)
    row = raw.splitlines()[-1].replace("Default          ", name)
    row = row.partition("hw:")[0].replace("159874", "")
    vrfs = runtime.parse("iosxe", _PREFIX + command, raw + row)["vrfs"]
    assert vrfs["Default"]["IPv4"]["0"]["state"] == "created"
    assert vrfs[name.strip()]["IPv4"]["0"] == {"vrf_id": 0}


def test_sparse_sadb(runtime: Muninn) -> None:
    """Preserve completion and ACL references across blank columns."""
    command = "ipsec switch 3 f0 sadb all"
    raw = _capture(command).replace("vir-tun-int", " " * 11)
    raw = raw.replace("0           0", "            7")
    entry = runtime.parse("iosxe", _PREFIX + command, raw)["objects"]["42"]
    assert entry == {"complete": True, "ref_count": 2, "acl_ref": 7}


def test_sparse_policy_counters(runtime: Muninn) -> None:
    """Locate PAL counters by column when the row is incomplete."""
    command = "ipsec policy statistics"
    raw = _capture(command).replace("42         42", "42           ", 1)
    raw = raw.replace("42         41          0", "           41", 1)
    raw = raw.replace(" " * 35 + "0          0", " " * 46 + "7")
    name = "LONG_PAL_COMMAND_NAME_THAT_WRAPS"
    raw = raw.replace("SADB_INIT_COMPLETED", name + "\n")
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    assert result["pal_commands"][name]["reply_ok"] == 42
    assert result["pal_commands"]["SADB_INIT_START"] == {
        "request": 42,
        "reply_err": 0,
        "abort": 0,
    }
    assert result["unlabeled_command"] == {"reply_ok": 7, "reply_err": 0, "abort": 0}
    assert result["databases"]["PAL_SADB"] == {"ent_del": 41}


def test_partial_cross_connect(runtime: Muninn) -> None:
    """Keep cross-connect details without a reported total or interface."""
    command = "l2vpn fp active atom"
    raw = _capture(command).replace("entries: 1", "entries: --")
    raw = raw.replace("GigabitEthernet2/0/16", "")
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    assert "number_of_entries" not in result
    assert "interface_name" not in result["cross_connects"]["0x34"]


def test_vfr_state(runtime: Muninn) -> None:
    """Read a textual VFR state independently of the IPv6 setting."""
    command = "interface fp active name NVI0"
    raw = _capture(command).replace("VFR enabled: 1", "VFR enabled: inactive", 1)
    entry = runtime.parse("iosxe", _PREFIX + command, raw)["interfaces"]["NVI0"]
    assert entry["vfr_egress"]["enabled"] == "inactive"
    assert entry["ipv6_vfr_egress"]["enabled"] == 1


def test_blank_inventory_count(runtime: Muninn) -> None:
    """A blank count is distinct from a reported zero."""
    command = "ipsec fp active inventory"
    raw = _capture(command).replace("intf count: 10", "intf count:")
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    assert "intf_count" not in result and result["peer_count"] == 0


def test_absent_cef_protocol(runtime: Muninn) -> None:
    """Do not use the prefix count as a missing protocol key."""
    command = "ip FP active cef summary"
    raw = _capture(command).replace("IPv4", "    ")
    with pytest.raises(ParseError, match="159874"):
        runtime.parse("iosxe", _PREFIX + command, raw)


def test_interface_filter(runtime: Muninn) -> None:
    """A pipe without a preceding space is still a filter."""
    command = "interface fp active name NVI0"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + command + "|count", _capture(command))
