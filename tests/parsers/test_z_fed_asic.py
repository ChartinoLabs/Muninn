"""Exercise FED ASIC command variants and malformed table rows."""

from pathlib import Path

import pytest

from muninn import OS, Muninn, ParseError, ParserNotFoundError

_BASE = Path(__file__).parent / "iosxe"
_FED = "show platform hardware fed "
_TCAM = "fwd-asic resource tcam utilization"


def _capture(command: str, case: str) -> str:
    directory = (_FED + command).replace(" ", "_")
    return (_BASE / directory / case / "input.txt").read_text()


@pytest.mark.parametrize("target", ["switch 2", "switch standby", "active", "standby"])
def test_cam_detail(runtime: Muninn, target: str) -> None:
    """Continuation rows omit the shared maximum and can have missing counts."""
    data = _capture("switch active " + _TCAM, "001_directions")
    data = data.replace("45    0.88%", "--    0.88%")
    result = runtime.parse(OS.CISCO_IOSXE, _FED + target + " " + _TCAM + " 0", data)
    qos = result["asics"]["0"]["QOS ACL"]["TCAM"]
    assert "max" not in qos["I"] and "used" not in qos["I"]
    assert qos["IO"]["max"] == 5120


@pytest.mark.parametrize("bad", ["unreadable row", "RSC_DI   7   9"])
def test_bad_allocation(runtime: Muninn, bad: str) -> None:
    """Fail on a malformed row or a duplicate resource in the same ASIC."""
    command = "switch active fwd-asic resource utilization"
    data = _capture(command, "001_instances")
    with pytest.raises(ParseError, match=bad):
        runtime.parse(OS.CISCO_IOSXE, _FED + command, data + "\n" + bad)


def test_link_state(runtime: Muninn) -> None:
    """Keep a new link state and omit an unavailable MIB counter."""
    command = "switch active npu slot 1 port 22 link_status"
    data = _capture(command, "001_link_up")
    data = data.replace("LINK_UP", "LINK_DOWN").replace("69839241842", "N/A")
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    assert result["mpp_port_details"]["get_state"] == "LINK_DOWN"
    assert "RX legal bytes" not in result["mib_counters"]


def test_sgmatrix_arguments(runtime: Muninn) -> None:
    """Require the printed parentheses and a nonempty argument."""
    prefix = _FED + "switch 2 fwd-asic insight sgmatrix"
    data = _capture("switch active fwd-asic resource tcam table sghash all", "001_all")
    result = runtime.parse(OS.CISCO_IOSXE, prefix + "(2)", data)
    assert result["devices"]["0"]["total_entries"] == 7
    for suffix in ("()", "2", "(2) | include ipv6"):
        with pytest.raises(ParserNotFoundError):
            runtime.parse(OS.CISCO_IOSXE, prefix + suffix, data)


def test_duplicate_dsc_field(runtime: Muninn) -> None:
    """Reject repeated JSON keys before decoding can overwrite the first value."""
    command = "switch active npu slot 1 port 23 dsc_dump"
    data = _capture(command, "001_fec")
    data = data.replace('"INACTIVE": 0', '"PRE_INIT": 0', 1)
    with pytest.raises(ParseError, match="Repeated DSC field.*PRE_INIT"):
        runtime.parse(OS.CISCO_IOSXE, _FED + command, data)


def test_fnf_alias(runtime: Muninn) -> None:
    """Hardware and software forms share the released counter fields."""
    command = "active fnf record-count asic 0"
    data = _capture(command, "001_counts").replace("= 0", "= 37", 1)
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    assert result["current_flow_count"] == 37
    assert result == runtime.parse(
        OS.CISCO_IOSXE, "show platform software fed " + command, data
    )


def test_scoped_rows(runtime: Muninn) -> None:
    """Repeated and single resource labels have the same ordered shape."""
    command = "switch active fwd-asic resource utilization"
    data = _capture(command, "002_scopes").replace("190     8224", "190", 1)
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    assert result["slices"]["s-0"]["resources"]["MAC Termination EM table"] == [
        {"utilized": 190}
    ]
    assert len(result["devices"]["d-0"]["resources"]["Resource unknown"]) == 8


def test_blank_cam_cells(runtime: Muninn) -> None:
    """Keep a full-width name, a blank Used cell, and a missing last column."""
    command = "active " + _TCAM + " 0"
    data = (
        _capture(command, "001_cam")
        .replace("Mac Address Table      EM", "UnusuallyLongTableName EM", 1)
        .replace("53    0.16%", "      0.16%")
        .replace("0       53\n", "0\n")
    )
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    row = result["asics"]["0"]["UnusuallyLongTableName"]["EM"]["I"]
    assert row == {"max": 32768, "used_percent": 0.16, "v4": 0, "v6": 0, "mpls": 0}


def test_sparse_slices(runtime: Muninn) -> None:
    """A blank first reading must leave each following slice in place."""
    command = "standby " + _TCAM
    data = _capture(command, "001_slices").replace("4  4524", "   4524", 1)
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    rows = result["resources"]["Ingress Wide TCAM entries"]
    assert rows["0"] == {"free": 4524}
    assert rows["1"] == {"used": 4, "free": 4524}


@pytest.mark.parametrize(
    ("command", "case", "before", "after", "path", "expected"),
    [
        (
            "active fwd-asic resource rewrite utilization",
            "001_rewrite",
            "90079        8225",
            "             8225",
            "asics/0/PHF_EGRESS_destMacAddress",
            {"free": 8225},
        ),
        (
            "switch active fwd-asic drops exceptions",
            "001_cores",
            "354769026    139",
            "             139",
            "instances/0/exceptions/NO_EXCEPTION",
            {"prev": 354768887, "delta": 139},
        ),
        (
            "switch active fwd-asic resource tcam table sghash all",
            "001_all",
            "0               5",
            "                5",
            "devices/0/cells/4/6/ipv4",
            {"s_no": 1, "acl_id": "5"},
        ),
        (
            "active fwd-asic traps npu-traps asic 0",
            "001_npu",
            "la_event_e_ETHERNET_ACL_DROP",
            "",
            "npu_traps/0/1",
            {"prev": 0, "current": 0, "delta": 0},
        ),
        (
            "switch active forward last summary",
            "001_egress",
            "117    [",
            "--     [",
            "ingress/adjacency/station_index",
            {"name": "SI_CPUQ_FORUS_TRAFFIC"},
        ),
    ],
)
def test_sparse_rows(
    runtime: Muninn,
    command: str,
    case: str,
    before: str,
    after: str,
    path: str,
    expected: dict,
) -> None:
    """An unavailable field does not hide its neighbors."""
    data = _capture(command, case).replace(before, after, 1)
    row = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    for key in path.split("/"):
        row = row[key]
    assert row == expected


_NPU = "switch active npu slot 1 port "
_MAC = _NPU + "41 link_status"
_DSC = _NPU + "23 dsc_dump"


@pytest.mark.parametrize(
    ("command", "case", "before", "after"),
    [
        (_NPU + "23 port-info", "001_led", "Yes", "maybe"),
        (
            _NPU + "23 port-info",
            "001_led",
            "Stp blocked               |       Yes",
            "Stp blocked               |       sometimes",
        ),
        (_NPU + "66 port-info", "001_delta", "present: Yes", "present: maybe"),
        (_MAC, "001_mac", "TRUE", "sometimes"),
        (_MAC, "001_mac", "F,F", "X,F"),
        (_DSC, "001_fec", '"false"', '"sometimes"'),
        (_DSC, "001_fec", '"False"', '"sometimes"'),
        (_DSC, "001_fec", '"link_state": true', '"link_state": "sometimes"'),
    ],
)
def test_bad_flag(
    runtime: Muninn, command: str, case: str, before: str, after: str
) -> None:
    """Two-state flags reject unexpected values, including nested ones."""
    data = _capture(command, case).replace(before, after, 1)
    with pytest.raises(ParseError):
        runtime.parse(OS.CISCO_IOSXE, _FED + command, data)


def test_dsc_booleans(runtime: Muninn) -> None:
    """Decode quoted flags without changing the RX polarity mode."""
    data = _capture(_DSC, "001_fec").replace('"False"', '"True"')
    result = runtime.parse(OS.CISCO_IOSXE, _FED + _DSC, data)
    assert (
        result["mpp_ports"]["mpp_port_0_0_29:1"]["mac_port_config"]["rx_lpi_en"]
        is False
    )
    phy = next(iter(result["multiport_phys"].values()))
    settings = next(iter(phy["serdes_config"]["serdes_settings"].values()))
    assert settings["tx_settings"]["polarity_flipped"] is True
    assert settings["rx_settings"]["polarity_flipped"] == "Disabled"


def test_without_mib(runtime: Muninn) -> None:
    """Final readings remain separate when there are no MIB counters."""
    data = _capture(_MAC, "001_mac").replace("INACTIVE(2)", "IDLE(--)")
    data = (
        data.split("MIB counters")[0] + "link_state:" + data.rsplit("link_state:", 1)[1]
    )
    result = runtime.parse(OS.CISCO_IOSXE, _FED + _MAC, data.replace("F,F", "T,F", 1))
    assert "IDLE" not in result["mac_port_details"]["states"]
    assert result["mac_port_details"]["am_lock"][0] is True
    assert result["final_status"]["am_lock"][0] is False


def test_optional_eye_footer(runtime: Muninn) -> None:
    """A complete eye scan can end after the measurements."""
    command = _NPU + "9 eye_scan"
    data = _capture(command, "001_eyes").split("Port =")[0]
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    assert "diagnostic" not in result and "32" in result["eye_capture"]["veye_data"]


@pytest.mark.parametrize(
    ("command", "case", "before", "path"),
    [
        (
            "active fwd-asic register read register-name EsmPortProfile asic 1 core 0",
            "001_profile",
            "0x14",
            "fields/ipg",
        ),
        (
            "switch active fwd-asic resource asic all cpp-vbin all",
            "001_bins",
            "0x2b",
            "asics/0/0/virtualBin1",
        ),
        (
            "switch active fwd-asic resource tcam table nfl_acl format 0",
            "001_catchall",
            "SkipF-0",
            "asics/0/INGRESS_NFL_CATCHALL/entries/5/224/skip_f",
        ),
        (
            "switch active fwd-asic resource feature-id-mapping",
            "001_features",
            "CATCHALL_INGRESS",
            "features/1",
        ),
        (
            "switch active fwd-asic resource utilization feature 100",
            "001_ipsec",
            "IPSEC",
            "features/100/0/feature",
        ),
        (_NPU + "41 prbs_cmd 1", "001_transmit", "MODE(1)", "mode"),
    ],
)
def test_placeholders(
    runtime: Muninn, command: str, case: str, before: str, path: str
) -> None:
    """Omit missing values while preserving their containing sections."""
    after = {"SkipF-0": "SkipF---", "MODE(1)": "MODE(--)"}.get(before, "--")
    data = _capture(command, case).replace(before, after, 1)
    row = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    *parents, key = path.split("/")
    for parent in parents:
        row = row[parent]
    assert key not in row


def test_resource_check(runtime: Muninn) -> None:
    """IDs retain leading zeroes even when the comparison status is absent."""
    command = "switch 1 fwd-asic abstraction print-resource-handle 0x7cfe2c851628 0"
    data = _capture(command, "001_port").replace("ref_count:1", "ref_count:--")
    data = data.replace("HORIZON_ID value 0 Pass", "HORIZON_ID value 007")
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)
    assert "ref_count" not in result
    assert result["instances"]["3"]["LEAD_PORT_SPLIT_HORIZON_ID"] == {"value": "007"}


def test_bad_packet_offset(runtime: Muninn) -> None:
    """Packet trace criteria must contain hexadecimal values."""
    directory = next(_BASE.glob("show_platform_hardware_fed_*_forward_interface_*"))
    command = (directory / "command.txt").read_text().strip()
    data = (directory / "001_remote/input.txt").read_text()
    with pytest.raises(ParseError, match="Packet offset"):
        runtime.parse(
            OS.CISCO_IOSXE, command, data.replace("offset : 00", "offset : bad-row")
        )


def test_cam_names(runtime: Muninn) -> None:
    """Keep the table column distinct from the subtype even without a gap."""
    command = "active " + _TCAM + " 0"
    data = (
        _capture(command, "001_cam")
        .replace("Mac Address Table      EM", "LongTableNameNoSpaceNowEM", 1)
        .replace("Security Association", "TCAM Security Assoc.")
        .replace("CTS Cell Matrix/VPN", "Multicast Matrix/VPN")
    )
    tables = runtime.parse(OS.CISCO_IOSXE, _FED + command, data)["asics"]["0"]
    assert tables["LongTableNameNoSpaceNow"]["EM"]["I"]["used"] == 53
    assert tables["TCAM Security Assoc."]["TCAM"]["I"]["used"] == 4
    assert tables["Multicast Matrix/VPN Label"]["TCAM"]["O"]["used"] == 1


@pytest.mark.parametrize(
    ("command", "case", "before", "duplicate"),
    [
        (_MAC, "001_mac", "get_an_enabled = FALSE", "get_an_enabled = --"),
        (_MAC, "001_mac", "RX legal bytes :", "RX legal bytes : --"),
        (
            "switch active fwd-asic resource utilization feature 100",
            "001_ipsec",
            "RSC_SI",
            "RSC_SI   --",
        ),
        (
            "switch active forward last summary",
            "001_egress",
            "flags     =",
            "flags = --",
        ),
        ("switch active forward last summary", "001_egress", "Vlan    ", "Vlan : --"),
    ],
)
def test_duplicate_placeholder(
    runtime: Muninn, command: str, case: str, before: str, duplicate: str
) -> None:
    """An omitted reading still counts as a printed field for duplicate checks."""
    data = _capture(command, case).replace(before, duplicate + "\n" + before, 1)
    with pytest.raises(ParseError):
        runtime.parse(OS.CISCO_IOSXE, _FED + command, data)


def test_packet_bytes(runtime: Muninn) -> None:
    """Keep leading zeroes in a quoted packet payload."""
    command = "switch active forward last summary"
    data = _capture(command, "002_ingress")
    payload = next(line for line in data.splitlines() if "load " in line)
    result = runtime.parse(
        OS.CISCO_IOSXE, _FED + command, data.replace(payload, "load = '00'")
    )
    assert result["input_packet_details"]["Raw"]["load"] == "00"


def test_acl_mask(runtime: Muninn) -> None:
    """Separate an unavailable mask from damaged hexadecimal data."""
    command = "switch active fwd-asic resource tcam table nfl_acl format 0"
    data = _capture(command, "001_catchall").split("Mask1 ")[0] + "Mask1 "
    result = runtime.parse(OS.CISCO_IOSXE, _FED + command, data + "--")
    region = result["asics"]["0"]["INGRESS_NFL_CATCHALL"]
    assert region["entries"]["5"]["224"]["masks"] == {}
    with pytest.raises(ParseError, match="Mask1"):
        runtime.parse(OS.CISCO_IOSXE, _FED + command, data + "00f00000::")
