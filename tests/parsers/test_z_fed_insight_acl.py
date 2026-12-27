"""Exercise FED Insight ACL command boundaries and edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_FED = "show platform hardware fed "
_SWITCH = _FED + "switch standby fwd-asic insight "


def _capture(name: str, case: str = "*") -> str:
    (path,) = _ROOT.glob(
        f"show_platform_hardware_fed_*_insight_{name}/{case}/input.txt"
    )
    return path.read_text()


def test_repeated_actions(runtime: Muninn) -> None:
    """Keep repeated actions and matches even when the two columns differ in length."""
    lines = _capture("acl_table_rules_1321").splitlines()
    block = lines[6:10]
    block[0] = block[0].replace("| 0 ", "|   ")
    lines[12:12] = block
    cmd = _FED + "standby fwd-asic insight acl_table_rules(1321)"
    rule = runtime.parse("iosxe", cmd, "\n".join(lines))["rules"]["0"]
    assert rule["match_keys"] == [rule["match_keys"][0]] * 2
    assert [a["action_type"] for a in rule["actions"]] == [
        "DROP",
        "COUNTER",
        "SUPPRESS_MAC_LEARNING",
        "DROP",
        "COUNTER",
    ]


@pytest.mark.parametrize("bad", ["broken row", "| missing columns |"])
def test_invalid_row(runtime: Muninn, bad: str) -> None:
    """Report the offending row even between valid entries."""
    lines = _capture("acl_group_details").splitlines()
    lines.insert(5, bad)
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", _SWITCH + "acl_group_details", "\n".join(lines))
    assert bad in str(exc.value)


def test_invalid_continuation(runtime: Muninn) -> None:
    """A mislabeled mask cannot silently disappear."""
    output = _capture("ip_source_guard_acl", "001_dual_stack").replace(
        "Mask :", "Bad :"
    )
    with pytest.raises(ParseError, match="Bad :"):
        runtime.parse("iosxe", _SWITCH + "ip_source_guard_acl(devid=0)", output)


def test_duplicate_acl(runtime: Muninn) -> None:
    """An ACL can occur in different groups, but only once within a group."""
    output = _capture("acl_group_details").replace("713", "711")
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("iosxe", _SWITCH + "acl_group_details", output)


def test_trap_flags(runtime: Muninn) -> None:
    """Direction is open-ended, while the flag columns are strictly boolean."""
    output = _capture("s1_trap_status").replace("EGRESS", "BOTH").replace("False", "--")
    cmd = _SWITCH + "s1_trap_status()"
    trap = runtime.parse("iosxe", cmd, output)["traps"]["ETHERNET_ACL_DROP"]
    assert trap["direction"] == "BOTH"
    assert "skip_p2p" not in trap
    with pytest.raises(ParseError, match="invalid-flag"):
        runtime.parse("iosxe", cmd, output.replace("True", "invalid-flag"))


@pytest.mark.parametrize(
    "query",
    [
        "sanet_client_definition",
        "sanet_client_definition()",
        "sanet_client_definition(1)",
        "sanet_client_acl",
        "sanet_client_acl()",
        "sanet_client_acl(1225)",
        "ip_source_guard_def",
        "ip_source_guard_def(devid=2)",
    ],
)
def test_single_match(runtime: Muninn, query: str) -> None:
    """Only one pattern can own each bare, empty, or filtered command."""
    assert len(runtime.registry.get_parser_candidates("iosxe", _SWITCH + query)) == 1


@pytest.mark.parametrize(
    "query",
    [
        "sdk_objects()",
        "s1_trap_status(1)",
        "acl_table_def",
        "ip_source_guard_def()",
        "acl_table_rules(1|include)",
        "npl_summary_diff()",
    ],
)
def test_unsupported_forms(runtime: Muninn, query: str) -> None:
    """Reject unlisted arguments and pipes."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", _SWITCH + query)


@pytest.mark.parametrize("value", ["TRUE", "['OID':'1322']"])
def test_bad_action_data(runtime: Muninn, value: str) -> None:
    """An invalid typed action retains its input row in the error."""
    output = _capture("acl_table_rules_1321").replace(value, "invalid")
    with pytest.raises(ParseError, match="action-data: invalid"):
        runtime.parse("iosxe", _SWITCH + "acl_table_rules(1321)", output)


def test_sparse_sgt_columns(runtime: Muninn) -> None:
    """Keep SGT and VALID in position even without totals or serial numbers."""
    output = _capture("ipv4_sgt_mapping_devid_0").replace(
        "Total IPv4-SGT EM entries = 4", ""
    )
    output = output.replace("0      30.", "--     30.").replace("4     1", "      1")
    output = output.replace("5     1", "5      ")
    result = runtime.parse("iosxe", _SWITCH + "ipv4_sgt_mapping(devid=0)", output)
    assert "total_em_entries" not in result
    hosts = result["em"]["0"]
    assert hosts["30.0.0.2"]["32"] == {"valid": "1"}
    assert hosts["30.0.0.3"]["32"] == {"sno": 1, "sgt": 5}


def test_zero_sgt_entries(runtime: Muninn) -> None:
    """Distinguish an explicit zero from a filtered section."""
    output = _capture("ipv6_sgt_mapping_devid_0_ipv6_address_in_30_2").replace(
        "LPM entries = 4", "LPM entries = 0"
    )
    result = runtime.parse("iosxe", _SWITCH + "ipv6_sgt_mapping(devid=0)", output)
    assert result["lpm"] == {}


def test_guard_without_legend_or_mask(runtime: Muninn) -> None:
    """A placeholder on the mask row must not overwrite the address."""
    output = _capture("ip_source_guard_acl", "001_dual_stack")
    output = output[output.index("+--") :].replace("Mask : 255.255.255.255", "--")
    rule = runtime.parse("iosxe", _SWITCH + "ip_source_guard_acl", output)["rules"][
        "15"
    ]
    assert rule["ipv4_sip"] == "100.200.0.4"
    assert "ipv4_sip_mask" not in rule


def test_sanet_placeholders(runtime: Muninn) -> None:
    """A missing labeled action leaves the following labels intact."""
    output = _capture("sanet_client_acl").replace("DROP: false", "--")
    rule = runtime.parse("iosxe", _SWITCH + "sanet_client_acl()", output)["policies"][
        "1225"
    ]["0"]
    assert "drop" not in rule
    assert rule["ipv4_client_policy_applied"] is False


def test_optional_mask_legend(runtime: Muninn) -> None:
    """The client rows are independent of the mask legend."""
    output = _capture("sanet_accsec_client_table").replace("0xfff", "--")
    cmd = _SWITCH + "sanet_accsec_client_table()"
    result = runtime.parse("iosxe", cmd, output)
    assert result["mask_types"]["V"] == {"field": "Vid"}
    assert runtime.parse("iosxe", cmd, output.split("Mask type")[0]) == {
        "ports": result["ports"]
    }


def test_missing_monitor_flag(runtime: Muninn) -> None:
    """NONE is a placeholder in the boolean monitor column."""
    output = _capture("s1_sec_groups_matrix_map_status_devid_0")
    cmd = _SWITCH + "s1_sec_groups_matrix_map_status(devid=0)"
    result = runtime.parse("iosxe", cmd, output.replace("True", "NONE"))
    assert "monitor_mode" not in result["ip_versions"]["IPV4"]["20"]["10"]
    with pytest.raises(ParseError, match="Auto"):
        runtime.parse("iosxe", cmd, output.replace("True", "Auto"))


def test_acl_without_cookie(runtime: Muninn) -> None:
    """Omitting the cookie label leaves the ACL identifier intact."""
    output = _capture("acl_table_rules_1321").replace(", acl-cookie : ", "")
    result = runtime.parse("iosxe", _SWITCH + "acl_table_rules(1321)", output)
    assert result["acl_oid"] == "1321"
    assert "acl_cookie" not in result


def test_sparse_npl_comparison(runtime: Muninn) -> None:
    """The second file's lengths must not shift into a blank first column."""
    output = _capture("npl_summary_diff_f1_f2").replace("(12,)", "     ")
    cmd = _SWITCH + 'npl_summary_diff("f1","f2")'
    result = runtime.parse("iosxe", cmd, output.rstrip()[:-1])
    assert result["tables"]["ipv4_vrf_dip_em_table"] == {
        "length_subtables_f2": [13],
        "nb_subtables_f1": 1,
    }


@pytest.mark.parametrize("wrap", ["", "\n"])
def test_full_npl_name(runtime: Muninn, wrap: str) -> None:
    """A full-width table name can touch the tuple or wrap."""
    output = _capture("npl_summary_diff_f1_f2")
    name = "x" * output.splitlines()[2].index("length_subtables_f1")
    output = (
        output[: output.index("ipv4_vrf")]
        + name
        + wrap
        + output[output.index("(12,)") :]
    )
    result = runtime.parse("iosxe", _SWITCH + 'npl_summary_diff("f1","f2")', output)
    assert result["tables"][name]["length_subtables_f1"] == [12]


def test_npl_optional_data(runtime: Muninn) -> None:
    """Keep the method reference across wrapping changes and omit missing fields."""
    output = _capture("npl_table_dot1x_client_table")
    cmd = _SWITCH + "npl_table('dot1x_client_table')"
    expected = runtime.parse("iosxe", cmd, output)["locations"]["0x0"]
    output = output.replace("\n      of <", " of <").replace("vid: =0x0", "vid: =--")
    output = output.replace("- # 1", "- # --").split("  mask:")[0]
    output += "  value:\n    action: -"
    entry = runtime.parse("iosxe", cmd, output)["locations"]["0x0"]
    del expected["key"]["vid"]
    assert entry == {"key": expected["key"]}


def test_sparse_sdk_objects(runtime: Muninn) -> None:
    """Keep a wrapped interface and omit missing references and numbers."""
    output = _capture("sdk_objects_identity_client_policy", "001_interface")
    output = output.replace("Gi1/0/21", "GigabitEther\nnet1/0/21").replace(
        "- # 1", "- # --"
    )
    cmd = _SWITCH + "sdk_objects('identity_client_policy')"
    result = runtime.parse("iosxe", cmd, output.replace("oid=0x0", "oid=--"))
    assert result["objects"]["0x225"] == {
        "cookie": "GigabitEthernet1/0/21",
        "device": {"object_type": "device"},
    }
    output = "\n".join(line for line in output.splitlines() if "device:" not in line)
    assert "device" not in runtime.parse("iosxe", cmd, output)["objects"]["0x225"]
