"""Edge cases for IOS-XE platform software commands."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_PREFIX = "show platform software "


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / (_PREFIX + command).replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("matm switch active r0 table", "MAT_IND"),
        ("monitor session 1", "ERSPAN Dst Ip:"),
        ("monitor session 1", "Prev type:"),
        ("monitor session 1", "Ingress Local Src Ports:"),
        ("monitor session 1", "SrcSess:"),
        ("mpls fp active eos", "0x1d,0x1e"),
        ("nat fp active cpp-stats", "Flow entries"),
        ("nat fp active interface", "QFP handle:"),
        ("nat fp active mapping dynamic", "Pool name:"),
        ("nat fp active mapping static", "Route-map name:"),
        ("nat fp active pool", "Start:"),
        ("node cluster-manager switch active B0 local", "MAC address is"),
        ("node cluster-manager switch active B0 node 2", "Node status is"),
        (
            "process database resource-manager switch active r0 summary",
            "table repl_toc",
        ),
        ("process list fp active", "kthreadd"),
        ("process list F0 name fman", "Group id"),
        ("process list FP active name fman_fp_image", "Status"),
    ],
)
def test_unreadable_or_repeated_row(runtime: Muninn, command: str, marker: str) -> None:
    """Report the offending line even when other entries parse successfully."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    for extra in ("unreadable row", row):
        edited = output.replace(row, f"{row}\n{extra}", 1)
        with pytest.raises(ParseError) as error:
            runtime.parse("iosxe", _PREFIX + command, edited)
        assert extra.strip() in str(error.value)


def test_down_node(runtime: Muninn) -> None:
    """Keep a down node even when its identity and role are absent."""
    command = "node cluster-manager switch active B0 node 2"
    output = _capture(command).partition("Node Sudi")[0].replace("_UP", "_DOWN")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["nodes"]["2"] == {
        "node_status": "NODE_STATUS_DOWN",
        "tunnel_status": "NODE_TUNNEL_DOWN",
    }


def test_same_mapping_in_two_vrfs(runtime: Muninn) -> None:
    """An ID reused in another VRF must preserve both mappings."""
    command = "nat fp active mapping static"
    output = _capture(command)
    block = output[output.index("Mapping id:") :]
    result = runtime.parse(
        "iosxe", _PREFIX + command, output + block.replace("green", "blue")
    )
    assert set(result["vrfs"]) == {"green", "blue"}
    with pytest.raises(ParseError, match="Mapping id: 1"):
        runtime.parse("iosxe", _PREFIX + command, output + block)


def test_translation_total_placeholder(runtime: Muninn) -> None:
    """A missing total does not change the reported translations."""
    command = "nat fp active translation"
    output = _capture(command)
    result = runtime.parse("iosxe", _PREFIX + command, output)
    edited = output.replace("translations: 8", "translations: N/A")
    assert runtime.parse("iosxe", _PREFIX + command, edited) == {
        "translations": result["translations"]
    }


def test_invalid_interface_handle(runtime: Muninn) -> None:
    """Keep the interface name in errors about its handle."""
    command = "nat fp active interface"
    output = _capture(command).replace("handle: 10", "handle: invalid")
    with pytest.raises(ParseError) as error:
        runtime.parse("iosxe", _PREFIX + command, output)
    assert "Name: GigabitEthernet0/0/2, Inteface handle: invalid" in str(error.value)


def test_released_translation_aliases(runtime: Muninn) -> None:
    """Preserve tolerance of extra details and repeated rows on all aliases."""
    command = _PREFIX + "nat fp active translation"
    output = _capture("nat fp active translation")
    row = output.splitlines()[1]
    edited = output.replace(row, f"{row}\n{row}\n  Extra info: active")
    expected = runtime.parse("iosxe", command, output)
    for alias in (
        command,
        "show ip nat translations",
        "show platform nat translations active",
    ):
        assert runtime.parse("iosxe", alias, edited) == expected


def test_sparse_matm(runtime: Muninn) -> None:
    """Keep aging in its own column when the count and pointer are blank."""
    command = "matm switch active r0 table"
    output = _capture(command).replace("5    300  OM: 0x348027c558", "     300")
    output = output.replace("MAT_VLAN", "MAT_LONG_TABLE\n        ", 1)
    output = output.replace("OM: 0x34803a3e30", "N/A")
    tables = runtime.parse("iosxe", _PREFIX + command, output)["tables"]
    assert tables["MAT_VLAN"]["10"] == {"num_mac": 2, "aging": 300}
    assert tables["MAT_LONG_TABLE"]["1"] == {"aging": 300}


def test_monitor_continuation(runtime: Muninn) -> None:
    """Continue a list across lines and omit unavailable session identifiers."""
    command = "monitor session 1"
    output = _capture(command).replace(
        "Fif1/0/7", "Fif1/0/7\n                     Gi1/0/3"
    )
    output = output.replace("FED Session 0", "FED Session not set").replace(
        "1251", "(null)"
    )
    session = runtime.parse("iosxe", _PREFIX + command, output)["sessions"]["1"]
    assert session["ingress_source_ports"] == [
        "FiftyGigabitEthernet1/0/7",
        "GigabitEthernet1/0/3",
    ]
    assert "fed_session" not in session
    assert "tunnel_id" not in session["erspan"]


def test_partial_eos_choice(runtime: Muninn) -> None:
    """Missing path and hardware details must not consume the following choice."""
    command = "mpls fp active eos"
    output = _capture(command).replace("Next Object Index: 0x1d,0x1e", "")
    output = output.replace("0x5c4b794d95b0 (created)", "not set (pending)")
    edited = "\n".join(
        line for line in output.splitlines() if "aom id: 167" not in line
    )
    choices = runtime.parse("iosxe", _PREFIX + command, edited)["choices"]
    assert choices["0x22"] == {
        "number_of_paths": 2,
        "next_object_types": ["OBJ_LABEL", "OBJ_LABEL"],
    }
    assert choices["0x25"]["cpp_status"] == "pending"
    assert "cpp_handle" not in choices["0x25"]


@pytest.mark.parametrize(
    ("suffix", "value", "key"),
    [
        ("interface", "Inteface handle: 10", "interface_handle"),
        ("interface", "Static-host allowed: No", "static_host_allowed"),
        ("interface", "QFP handle: 9", "qfp_handle"),
        ("mapping dynamic", "Pool id: 2", "pool_id"),
        ("mapping static", "Local port: 0", "local_port"),
        ("pool", "Last refcount value: 1", "last_refcount_value"),
    ],
)
def test_blank_nat_field(runtime: Muninn, suffix: str, value: str, key: str) -> None:
    """A blank final value affects only its own field."""
    command = "nat fp active " + suffix
    output = _capture(command)
    expected = runtime.parse("iosxe", _PREFIX + command, output)
    root = expected["vrfs"]["green"] if "vrfs" in expected else expected
    entry = next(iter(next(iter(root.values())).values()))
    del entry[key]
    edited = output.replace(value, value.partition(":")[0] + ":", 1)
    assert runtime.parse("iosxe", _PREFIX + command, edited) == expected


def test_sparse_database(runtime: Muninn) -> None:
    """Keep Cur and the OID source when Records and Mode are blank."""
    command = "process database resource-manager switch active r0 summary"
    output = (
        _capture(command)
        .replace("16          en", "            en")
        .replace("expl", "", 1)
    )
    output = output.replace(
        "repl_toc", "long_resource_manager_table_name\n              "
    )
    tables = runtime.parse("iosxe", _PREFIX + command, output)["tables"]
    assert tables["0xec8f57c8c8ec0770bfdb5060df3e6cff"] == {
        "name": "long_resource_manager_table_name",
        "cur": "en",
        "oid_src": "0x00000000000000000000000000000000",
        "table_type": "tbl_toc",
    }


def test_sparse_processes(runtime: Muninn) -> None:
    """Preserve aligned blanks, long names, and shifted complete rows."""
    command = "process list fp active"
    output = _capture(command).replace("0         1  S", "          1  S", 1)
    output = output.replace("13844", "").replace("systemd", "one two")
    output = output.replace("kthreadd", "long_process_name_that_wraps\n        ")
    output = output.replace("I                0", "Idle                0", 1)
    processes = runtime.parse("iosxe", _PREFIX + command, output)["processes"]
    assert processes["1"] == {
        "name": "one two",
        "group_id": 1,
        "status": "S",
        "priority": 20,
    }
    assert processes["2"]["name"] == "long_process_name_that_wraps"
    assert processes["3"]["status"] == "Idle"


def test_process_name_with_spaces(runtime: Muninn) -> None:
    """Keep the whole printed process name."""
    command = "process list F0 name fman"
    output = _capture(command).replace("fman_rp", "fman rp")
    processes = runtime.parse("iosxe", _PREFIX + command, output)["processes"]
    assert processes["5116"]["name"] == "fman rp"
