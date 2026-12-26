"""Additional checks for IOS-XE QFP feature reports."""

import re
from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import EmptyOutputError, ParseError
from muninn.parsers.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics import (  # noqa: E501
    QfpAlgStatisticsParser,
)

_PREFIX = "show platform hardware qfp active feature "


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / (_PREFIX + command).replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "before", "after"),
    [
        ("aic imap policy all", "4237968", "malformed"),
        ("aic imap policy last", "1593", "14352465"),
        ("aic smtp sig-table current", "Sig id: 3", "Sig id: 2"),
        ("alg statistics", "FTP pool", "SIP pool"),
        ("alg statistics dns", "dns response:", "dns query:"),
        ("alg statistics imap", "free 18", "free ?"),
        ("alg statistics msrpc", "BIND packets: 1", "BIND packets: bad"),
        ("alg statistics sip", "Ack:                   0", "Ack: bad"),
        ("alg statistics sip", "Prack:              0 -> 200-OK:", "Prack: 0 -> bad:"),
        ("alg statistics sunrpc", "CallIt: 0", "CallIt: bad"),
        ("alg statistics sunrpc", "VFRed packets: 0", "Total pkts passed inspection:7"),
        ("appqoe stats", "260453790/152027769035", "260453790/bad"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, before: str, after: str) -> None:
    """Malformed rows and duplicate keys surface in the error."""
    output = _capture(command)
    assert before in output
    with pytest.raises(ParseError, match=re.escape(after)):
        runtime.parse("ios-xe", _PREFIX + command, output.replace(before, after))


def test_sparse_policy_tables(runtime: Muninn) -> None:
    """Keep flags aligned even when a label or final column is blank."""
    command = "aic imap policy all"
    output = _capture(command).replace("23 ", "   ") + "\n123           42\n"
    result = runtime.parse("ios-xe", _PREFIX + command, output)
    assert result["policies"] == {
        "4237968": {"dirty_flag": False},
        "123": {"label": 42},
    }

    command = "aic imap policy last"
    output = _capture(command).replace("Cg id: 4237968", "Cg id: --").replace(" 20", "")
    result = runtime.parse("ios-xe", _PREFIX + command, output)
    assert "cg_id" not in result
    assert result["classes"] == {"14352465": {}, "1593": {"actions": 0}}


def test_alg_columns(monkeypatch: pytest.MonkeyPatch) -> None:
    """A direct call can see LOGIN as the primary registration before discovery."""
    command = "alg statistics"
    monkeypatch.setattr(
        QfpAlgStatisticsParser, "command", _PREFIX + command + " login clear"
    )
    output = _capture(command).replace(
        "DNS         2                0                0",
        "DNS         2                                 7",
    )
    output = output.replace("NETBIOS-DGM ", "LONG-PROTOCOL-NAME\n            ")
    output = output.replace(
        "FTP pool                   0", "FTP pool                    "
    )
    output = output.replace(
        "SCCP pool                  0                160",
        "SCCP pool                  3",
    )
    result = QfpAlgStatisticsParser.parse(output)
    assert result["alg_counters"]["DNS"] == {"cntrl_pkt": 2, "parser_no_act": 7}
    assert result["alg_counters"]["LONG-PROTOCOL-NAME"]["parser_no_act"] == 0
    assert result["alg_chunk_pool"]["FTP pool"] == {"free_entries": 640}
    assert result["alg_chunk_pool"]["SCCP pool"] == {"used_entries": 3}


@pytest.mark.parametrize("procedures", ["", "Procedures - GetPort: 1"])
def test_sunrpc_procedures(runtime: Muninn, procedures: str) -> None:
    """Global counters stay separate from packet types with a short procedure list."""
    command = "alg statistics sunrpc"
    output = re.sub(r"Procedures - .*", procedures, _capture(command))
    info = runtime.parse("ios-xe", _PREFIX + command, output)["global_info"]
    assert info["counters"]["RPCBIND (V3/V4)"] == 0
    assert info.get("procedures") == ({"GetPort": 1} if procedures else None)


def test_single_dirty_bit(runtime: Muninn) -> None:
    """A single dirty-bit check still belongs to its group."""
    command = "alg statistics imap"
    output = re.sub(r"dirty-bit - .*", "dirty-bit - new session: 3", _capture(command))
    result = runtime.parse("ios-xe", _PREFIX + command, output)
    assert result["reset_session"]["dirty_bit"] == {"new session": 3}


def test_sip_partial_output(runtime: Muninn) -> None:
    """Keep a reported call ID and reject a bare statistics heading."""
    command = "alg statistics sip l7data callid call-id-1"
    output = _capture(command).splitlines()[0]
    assert runtime.parse("ios-xe", _PREFIX + command, output) == {
        "call_id": "call-id-1"
    }
    command = "alg statistics sip"
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", _PREFIX + command, _capture(command).splitlines()[3])


def test_node_state(runtime: Muninn) -> None:
    """Keep unfamiliar states and omit only the missing half of a pair."""
    output = _capture("appqoe stats").replace("Green", "Draining")
    output = output.replace("key 0x0301", "key not set").replace(
        "260453790/164529550955", "-/164529550955"
    )
    output = output.replace("260453790/152027769035", "N/A/152027769035")
    result = runtime.parse("ios-xe", _PREFIX + "appqoe stats", output)
    node = result["sngs"]["0"]["0"]
    assert node["state"] == "Draining"
    assert "key" not in node
    assert node["appnav_stats"]["toSN"] == {"second": 164529550955}
    assert node["sdvt_packet_stats"]["Divert"] == {"bytes": 152027769035}


def test_repeated_index(runtime: Muninn) -> None:
    """The same SN index can occur in separate groups, but only once per group."""
    output = _capture("appqoe stats sng 1 all")
    result = runtime.parse(
        "ios-xe",
        _PREFIX + "appqoe stats sng 1 all",
        output.replace("SNG: 1", "SNG: --"),
    )
    assert "1" in result["sngs"]
    node = output[output.index("SNG: 1") : output.index("SN Index [Default]")]
    command = _PREFIX + "appqoe stats all"
    output = output.replace("stats sng 1 all", "stats all")
    other = node.replace("SNG: 1", "SNG: 2").replace("sng 1", "sng 2")
    marker = "SN Index [Default]"
    result = runtime.parse("ios-xe", command, output.replace(marker, other + marker))
    assert result["sngs"]["1"]["1"] == result["sngs"]["2"]["1"]
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("ios-xe", command, output.replace(marker, node + marker))


def test_login_clear(runtime: Muninn) -> None:
    """Only the complete unsupported-statistics reply is empty."""
    command = _PREFIX + "alg statistics login clear"
    output = f"{command}\nThis ALG doesn't support displaying statistics.\n"
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", command, output)
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", command, f"R1#{output}R1#\n")
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", command, output + "unexpected row\n")
