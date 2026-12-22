"""Regression coverage for IOS-XE link security and StackWise Virtual."""

import json
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_FIXTURES = Path(__file__).parent / "parsers/iosxe"
_DAD = "show stackwise-virtual dual-active-detection"


@pytest.mark.parametrize(
    ("command", "header"),
    [
        ("show macsec summary", "Interface  Transmit SC  Receive SC"),
        (
            "show macsec summary",
            "MACsec Capable Interface   Extension   Installed Rx SC\n-----\n"
            "MACsec Enabled Interface  Receive SC   VLAN",
        ),
        ("show macsec status interface Gi1/0/1", "Capabilities:\nTransmit SC:"),
        (
            "show macsec statistics interface Gi1/0/1",
            "MACsec Statistics for Gi1/0/1\n SecY Counters",
        ),
        ("show mka statistics", "MKA Global Statistics\n=====\nMKA Session Totals"),
        (
            "show mka policy",
            "Policy KS DP CO SAKR ICVIND Cipher Interfaces\n"
            "Name Prio OLPL Suite(s) Applied\n===",
        ),
        (
            "show mka sessions",
            "Interface Local-TxSCI Policy-Name Inherited Key-Server\n"
            "Port-ID Peer-RxSCI MACsec-Peers Status CKN\n====",
        ),
        ("show mka sessions detail", "MKA Detailed Status for MKA Session\n===="),
        (
            "show mka sessions interface Gi1/0/1 detail",
            "MKA Detailed Status for MKA Session\n====",
        ),
        ("show stackwise-virtual link", "Switch SVL Ports Link-Status Protocol-Status"),
        ("show stackwise-virtual neighbors", "Switch SVL Local Port Remote Port"),
        ("show stackwise-virtual bandwidth", "Switch Bandwidth\n--- ---"),
        (_DAD, "Dual-Active-Detection Configuration:\nSwitch Dad port Status"),
        (
            _DAD + " pagp",
            "Channel group 8\nDual-Active Partner Partner Partner\n"
            "Port Detect Capable Name Port Version",
        ),
    ],
)
def test_no_rows(command: str, header: str) -> None:
    """Empty tables and inactive features are distinct from a parse failure."""
    runtime = Muninn()
    feature = command.split()[1]
    for reply in (header, f"% {feature} is not running", f"{feature} not active"):
        with pytest.raises(EmptyOutputError):
            runtime.parse("ios-xe", command, reply)
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", command, header + "\nunrecognized output")


def test_svl_flags_only() -> None:
    """The SVL flag legend can precede an empty table."""
    path = _FIXTURES / "show_stackwise-virtual_link/001_basic/input.txt"
    with pytest.raises(EmptyOutputError):
        Muninn().parse(
            "ios-xe",
            "show stackwise-virtual link",
            path.read_text().split("1       1")[0],
        )


def test_missing_remote_on_first_port() -> None:
    """A blank remote column must not lose the switch or subsequent rows."""
    path = _FIXTURES / "show_stackwise-virtual_neighbors/001_basic/input.txt"
    reply = path.read_text().replace("HundredGigE2/1/0/23", "", 1)
    ports = Muninn().parse("ios-xe", "show stackwise-virtual neighbors", reply)[
        "switches"
    ]["1"]["ports"]
    assert ports["HundredGigabitEthernet1/1/0/19"] == {}
    assert (
        ports["HundredGigabitEthernet1/5/0/17"]["remote_port"]
        == "HundredGigabitEthernet2/1/0/24"
    )


def test_policy_continuation() -> None:
    """A wrapped XPN suite and applied ports can share a continuation."""
    path = _FIXTURES / "show_mka_policy/002_default_with_custom_policies/input.txt"
    reply = path.read_text().replace("GCM-AES-256\n", "GCM-AES-XPN-256 Gi1/0/7\n", 1)
    entry = Muninn().parse("ios-xe", "show mka policy", reply)["policies"][
        "DEFAULT POLICY"
    ]
    assert entry["cipher_suites"] == ["GCM-AES-128", "GCM-AES-XPN-256"]
    assert entry["interfaces_applied"] == ["GigabitEthernet1/0/7"]


def test_sparse_statistics() -> None:
    """Missing counters must not be learned as successful zero counts."""
    path = _FIXTURES / "show_macsec_statistics_interface/001_basic/input.txt"
    reply = "\n".join(
        line
        for line in path.read_text().splitlines()
        if "Bad Tag" not in line and "Late" not in line
    )
    data = Muninn().parse(
        "ios-xe", "show macsec statistics interface Te0/0/4.20", reply
    )
    assert "ingress_bad_tag_pkts" not in data["secy_counters"]
    assert "in_pkts_late" not in next(iter(data["receive_sa_counters"].values()))


def test_multiple_sessions_per_interface() -> None:
    """Distinct virtual ports on one physical interface must both survive."""
    path = _FIXTURES / "show_mka_sessions/002_two_sessions_no_peer/input.txt"
    reply = (
        path.read_text()
        .replace("Hu1/0/3.5", "Hu1/0/3  ")
        .replace("Hu1/0/3.6", "Hu1/0/3  ")
    )
    sessions = Muninn().parse("ios-xe", "show mka sessions", reply)["sessions"]
    assert list(sessions) == ["HundredGigabitEthernet1/0/3"]
    assert set(next(iter(sessions.values()))["by_port"]) == {"139", "140"}


@pytest.mark.parametrize(
    "command",
    [
        "show mka session detail",
        "show mka sessions details",
        "show mka sessions interface Twe1/0/5 detail",
    ],
)
def test_mka_detail_command_forms(command: str) -> None:
    """Every form of the command prints the same layout."""
    path = _FIXTURES / "show_mka_sessions_detail/003_primary_and_fallback_key"
    data = Muninn().parse("ios-xe", command, (path / "input.txt").read_text())
    assert data == json.loads((path / "expected.json").read_text())


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("CAK Name (CKN)........... 20", "CAK Name (CKN)........... 10"),
        ("CAK Name (CKN)........... 20", "CAK Name (CKN)..........."),
        ("Interface Name........... TwentyFiveGigE1/0/5", ""),
        ("\n\n\nMKA Detailed Status for MKA Session", ""),
        ("ecdd.240f.d805/040a", ""),
        ("FIRST-SAK (0)", "FIRST-SAK"),
    ],
)
def test_mka_detail_never_drops_data(old: str, new: str) -> None:
    """Sessions, peers and keys that cannot be told apart or read must fail."""
    path = _FIXTURES / "show_mka_sessions_detail/003_primary_and_fallback_key/input.txt"
    reply = path.read_text()
    assert old in reply
    with pytest.raises(ParseError):
        Muninn().parse("ios-xe", "show mka sessions detail", reply.replace(old, new, 1))


def test_mka_detail_two_interfaces() -> None:
    """Sessions with the same CKN on different interfaces are kept apart."""
    path = _FIXTURES / "show_mka_sessions_detail/001_rekeyed_subinterface/input.txt"
    reply = path.read_text()
    second = reply.replace("GigabitEthernet0/0/1.101", "GigabitEthernet0/0/1.102")
    data = Muninn().parse("ios-xe", "show mka sessions detail", reply + second)
    assert {name: list(keys) for name, keys in data["sessions"].items()} == {
        "GigabitEthernet0/0/1.101": ["01"],
        "GigabitEthernet0/0/1.102": ["01"],
    }


def test_pagp_multiple_groups() -> None:
    """Partner names can repeat across ports and groups."""
    path = _FIXTURES / (
        "show_stackwise-virtual_dual-active-detection_pagp/001_channel_group/input.txt"
    )
    reply = path.read_text().replace("Fo2/", "Channel group 12\nFo2/")
    groups = Muninn().parse("ios-xe", _DAD + " pagp", reply)["channel_groups"]
    assert list(groups["11"]) == ["FortyGigabitEthernet1/1/0/17"]
    assert list(groups["12"]) == ["FortyGigabitEthernet2/1/0/21"]


def test_status_without_channels() -> None:
    """A capabilities section cannot establish a channel state or replay window."""
    path = _FIXTURES / "show_macsec_status_interface/001_basic/input.txt"
    reply = path.read_text().split("  Replay Window:")[0]
    data = Muninn().parse("ios-xe", "show macsec status interface Te1/0/6", reply)
    assert data["cipher"] == "GCM-AES-256"
    assert "replay_window" not in data
    assert "transmit_sc" not in data
    assert "receive_sc" not in data


def test_summary_separators() -> None:
    """A separator containing spaces must not be read as channel counters."""
    path = _FIXTURES / "show_macsec_summary/002_interface_summary/input.txt"
    reply = path.read_text().replace("Te1/0/6", "----   ----    ----\nTe1/0/6")
    data = Muninn().parse("ios-xe", "show macsec summary", reply)
    assert len(data["summary_interfaces"]) == 2
