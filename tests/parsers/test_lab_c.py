"""Exercise IOS-XR path boundaries and malformed rows in captured replies."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_POLICY = "show segment-routing traffic-eng policy detail"
_PCE = "show pce lsp detail"
_FRR = "show isis fast-reroute detail"
_TE = "show mpls traffic-eng tunnels"


def _capture(command: str, case: str) -> str:
    folder = Path(__file__).parent / "cisco_iosxr" / command.replace(" ", "_")
    return (folder / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "before", "after"),
    [
        (_POLICY, "001_lsps", "SID[0]", "SID[bad]"),
        (_POLICY, "001_lsps", "SID[0]", "bad[0]"),
        (_POLICY, "001_lsps", "LSP[0]", "LSP[bad]"),
        (_POLICY, "001_lsps", "LSP[0]:\n      LSP-ID: 2", "LSP-ID: bad"),
        (_PCE, "003_sr_policy", "Color: 20", "Color: bad"),
        (_PCE, "003_sr_policy", "Label 16003", "Label bad"),
        (
            _PCE,
            "003_sr_policy",
            "SID[0]: Node, Label 16003, Address 10.255.0.3",
            "bad[0]: Node, Label 16003",
        ),
        (_FRR, "001_ecmp", "No FRR backup", "bad row"),
        (_FRR, "001_ecmp", "C  10.12", "bad row\nC  10.12"),
        (_FRR, "001_ecmp", "P: Yes", "P: bad"),
        (_FRR, "001_ecmp", "Weight: 0", "Weight: bad"),
        (_FRR, "001_ecmp", "Metric: 60", "Metric: bad"),
        (_FRR, "001_ecmp", "Q node: ", "Q node: bad "),
        (_TE, "004_tail", "burst=1000", "burst=bad"),
        (_TE, "004_tail", "Strict, 10.13.0.3", "Loose, bad"),
        (_TE, "003_head", "Hop0:", "Hop0 bad"),
        (_TE, "003_head", "Hop0: 10.13.0.3", "Hop0: bad"),
        (_TE, "003_head", "path weight 10", "path weight bad"),
        (_TE, "003_head", "0 recovering", "bad recovering"),
    ],
)
def test_bad_row(
    runtime: Muninn, command: str, case: str, before: str, after: str
) -> None:
    """Recognizable malformed rows must not disappear."""
    text = _capture(command, case).replace(before, after, 1)
    with pytest.raises(ParseError, match="bad"):
        runtime.parse("iosxr", command, text)


@pytest.mark.parametrize(
    ("command", "case"),
    [
        (_POLICY, "001_lsps"),
        (_PCE, "003_sr_policy"),
        (_FRR, "001_ecmp"),
        (_TE, "003_head"),
        (_TE, "004_tail"),
    ],
)
def test_unknown_lines(runtime: Muninn, command: str, case: str) -> None:
    """Unrelated labels cannot interrupt an entry or redirect its values."""
    text = _capture(command, case)
    extra = text.replace("\n", "\n  Additional information: 9\n")
    assert runtime.parse("iosxr", command, extra) == runtime.parse(
        "iosxr", command, text
    )


def test_frr_paths(runtime: Muninn) -> None:
    """Only the first ECMP backup loses a placeholder metric and flag."""
    text = _capture(_FRR, "001_ecmp").replace("TM: 60, LC: No", "TM: -, LC: N/A", 1)
    family = runtime.parse("iosxr", _FRR, text)["instances"]["CORE"]["IPv4 Unicast"]
    first, second = family["levels"]["L2"]["10.23.0.0/24"]["paths"]
    assert "line_card_disjoint" not in first["backup"]
    assert "total_metric" not in first["backup"]
    assert second["backup"]["line_card_disjoint"] is False
    assert second["backup"]["total_metric"] == 60


def test_distinct_binding_sids(runtime: Muninn) -> None:
    """The LSP binding SID cannot overwrite the policy attribute."""
    text = _capture(_POLICY, "001_lsps").replace(
        "Binding SID: 24020", "Binding SID: 0", 1
    )
    policy = runtime.parse("iosxr", _POLICY, text)["20"]["10.255.0.3"]
    assert policy["binding_sid"] == 24020
    assert policy["lsps"]["0"]["binding_sid"] == 0


@pytest.mark.parametrize(
    ("command", "case", "start"),
    [
        (_POLICY, "001_lsps", "SID[0]:"),
        (_POLICY, "001_lsps", "Last error: No path"),
        (_POLICY, "001_lsps", "Last error: SRv6"),
        (_POLICY, "001_lsps", "Dynamic (inactive)"),
        (_POLICY, "001_lsps", "Binding SID:"),
        (_PCE, "003_sr_policy", "SID[0]:"),
        (_FRR, "001_ecmp", "L2 10.23.0.0/24"),
        (_TE, "003_head", "Hop1:"),
        (_TE, "003_head", "Current LSP:"),
        (_TE, "003_head", "Accumulative metrics:"),
        (_TE, "004_tail", "InLabel:"),
        (_TE, "004_tail", "Tspec:"),
        (_TE, "004_tail", "Explicit Route:"),
        (_TE, "004_tail", "Record Route:"),
        (_TE, "004_tail", "Session Attributes:"),
    ],
)
def test_duplicate_key(runtime: Muninn, command: str, case: str, start: str) -> None:
    """A new keyed row cannot replace the preceding one."""
    text = _capture(command, case)
    line = next(row for row in text.splitlines() if row.strip().startswith(start))
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxr", command, text.replace(line, line + "\n" + line, 1))


def test_pce_association_scope(runtime: Muninn) -> None:
    """Tunnel and association attributes may have distinct values."""
    text = _capture(_PCE, "003_sr_policy")
    text = text.replace("Color: 20,", "Color: 30,").replace(
        "Preference: 100", "Preference: 0", 1
    )
    text = text.replace("Operation active", "Operation pending")
    lsp = runtime.parse("iosxr", _PCE, text)["10.255.0.1"]["cfg_CAP-PCE_discr_100"]["0"]
    assert lsp["operational_state"] == "pending"
    assert (lsp["color"], lsp["preference"]) == (20, 0)
    group = lsp["sr_policy_association_group"]
    assert (group["color"], group["preference"]) == (30, 100)


def test_frr_partial_metrics(runtime: Muninn) -> None:
    """An unavailable metric or blank weight leaves the other values intact."""
    text = _capture(_FRR, "001_ecmp").replace("[20/115]", "[N/A/115]", 1)
    text = text.replace("Weight: 0", "Weight:", 1).replace(
        "0/0/0/0, ", "0/0/0/0,\n          ", 1
    )
    family = runtime.parse("iosxr", _FRR, text)["instances"]["CORE"]["IPv4 Unicast"]
    route = family["levels"]["L2"]["10.12.0.0/24"]
    assert "metric" not in route and route["distance"] == 115
    assert "weight" not in route["paths"][0]
    assert route["paths"][0]["srgb_base"] == 16000


def test_partial_candidate(runtime: Muninn) -> None:
    """Preserve segment identity when a label is missing or a name wraps."""
    name = "LONG" * 25
    text = _capture(_POLICY, "001_lsps").replace("16003 [", "- [")
    text = text.replace("CAP-SL (inactive)", name + "\n        (inactive)")
    policies = runtime.parse("iosxr", _POLICY, text)
    assert policies["10"]["2001:db8:ff::3"]["candidates"]["200"]["segment_list"] == name
    sid = policies["20"]["10.255.0.3"]["candidates"]["100"]["sids"]["0"]
    assert sid == {"sid_type": "Prefix-SID", "address": "10.255.0.3"}


def test_pce_blank_interface(runtime: Muninn) -> None:
    """An empty interface name leaves the following LSP in the same tunnel."""
    text = _capture(_PCE, "003_sr_policy").replace(
        "Interface Name: srte_c_20_ep_10.255.0.3", "Interface Name:"
    )
    lsp = runtime.parse("iosxr", _PCE, text)["10.255.0.1"]["cfg_CAP-PCE_discr_100"]["0"]
    assert "interface_name" not in lsp and lsp["color"] == 20


def test_head_compatibility(runtime: Muninn) -> None:
    """Preserve the released head key and strings while omitting missing hops."""
    text = _capture(_TE, "003_head").replace("tunnel-te1", "tt1")
    text = text.replace("Soft Preemption: Disabled", "Soft Preemption: None")
    text = text.replace("Hop1: 10.255.0.3", "Hop1: -")
    text = text.replace("  History:", "LSP Tunnel information: unavailable\n  History:")
    head = runtime.parse("iosxr", _TE, text)["heads"]["tt1"]
    assert head["soft_preemption"] == "None"
    assert head["hops"] == {"0": "10.13.0.3"}


def test_remote_partial_rows(runtime: Muninn) -> None:
    """Keep remote session fields independent of optional and wrapped values."""
    text = _capture(_TE, "004_tail").replace(" Tunnel Role:", "\n    Tunnel Role:")
    text = text.replace(", implicit-null", ",").replace("Tun Inst 2", "Tun Inst -")
    text = text.replace("Node Prot: Not Set", "Node Prot: -").replace(
        " DSTE-class: 0", ""
    )
    text = text.replace("Record Route: Disabled", "Record Route: None", 1)
    text = text.replace("1 (of 1) tails", "- (of 1) tails")
    data = runtime.parse("iosxr", _TE, text)
    assert "tails" not in data["displayed"] and data["displayed"]["total_tails"] == 1
    lsp = data["remote"]["10.255.0.1"]["10.255.0.3"]["1"]["lsps"]["2"]
    assert lsp["tunnel_role"] == "Tail" and lsp["extended_id"] == "10.255.0.1"
    assert lsp["in_interface"] == "GigabitEthernet0/0/0/1" and "in_label" not in lsp
    assert lsp["hold_priority"] == 7 and "dste_class" not in lsp
    assert lsp["local_protection"] is False and "node_protection" not in lsp
    assert (
        "path_record_route" not in lsp and lsp["reservation_record_route"] == "Disabled"
    )
