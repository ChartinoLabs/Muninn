"""Exercise repeated MACsec roles, slots and counter labels on IOS-XR."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"


def test_sc_totals(runtime: Muninn) -> None:
    """A second channel can reuse the first channel's association number."""
    text = (
        _ROOT / "show_macsec_secy_stats_interface_sc/001_basic/input.txt"
    ).read_text()
    second = text[text.index("RxSC 1:") :].replace(
        "RxSC 1: 200000000430001", "RxSC 2: 200000000440001"
    )
    second = second.replace(
        "InPktsInvalid       : 0", "InPktsInvalid       : 4", 1
    ).replace("InPktsInvalid       : 0", "InPktsInvalid       : 7")
    result = runtime.parse(
        "ios-xr", "show macsec secy stats interface Hu0/1/0/10 sc", text + second
    )
    assert result["rx_sc"]["1"]["rx_sa"]["0"]["in_pkts_invalid"] == 0
    assert result["rx_sc"]["2"]["rx_sa"]["0"]["in_pkts_invalid"] == 7
    assert result["rx_sc_totals"]["in_pkts_invalid"] == 4


def test_duplicate_session(runtime: Muninn) -> None:
    """A repeated role must never replace a previous row."""
    text = (_ROOT / "show_macsec_mka_session/002_active_fallback/input.txt").read_text()
    command = "show macsec mka session"
    reversed_rows = "\n".join(reversed(text.splitlines()))
    assert runtime.parse("ios-xr", command, reversed_rows) == runtime.parse(
        "ios-xr", command, text
    )
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text + text)


def test_location_failure_boundaries(runtime: Muninn) -> None:
    """Keep nonzero counters after blank lines and on one-dot rows."""
    text = (
        _ROOT / "show_macsec_mka_statistics_location/001_basic/input.txt"
    ).read_text()
    text = text.replace(
        "Keepalive Timeouts......... 0", "Keepalive Timeouts......... 12"
    )
    text = text.replace("KS Rx/Tx Not Set. 0", "KS Rx/Tx Not Set. 15")
    result = runtime.parse(
        "ios-xr", "show macsec mka statistics location 0/0/CPU0", text
    )
    assert result["mka_global_statistics"]["session_totals"]["keepalive_timeouts"] == 12
    failures = result["mka_error_counters"]["mkpdu_failures"]
    assert failures["mkpdu_rx_drop_sakuse_ks_rx_tx_not_set"] == 15


def test_unsupported_replies(runtime: Muninn) -> None:
    """Unrecognized text after a header must not become an empty or zero reply."""
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr",
            "show macsec mka statistics interface Te0/0/0/10",
            "Session Statistics\nunknown counter... 8",
        )
