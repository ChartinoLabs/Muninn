"""Tests for muninn.utils — interface name canonicalization."""

import pytest

from muninn.os import OS
from muninn.utils import canonical_interface_name


class TestCanonicalInterfaceNameAristaEOS:
    """Tests for Arista EOS-specific canonicalization quirks."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Vl100", "Vlan100"),
            ("vl1", "Vlan1"),
            ("Vlan200", "Vlan200"),
        ],
    )
    def test_vlan_prefix_rewrite(self, raw: str, expected: str) -> None:
        """``Vl``/``vl`` is rewritten to ``Vlan`` (not netutils' ``VLAN``)."""
        assert canonical_interface_name(raw, os=OS.ARISTA_EOS) == expected

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Et10", "Ethernet10"),
            ("Et20/1", "Ethernet20/1"),
            ("Et20/1.10", "Ethernet20/1.10"),
            ("Lo0", "Loopback0"),
            ("Po1.10", "Port-channel1.10"),
        ],
    )
    def test_non_vlan_passthrough(self, raw: str, expected: str) -> None:
        """Non-Vlan abbreviations defer to netutils canonicalization."""
        assert canonical_interface_name(raw, os=OS.ARISTA_EOS) == expected


class TestCanonicalInterfaceNameCiscoIOSXR:
    """Tests for Cisco IOS-XR-specific canonicalization quirks."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("BE6", "Bundle-Ether6"),
            ("BE1.10", "Bundle-Ether1.10"),
            ("BV100", "BVI100"),
            ("PE104", "PW-Ether104"),
        ],
    )
    def test_abbreviated_prefix_rewrite(self, raw: str, expected: str) -> None:
        """``BE``/``BV``/``PE`` expand to their IOS-XR full interface names."""
        assert canonical_interface_name(raw, os=OS.CISCO_IOSXR) == expected

    @pytest.mark.parametrize(
        "raw",
        ["Bundle-Ether1", "BVI10", "PW-Ether104"],
    )
    def test_full_name_passthrough(self, raw: str) -> None:
        """Full IOS-XR interface names pass through unchanged."""
        assert canonical_interface_name(raw, os=OS.CISCO_IOSXR) == raw


class TestCanonicalInterfaceNameCiscoIOS:
    """Tests for IOS and IOS-XE-specific canonicalization quirks."""

    @pytest.mark.parametrize("os", [OS.CISCO_IOS, OS.CISCO_IOSXE])
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Ce0/2/0", "Cellular0/2/0"),
            ("Ce0", "Cellular0"),
            ("Cellular0/2/0", "Cellular0/2/0"),
            ("CE1", "CE1"),
            ("Vp1", "Virtual-PPP1"),
            ("Virtual-PPP1", "Virtual-PPP1"),
            ("Fi1/0/41", "FiveGigabitEthernet1/0/41"),
            ("Fif1/0/41", "FiftyGigabitEthernet1/0/41"),
        ],
    )
    def test_abbreviations(self, raw: str, expected: str, os: OS) -> None:
        """IOS abbreviations expand; ``CE1`` is left alone."""
        assert canonical_interface_name(raw, os=os) == expected


class TestCanonicalInterfaceNameCiscoACI:
    """ACI switches use NX-OS interface naming."""

    @pytest.mark.parametrize(
        "raw",
        ["mgmt0", "Eth1/1", "eth1/49.20", "lo0", "Vlan12", "Tunnel1"],
    )
    def test_matches_nxos(self, raw: str) -> None:
        """ACI canonicalization gives the same names as NX-OS."""
        assert canonical_interface_name(raw, os=OS.CISCO_ACI) == (
            canonical_interface_name(raw, os=OS.CISCO_NXOS)
        )

    def test_mgmt0_preserved(self) -> None:
        """``mgmt0`` keeps its NX-OS form instead of becoming ``Management0``."""
        assert canonical_interface_name("mgmt0", os=OS.CISCO_ACI) == "mgmt0"


def test_os_required() -> None:
    """Callers must supply platform context by keyword."""
    import inspect

    parameter = inspect.signature(canonical_interface_name).parameters["os"]
    assert parameter.kind == inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.parametrize(
    "os",
    [OS.CISCO_IOS, OS.CISCO_IOSXE, OS.CISCO_NXOS, OS.CISCO_ACI, OS.CISCO_FTD],
)
def test_vlan_interface_names(os: OS) -> None:
    """Every spelling of a VLAN interface gives one name; lookalikes are kept."""
    for raw in ("Vl100", "vl100", "vlan100", "Vlan100"):
        assert canonical_interface_name(raw, os=os) == "Vlan100"
    for other in ("VLAN0010", "VL1-0.0.0.1-10.64.4.4", "vlan146-host"):
        assert canonical_interface_name(other, os=os) == other
