"""Tests for muninn.os module."""

import pytest

from muninn.os import (
    OS,
    AlcatelAOS,
    ArubaAOSCX,
    ArubaOS,
    BrocadeNetIron,
    CheckPointGaia,
    CiscoACI,
    CiscoAireOS,
    CiscoASA,
    CiscoIOSXE,
    CiscoISE,
    CiscoNXOS,
    CiscoViptela,
    ExtremeEXOS,
    FortinetFortiOS,
    HPComware,
    HPProCurve,
    HuaweiSmartAX,
    HuaweiVRP,
    MikroTikRouterOS,
    OneAccessOneOS,
    OperatingSystem,
    RuckusFastIron,
    resolve_os,
)
from muninn.utils import canonical_interface_name


class TestOperatingSystem:
    """Tests for OperatingSystem classes."""

    def test_alcatel_aos(self) -> None:
        """Resolve OmniSwitch aliases and preserve native port names."""
        assert AlcatelAOS.name == "alcatel_aos"
        assert resolve_os(AlcatelAOS) is OS.ALCATEL_AOS
        for alias in ("alcatel_aos", "Alcatel-AOS", "OmniSwitch"):
            assert resolve_os(alias) is OS.ALCATEL_AOS
        for name in ("1/1", "1/1/1", "Vlan_1_things", "eth0"):
            assert canonical_interface_name(name, os=OS.ALCATEL_AOS) == name
        with pytest.raises(ValueError, match="Unknown OS alias"):
            resolve_os("aos")

    def test_aruba_aoscx(self) -> None:
        """AOS-CX keeps native port names and leaves ArubaOS separate."""
        assert ArubaAOSCX.name == "aruba_aoscx"
        assert resolve_os(ArubaAOSCX) is OS.ARUBA_AOSCX
        assert "aruba" not in ArubaAOSCX.aliases
        for alias in ("aruba_aoscx", "AOSCX", "AOS-CX", "aos_cx"):
            assert resolve_os(alias) is OS.ARUBA_AOSCX
        for name in ("1/1/1", "lag1", "vlan10", "loopback0", "mgmt", "vxlan1"):
            assert canonical_interface_name(name, os=OS.ARUBA_AOSCX) == name

    def test_checkpoint_gaia(self) -> None:
        """Resolve Gaia aliases and preserve native interface names."""
        assert CheckPointGaia.name == "checkpoint_gaia"
        assert resolve_os(CheckPointGaia) is OS.CHECKPOINT_GAIA
        for alias in ("checkpoint_gaia", "Gaia", "CheckPoint"):
            assert resolve_os(alias) is OS.CHECKPOINT_GAIA
        for name in ("Mgmt", "eth1-01.100", "bond1", "eth1:1", "lo"):
            assert canonical_interface_name(name, os=OS.CHECKPOINT_GAIA) == name

    def test_aruba_arubaos(self) -> None:
        """Resolve the controller OS and preserve native interface names."""
        assert ArubaOS.name == "aruba_arubaos"
        assert resolve_os(ArubaOS) is OS.ARUBA_ARUBAOS
        for alias in ("aruba_arubaos", "aruba_os", "ArubaOS"):
            assert resolve_os(alias) is OS.ARUBA_ARUBAOS
        with pytest.raises(ValueError, match="Unknown OS alias"):
            resolve_os("aruba")
        for name in ("vlan10", "vlan 93", "loopback"):
            assert canonical_interface_name(name, os=OS.ARUBA_ARUBAOS) == name

    def test_brocade_netiron(self) -> None:
        """Resolve NetIron by class and alias."""
        assert BrocadeNetIron.name == "brocade_netiron"
        assert resolve_os(BrocadeNetIron) is OS.BROCADE_NETIRON
        for alias in ("brocade_netiron", "NetIron", "IronWare"):
            assert resolve_os(alias) is OS.BROCADE_NETIRON

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("e 2/8", "Ethernet2/8"),
            ("eth 1/1", "Ethernet1/1"),
            ("ethernet 1/1", "Ethernet1/1"),
            ("1/1", "1/1"),
            ("GigabitEthernet1/1", "GigabitEthernet1/1"),
            ("10GigabitEthernet3/4", "10GigabitEthernet3/4"),
            ("ve 150", "Ve150"),
            ("lb1", "Loopback1"),
            ("loopback 1", "Loopback1"),
            ("mgmt 1", "mgmt1"),
            ("tn30", "tn30"),
            ("tnl0", "tnl0"),
        ],
    )
    def test_netiron_interfaces(self, name: str, expected: str) -> None:
        """Preserve port numbers and speed-specific hardware names."""
        assert canonical_interface_name(name, os=OS.BROCADE_NETIRON) == expected

    def test_cisco_nxos_has_name(self) -> None:
        """CiscoNXOS has a canonical name."""
        assert CiscoNXOS.name == "cisco_nxos"

    def test_cisco_nxos_has_aliases(self) -> None:
        """CiscoNXOS has expected aliases."""
        assert "nxos" in CiscoNXOS.aliases
        assert "nx-os" in CiscoNXOS.aliases
        assert "cisco_nxos" in CiscoNXOS.aliases

    def test_cisco_aci_is_separate_from_nxos(self) -> None:
        """CiscoACI is its own OS and shares no alias with CiscoNXOS."""
        assert CiscoACI.name == "cisco_aci"
        assert "aci" in CiscoACI.aliases
        assert not set(CiscoACI.aliases) & set(CiscoNXOS.aliases)

    def test_extreme_exos(self) -> None:
        """Preserve EXOS port numbers, lanes, and display names."""
        assert ExtremeEXOS.name == "extreme_exos"
        assert resolve_os(ExtremeEXOS) is OS.EXTREME_EXOS
        for alias in ("extreme_exos", "EXOS"):
            assert resolve_os(alias) is OS.EXTREME_EXOS
        for name in ("5", "1:5", "1:51:1", "mgmt", "Uplink-A>", "VLAN0255"):
            assert canonical_interface_name(name, os=OS.EXTREME_EXOS) == name

    def test_cisco_aireos(self) -> None:
        """Resolve WLC aliases and preserve user-defined interface names."""
        assert CiscoAireOS.name == "cisco_aireos"
        assert resolve_os(CiscoAireOS) is OS.CISCO_AIREOS
        for alias in ("cisco_aireos", "AireOS", "cisco_wlc", "cisco_wlc_ssh", "WLC"):
            assert resolve_os(alias) is OS.CISCO_AIREOS
        for name in ("management", "virtual", "vlan10", "Gi1"):
            assert canonical_interface_name(name, os=OS.CISCO_AIREOS) == name

    def test_fortinet_fortios(self) -> None:
        """All FortiOS aliases resolve to the same platform."""
        assert FortinetFortiOS.name == "fortinet_fortios"
        assert resolve_os(FortinetFortiOS) is OS.FORTINET_FORTIOS
        for alias in ("fortinet_fortios", "FortiOS", "Fortinet", "FortiGate"):
            assert resolve_os(alias) is OS.FORTINET_FORTIOS

    @pytest.mark.parametrize("name", ["port1", "wan1", "internal", "Gi1", "Vl10"])
    def test_fortios_interfaces(self, name: str) -> None:
        """FortiOS interface names are literal, including user-defined names."""
        assert canonical_interface_name(name, os=OS.FORTINET_FORTIOS) == name

    def test_hp_comware(self) -> None:
        """Resolve Comware class and aliases."""
        assert HPComware.name == "hp_comware"
        assert resolve_os(HPComware) is OS.HP_COMWARE
        for alias in ("hp_comware", "Comware", "HPE_Comware"):
            assert resolve_os(alias) is OS.HP_COMWARE

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("GE0/0.1", "GigabitEthernet0/0.1"),
            ("M-GE0/0/0", "M-GigabitEthernet0/0/0"),
            ("XGE1/0/47", "Ten-GigabitEthernet1/0/47"),
            ("FGE1/0/2", "FortyGigE1/0/2"),
            ("BAGG10", "Bridge-Aggregation10"),
            ("RAGG40", "Route-Aggregation40"),
            ("Vlan1", "Vlan-interface1"),
            ("Loop0", "LoopBack0"),
            ("InLoop0", "InLoopBack0"),
            ("REG0", "Register-Tunnel0"),
            ("E-Ch2/0:0", "Eth-channel2/0:0"),
            ("M-E1/0/0/0", "M-E1/0/0/0"),
            ("Vlan-interface1", "Vlan-interface1"),
            ("NULL0", "NULL0"),
        ],
    )
    def test_comware_interfaces(self, name: str, expected: str) -> None:
        """Use Comware spellings and preserve unrecognized types."""
        assert canonical_interface_name(name, os=OS.HP_COMWARE) == expected

    def test_hp_procurve(self) -> None:
        """Resolve ProCurve by class and aliases."""
        assert HPProCurve.name == "hp_procurve"
        assert resolve_os(HPProCurve) is OS.HP_PROCURVE
        for alias in ("hp_procurve", "ProCurve", "Aruba_ProCurve"):
            assert resolve_os(alias) is OS.HP_PROCURVE

    @pytest.mark.parametrize("name", ["1", "A1", "1/1", "Trk1", "1-Trk1", "F1"])
    def test_procurve_interfaces(self, name: str) -> None:
        """Keep native port and trunk names as printed."""
        assert canonical_interface_name(name, os=OS.HP_PROCURVE) == name

    def test_huawei_smartax(self) -> None:
        """Resolve SmartAX separately from VRP and remove port padding."""
        assert HuaweiSmartAX.name == "huawei_smartax"
        assert resolve_os(HuaweiSmartAX) is OS.HUAWEI_SMARTAX
        for alias in ("huawei_smartax", "SmartAX"):
            assert resolve_os(alias) is OS.HUAWEI_SMARTAX
        for name in ("0/ 1/0", "0 /1 /0", "0/1/0"):
            assert canonical_interface_name(name, os=OS.HUAWEI_SMARTAX) == "0/1/0"

    def test_oneaccess_oneos(self) -> None:
        """Resolve OneOS aliases and keep native interface spellings."""
        assert OneAccessOneOS.name == "oneaccess_oneos"
        assert resolve_os(OneAccessOneOS) is OS.ONEACCESS_ONEOS
        for alias in ("oneaccess_oneos", "OneOS"):
            assert resolve_os(alias) is OS.ONEACCESS_ONEOS
        for name in ("Bvi 1", "Virtual-Ethernet 1", "dot11radio 0/0.1"):
            assert canonical_interface_name(name, os=OS.ONEACCESS_ONEOS) == name

    def test_huawei_vrp(self) -> None:
        """All VRP aliases resolve to the Huawei platform."""
        assert HuaweiVRP.name == "huawei_vrp"
        assert resolve_os(HuaweiVRP) is OS.HUAWEI_VRP
        for alias in ("huawei_vrp", "Huawei", "VRP"):
            assert resolve_os(alias) is OS.HUAWEI_VRP

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("GE0/0/1.10", "GigabitEthernet0/0/1.10"),
            ("XGE0/0/2", "XGigabitEthernet0/0/2"),
            ("Eth0/0/0", "Ethernet0/0/0"),
            ("Eth-Trunk1", "Eth-Trunk1"),
            ("40GE0/0/1", "40GE0/0/1"),
            ("MEth0/0/1", "MEth0/0/1"),
            ("Vlanif1", "Vlanif1"),
            ("NULL0", "NULL0"),
        ],
    )
    def test_vrp_interfaces(self, name: str, expected: str) -> None:
        """Expand only abbreviations with a corresponding VRP long form."""
        assert canonical_interface_name(name, os=OS.HUAWEI_VRP) == expected

    def test_cisco_asa(self) -> None:
        """ASA resolves independently of FTD and expands Cisco interface names."""
        assert CiscoASA.name == "cisco_asa"
        assert resolve_os(CiscoASA) is OS.CISCO_ASA
        assert resolve_os("ASA") is resolve_os("cisco_asa") is OS.CISCO_ASA
        assert (
            canonical_interface_name("Gi0/1", os=OS.CISCO_ASA) == "GigabitEthernet0/1"
        )
        assert canonical_interface_name("Vl1", os=OS.CISCO_ASA) == "Vlan1"

    def test_cisco_ise(self) -> None:
        """ISE has a separate OS for the appliance admin CLI."""
        assert CiscoISE.name == "cisco_ise"
        assert resolve_os(CiscoISE) is OS.CISCO_ISE

    def test_cisco_viptela(self) -> None:
        """SD-WAN controllers have their own OS; cEdges stay on IOS-XE."""
        assert CiscoViptela.name == "cisco_viptela"
        assert resolve_os("viptela") is OS.CISCO_VIPTELA
        assert not set(CiscoViptela.aliases) & set(CiscoIOSXE.aliases)

    def test_mikrotik_routeros(self) -> None:
        """RouterOS keeps user-defined interface names unchanged."""
        assert MikroTikRouterOS.name == "mikrotik_routeros"
        assert resolve_os(MikroTikRouterOS) is OS.MIKROTIK_ROUTEROS
        for alias in ("mikrotik_routeros", "MikroTik", "RouterOS"):
            assert resolve_os(alias) is OS.MIKROTIK_ROUTEROS
        for name in ("Lo0", "Gi0/1", "ether3 UniFi1"):
            assert canonical_interface_name(name, os=OS.MIKROTIK_ROUTEROS) == name

    def test_ruckus_fastiron(self) -> None:
        """The Ruckus and Brocade aliases share one platform."""
        assert RuckusFastIron.name == "ruckus_fastiron"
        assert resolve_os(RuckusFastIron) is OS.RUCKUS_FASTIRON
        for alias in ("ruckus_fastiron", "Brocade_FastIron", "FastIron"):
            assert resolve_os(alias) is OS.RUCKUS_FASTIRON

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("GigabitEthernet1", "1"),
            ("10GigabitEthernet 1/2/2", "1/2/2"),
            ("40GigabitEthernet1/2/1", "1/2/1"),
            ("ethernet 11", "11"),
            ("GigEthernetmgmt1", "mgmt1"),
            ("Lag lg10", "lg10"),
            ("1/1", "1/1"),
            ("1/1/1", "1/1/1"),
            ("mgmt1", "mgmt1"),
            ("ve10", "ve10"),
            ("lg1", "lg1"),
        ],
    )
    def test_fastiron_interfaces(self, name: str, expected: str) -> None:
        """Use FastIron port identifiers across summary and detail output."""
        assert canonical_interface_name(name, os=OS.RUCKUS_FASTIRON) == expected

    def test_cisco_iosxe_has_name(self) -> None:
        """CiscoIOSXE has a canonical name."""
        assert CiscoIOSXE.name == "cisco_iosxe"

    def test_cisco_iosxe_has_aliases(self) -> None:
        """CiscoIOSXE has expected aliases."""
        assert "iosxe" in CiscoIOSXE.aliases
        assert "ios-xe" in CiscoIOSXE.aliases
        assert "cisco_iosxe" in CiscoIOSXE.aliases


class TestDisplayName:
    """Tests that every OS exposes a user-facing display name."""

    @pytest.mark.parametrize(
        ("os_member", "expected"),
        [
            (OS.CISCO_NXOS, "Cisco NX-OS"),
            (OS.CISCO_ISE, "Cisco ISE"),
            (OS.CISCO_VIPTELA, "Cisco SD-WAN (Viptela OS)"),
            (OS.CISCO_ASA, "Cisco ASA"),
            (OS.CISCO_ACI, "Cisco ACI"),
            (OS.CISCO_AIREOS, "Cisco AireOS"),
            (OS.CISCO_IOSXE, "Cisco IOS-XE"),
            (OS.CISCO_IOSXR, "Cisco IOS-XR"),
            (OS.CISCO_IOS, "Cisco IOS"),
            (OS.ALCATEL_AOS, "Alcatel-Lucent AOS"),
            (OS.ARISTA_EOS, "Arista EOS"),
            (OS.FORTINET_FORTIOS, "Fortinet FortiOS"),
            (OS.ARUBA_AOSCX, "Aruba AOS-CX"),
            (OS.CHECKPOINT_GAIA, "Check Point Gaia"),
            (OS.ARUBA_ARUBAOS, "Aruba ArubaOS"),
            (OS.BROCADE_NETIRON, "Brocade NetIron"),
            (OS.EXTREME_EXOS, "Extreme EXOS"),
            (OS.HP_COMWARE, "HP Comware"),
            (OS.HP_PROCURVE, "HP ProCurve"),
            (OS.HUAWEI_SMARTAX, "Huawei SmartAX"),
            (OS.HUAWEI_VRP, "Huawei VRP"),
            (OS.JUNIPER_JUNOS, "Juniper Junos"),
            (OS.PALOALTO_PANOS, "Palo Alto PAN-OS"),
            (OS.MIKROTIK_ROUTEROS, "MikroTik RouterOS"),
            (OS.NOKIA_SROS, "Nokia SR OS"),
            (OS.RUCKUS_FASTIRON, "Ruckus FastIron"),
            (OS.ONEACCESS_ONEOS, "OneAccess OneOS"),
            (OS.LINUX, "Linux"),
        ],
    )
    def test_display_name(self, os_member: OS, expected: str) -> None:
        """Each OS exposes the expected display name."""
        assert os_member.value.display_name == expected

    def test_every_os_has_a_display_name(self) -> None:
        """Every registered OS declares a non-empty display_name."""
        for member in OS:
            assert getattr(member.value, "display_name", "")

    def test_display_name_differs_from_slug(self) -> None:
        """Display name is more human-readable than the canonical slug."""
        for member in OS:
            cls = member.value
            # Linux is the one case where the slug == display name.
            if cls.name == "linux":
                continue
            assert cls.display_name != cls.name


class TestOSEnum:
    """Tests for OS enum."""

    def test_enum_values_are_os_classes(self) -> None:
        """Each enum member's value is an OperatingSystem subclass."""
        for member in OS:
            assert issubclass(member.value, OperatingSystem)

    def test_cisco_nxos_member(self) -> None:
        """OS.CISCO_NXOS resolves to CiscoNXOS class."""
        assert OS.CISCO_NXOS.value is CiscoNXOS

    def test_cisco_iosxe_member(self) -> None:
        """OS.CISCO_IOSXE resolves to CiscoIOSXE class."""
        assert OS.CISCO_IOSXE.value is CiscoIOSXE


class TestResolveOS:
    """Tests for resolve_os function."""

    def test_resolve_enum_member(self) -> None:
        """Resolves OS enum member to itself."""
        assert resolve_os(OS.CISCO_NXOS) is OS.CISCO_NXOS

    def test_resolve_os_class(self) -> None:
        """Resolves OperatingSystem class to corresponding enum member."""
        assert resolve_os(CiscoNXOS) is OS.CISCO_NXOS
        assert resolve_os(CiscoIOSXE) is OS.CISCO_IOSXE

    @pytest.mark.parametrize(
        ("alias", "expected"),
        [
            ("nxos", OS.CISCO_NXOS),
            ("NXOS", OS.CISCO_NXOS),
            ("nx-os", OS.CISCO_NXOS),
            ("cisco_nxos", OS.CISCO_NXOS),
            ("iosxe", OS.CISCO_IOSXE),
            ("ios-xe", OS.CISCO_IOSXE),
            ("IOSXE", OS.CISCO_IOSXE),
            ("  nxos  ", OS.CISCO_NXOS),  # whitespace stripped
            ("ise", OS.CISCO_ISE),
            (" CISCO_ISE ", OS.CISCO_ISE),
            ("aci", OS.CISCO_ACI),
            ("ACI", OS.CISCO_ACI),
            ("cisco_aci", OS.CISCO_ACI),
            ("aci-nxos", OS.CISCO_ACI),
            ("aci_nxos", OS.CISCO_ACI),
        ],
        ids=[
            "nxos_lowercase",
            "nxos_uppercase",
            "nxos_hyphen",
            "nxos_full",
            "iosxe_lowercase",
            "iosxe_hyphen",
            "iosxe_uppercase",
            "nxos_whitespace",
            "ise_lowercase",
            "ise_full",
            "aci_lowercase",
            "aci_uppercase",
            "aci_full",
            "aci_nxos_hyphen",
            "aci_nxos_underscore",
        ],
    )
    def test_resolve_string_alias(self, alias: str, expected: OS) -> None:
        """Resolves string aliases to correct OS enum member."""
        assert resolve_os(alias) is expected

    def test_unknown_alias_raises_value_error(self) -> None:
        """Unknown string alias raises ValueError."""
        with pytest.raises(ValueError, match="Unknown OS alias"):
            resolve_os("unknown_os")

    def test_unregistered_class_raises_value_error(self) -> None:
        """OperatingSystem subclass not in enum raises ValueError."""

        class CustomOS(OperatingSystem):
            name = "custom"
            aliases = ("custom",)

        with pytest.raises(ValueError, match="not registered in OS enum"):
            resolve_os(CustomOS)

    def test_invalid_type_raises_type_error(self) -> None:
        """Invalid input type raises TypeError."""
        with pytest.raises(TypeError, match="Cannot resolve OS from type"):
            resolve_os(123)  # ty: ignore[invalid-argument-type]
