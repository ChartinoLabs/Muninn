"""Operating system definitions and lookup."""

from enum import Enum
from typing import ClassVar


class OperatingSystem:
    """Base class for operating system definitions.

    Each OS subclass defines a canonical name, a user-facing display
    name, and a set of aliases that can be used to look up the OS.

    Attributes:
        name: Canonical internal name for this OS (used in slugs and paths).
        display_name: Human-friendly name shown in user-facing surfaces
            such as the docs site catalog and CLI tooling.
        aliases: Tuple of acceptable string identifiers for this OS.
    """

    name: ClassVar[str]
    display_name: ClassVar[str]
    aliases: ClassVar[tuple[str, ...]]


class CiscoNXOS(OperatingSystem):
    """Cisco NX-OS (Nexus switches)."""

    name = "cisco_nxos"
    display_name = "Cisco NX-OS"
    aliases = ("nxos", "cisco_nxos", "nexus", "nx-os", "nx_os")


class CiscoACI(OperatingSystem):
    """Cisco ACI leaf and spine switches.

    ACI fabric switches run an NX-OS-derived OS. Many show commands produce
    the same output as on NX-OS, so the NX-OS parsers known to work on ACI
    also register for this OS. Commands that exist only on ACI get their own
    parsers here. The APIC is managed over REST and has no CLI parsers.
    """

    name = "cisco_aci"
    display_name = "Cisco ACI"
    aliases = ("aci", "cisco_aci", "aci-nxos", "aci_nxos")


class CiscoAireOS(OperatingSystem):
    """Cisco AireOS wireless LAN controllers."""

    name = "cisco_aireos"
    display_name = "Cisco AireOS"
    aliases = ("cisco_aireos", "aireos", "cisco_wlc", "cisco_wlc_ssh", "wlc")


class CiscoISE(OperatingSystem):
    """Cisco Identity Services Engine admin CLI."""

    name = "cisco_ise"
    display_name = "Cisco ISE"
    aliases = ("ise", "cisco_ise")


class CiscoViptela(OperatingSystem):
    """Cisco Catalyst SD-WAN controllers and vEdge routers (Viptela OS CLI).

    Manager, Controller and Validator, which run the Viptela CLI. cEdge routers
    run IOS-XE in controller mode and use the IOS-XE parsers.
    """

    name = "cisco_viptela"
    display_name = "Cisco SD-WAN (Viptela OS)"
    aliases = ("viptela", "cisco_viptela")


class CiscoIOSXE(OperatingSystem):
    """Cisco IOS-XE (Catalyst switches, ISR/ASR routers)."""

    name = "cisco_iosxe"
    display_name = "Cisco IOS-XE"
    aliases = ("iosxe", "cisco_iosxe", "ios-xe", "ios_xe", "cisco_ios_xe")


class CiscoIOSXR(OperatingSystem):
    """Cisco IOS-XR (ASR 9000, NCS, XRv)."""

    name = "cisco_iosxr"
    display_name = "Cisco IOS-XR"
    aliases = ("iosxr", "cisco_iosxr", "ios-xr", "ios_xr", "cisco_ios_xr")


class CiscoIOS(OperatingSystem):
    """Cisco IOS Classic (legacy devices)."""

    name = "cisco_ios"
    display_name = "Cisco IOS"
    aliases = ("ios", "cisco_ios")


class AlcatelAOS(OperatingSystem):
    """Alcatel-Lucent Enterprise OmniSwitch."""

    name = "alcatel_aos"
    display_name = "Alcatel-Lucent AOS"
    aliases = ("alcatel_aos", "alcatel-aos", "omniswitch")


class AristaEOS(OperatingSystem):
    """Arista EOS (data center and campus switches)."""

    name = "arista_eos"
    display_name = "Arista EOS"
    aliases = ("arista_eos", "eos", "arista")


class FortinetFortiOS(OperatingSystem):
    """Fortinet FortiOS."""

    name = "fortinet_fortios"
    display_name = "Fortinet FortiOS"
    aliases = ("fortinet_fortios", "fortios", "fortinet", "fortigate")


class ArubaAOSCX(OperatingSystem):
    """Aruba AOS-CX switches."""

    name = "aruba_aoscx"
    display_name = "Aruba AOS-CX"
    aliases = ("aruba_aoscx", "aoscx", "aos-cx", "aos_cx")


class CheckPointGaia(OperatingSystem):
    """Check Point Gaia."""

    name = "checkpoint_gaia"
    display_name = "Check Point Gaia"
    aliases = ("checkpoint_gaia", "gaia", "checkpoint")


class ArubaOS(OperatingSystem):
    """Aruba ArubaOS wireless controllers."""

    name = "aruba_arubaos"
    display_name = "Aruba ArubaOS"
    aliases = ("aruba_arubaos", "aruba_os", "arubaos")


class BrocadeNetIron(OperatingSystem):
    """Brocade NetIron (MLX, XMR, CER, and CES)."""

    name = "brocade_netiron"
    display_name = "Brocade NetIron"
    aliases = ("brocade_netiron", "netiron", "ironware")


class ExtremeEXOS(OperatingSystem):
    """Extreme EXOS switches."""

    name = "extreme_exos"
    display_name = "Extreme EXOS"
    aliases = ("extreme_exos", "exos")


class HPComware(OperatingSystem):
    """HP Comware."""

    name = "hp_comware"
    display_name = "HP Comware"
    aliases = ("hp_comware", "comware", "hpe_comware")


class HPProCurve(OperatingSystem):
    """HP ProCurve (ArubaOS-Switch)."""

    name = "hp_procurve"
    display_name = "HP ProCurve"
    aliases = ("hp_procurve", "procurve", "aruba_procurve")


class HuaweiSmartAX(OperatingSystem):
    """Huawei SmartAX optical access platforms."""

    name = "huawei_smartax"
    display_name = "Huawei SmartAX"
    aliases = ("huawei_smartax", "smartax")


class HuaweiVRP(OperatingSystem):
    """Huawei Versatile Routing Platform."""

    name = "huawei_vrp"
    display_name = "Huawei VRP"
    aliases = ("huawei_vrp", "huawei", "vrp")


class JuniperJunos(OperatingSystem):
    """Juniper Junos (MX, QFX, EX, SRX, PTX)."""

    name = "juniper_junos"
    display_name = "Juniper Junos"
    aliases = ("juniper_junos", "junos", "juniper")


class PaloAltoPanOS(OperatingSystem):
    """Palo Alto PAN-OS (next-generation firewalls)."""

    name = "paloalto_panos"
    display_name = "Palo Alto PAN-OS"
    aliases = ("paloalto_panos", "panos", "paloalto", "pan-os", "pan_os")


class MikroTikRouterOS(OperatingSystem):
    """MikroTik RouterOS."""

    name = "mikrotik_routeros"
    display_name = "MikroTik RouterOS"
    aliases = ("mikrotik_routeros", "mikrotik", "routeros")


class NokiaSROS(OperatingSystem):
    """Nokia SR OS (7750 SR, 7210 SAS, 7450 ESS)."""

    name = "nokia_sros"
    display_name = "Nokia SR OS"
    aliases = ("nokia_sros", "sros", "nokia", "sr-os", "sr_os")


class RuckusFastIron(OperatingSystem):
    """Ruckus and Brocade FastIron switches."""

    name = "ruckus_fastiron"
    display_name = "Ruckus FastIron"
    aliases = ("ruckus_fastiron", "brocade_fastiron", "fastiron")


class OneAccessOneOS(OperatingSystem):
    """OneAccess OneOS routers."""

    name = "oneaccess_oneos"
    display_name = "OneAccess OneOS"
    aliases = ("oneaccess_oneos", "oneos")


class CiscoASA(OperatingSystem):
    """Cisco Adaptive Security Appliance."""

    name = "cisco_asa"
    display_name = "Cisco ASA"
    aliases = ("asa", "cisco_asa")


class CiscoFTD(OperatingSystem):
    """Cisco Firewall Threat Defense (FTD appliances, virtual FTD)."""

    name = "cisco_ftd"
    display_name = "Cisco FTD"
    aliases = ("ftd", "cisco_ftd", "firepower", "threat_defense", "fxos")


class Linux(OperatingSystem):
    """Linux (including SONiC, Cumulus, FRR-based platforms)."""

    name = "linux"
    display_name = "Linux"
    aliases = ("linux",)


class OS(Enum):
    """Enumeration of supported operating systems.

    Each member's value is the corresponding OperatingSystem class.

    Example:
        >>> OS.CISCO_NXOS.value.name
        'cisco_nxos'
        >>> OS.CISCO_NXOS.value.aliases
        ('nxos', 'cisco_nxos', 'nexus', 'nx-os', 'nx_os')
    """

    CISCO_NXOS = CiscoNXOS
    CISCO_ACI = CiscoACI
    CISCO_AIREOS = CiscoAireOS
    CISCO_ISE = CiscoISE
    CISCO_VIPTELA = CiscoViptela
    CISCO_IOSXE = CiscoIOSXE
    CISCO_IOSXR = CiscoIOSXR
    CISCO_IOS = CiscoIOS
    ALCATEL_AOS = AlcatelAOS
    ARISTA_EOS = AristaEOS
    FORTINET_FORTIOS = FortinetFortiOS
    ARUBA_AOSCX = ArubaAOSCX
    CHECKPOINT_GAIA = CheckPointGaia
    ARUBA_ARUBAOS = ArubaOS
    BROCADE_NETIRON = BrocadeNetIron
    EXTREME_EXOS = ExtremeEXOS
    HP_COMWARE = HPComware
    HP_PROCURVE = HPProCurve
    HUAWEI_SMARTAX = HuaweiSmartAX
    HUAWEI_VRP = HuaweiVRP
    JUNIPER_JUNOS = JuniperJunos
    PALOALTO_PANOS = PaloAltoPanOS
    CISCO_ASA = CiscoASA
    CISCO_FTD = CiscoFTD
    MIKROTIK_ROUTEROS = MikroTikRouterOS
    NOKIA_SROS = NokiaSROS
    RUCKUS_FASTIRON = RuckusFastIron
    ONEACCESS_ONEOS = OneAccessOneOS
    LINUX = Linux


# Build lookup table: alias -> OS enum member
_alias_lookup: dict[str, OS] = {}
for os_member in OS:
    os_class = os_member.value
    for alias in os_class.aliases:
        _alias_lookup[alias.lower()] = os_member


def resolve_os(os_input: str | OS | type[OperatingSystem]) -> OS:
    """Resolve an OS input to an OS enum member.

    Args:
        os_input: Can be:
            - A string alias (e.g., "nxos", "ios-xe")
            - An OS enum member (e.g., OS.CISCO_NXOS)
            - An OperatingSystem class (e.g., CiscoNXOS)

    Returns:
        The corresponding OS enum member.

    Raises:
        ValueError: If the input cannot be resolved to a known OS.

    Example:
        >>> resolve_os("nxos")
        <OS.CISCO_NXOS: <class 'CiscoNXOS'>>
        >>> resolve_os(OS.CISCO_NXOS)
        <OS.CISCO_NXOS: <class 'CiscoNXOS'>>
        >>> resolve_os(CiscoNXOS)
        <OS.CISCO_NXOS: <class 'CiscoNXOS'>>
    """
    # Already an OS enum member
    if isinstance(os_input, OS):
        return os_input

    # An OperatingSystem class
    if isinstance(os_input, type) and issubclass(os_input, OperatingSystem):
        for os_member in OS:
            if os_member.value is os_input:
                return os_member
        msg = f"OperatingSystem class {os_input.__name__} is not registered in OS enum"
        raise ValueError(msg)

    # A string alias
    if isinstance(os_input, str):
        normalized = os_input.lower().strip()
        if normalized in _alias_lookup:
            return _alias_lookup[normalized]
        msg = f"Unknown OS alias: {os_input!r}"
        raise ValueError(msg)

    msg = f"Cannot resolve OS from type {type(os_input).__name__}"
    raise TypeError(msg)
