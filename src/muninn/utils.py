"""Utility functions for parser implementations."""

import re

from netutils.interface import canonical_interface_name as _upstream_canonical

from muninn.os import OS

# NX-OS interface prefixes that netutils incorrectly canonicalizes.
# mgmt0 is native on Nexus and should not become Management0.
_NXOS_PASSTHROUGH_PREFIXES = ("mgmt",)
_IOS_FOUR_HUNDRED_GIGE_PATTERN = re.compile(
    r"^(?P<prefix>Fou)(?P<suffix>\d.*)$",
    re.IGNORECASE,
)
_IOS_FIVE_GIGE_PATTERN = re.compile(
    r"^Fi(?P<suffix>\d.*)$",
)
_IOS_FIFTY_GIGE_PATTERN = re.compile(
    r"^Fif(?P<suffix>\d.*)$",
)
# Case-sensitive: "CE1" is a common customer-edge device name.
_IOS_CELLULAR_PATTERN = re.compile(
    r"^Ce(?P<suffix>\d.*)$",
)
_IOS_VIRTUAL_PPP_PATTERN = re.compile(
    r"^Vp(?P<suffix>\d.*)$",
)

# Generic Ethernet names do not identify the hardware speed.
_NETIRON_PREFIX_MAP = {
    "e": "Ethernet",
    "eth": "Ethernet",
    "ethernet": "Ethernet",
    "lb": "Loopback",
    "loopback": "Loopback",
    "ve": "Ve",
    "mgmt": "mgmt",
}
_NETIRON_PREFIX_PATTERN = re.compile(
    r"^(?P<prefix>" + "|".join(_NETIRON_PREFIX_MAP) + r")\s*(?P<suffix>\d[\d/]*)$",
    re.IGNORECASE,
)

# Only expand types with a corresponding Comware long form.
_COMWARE_PREFIX_MAP = {
    "ge": "GigabitEthernet",
    "m-ge": "M-GigabitEthernet",
    "xge": "Ten-GigabitEthernet",
    "fge": "FortyGigE",
    "bagg": "Bridge-Aggregation",
    "ragg": "Route-Aggregation",
    "vlan": "Vlan-interface",
    "loop": "LoopBack",
    "inloop": "InLoopBack",
    "reg": "Register-Tunnel",
    "e-ch": "Eth-channel",
}
_COMWARE_PREFIX_PATTERN = re.compile(
    r"^(?P<prefix>" + "|".join(_COMWARE_PREFIX_MAP) + r")(?P<suffix>\d.*)$",
    re.IGNORECASE,
)

# VRP uses its own interface types, including Eth-Trunk, MEth and 40GE.
_VRP_PREFIX_MAP = {
    "ge": "GigabitEthernet",
    "xge": "XGigabitEthernet",
    "eth": "Ethernet",
}
_VRP_PREFIX_PATTERN = re.compile(
    r"^(?P<prefix>" + "|".join(_VRP_PREFIX_MAP) + r")(?P<suffix>\d.*)$",
    re.IGNORECASE,
)

# IOS-XR abbreviated prefixes that netutils does not expand.
_IOSXR_PREFIX_MAP: dict[str, str] = {
    "be": "Bundle-Ether",
    "bv": "BVI",
    "mg": "MgmtEth",
    "nu": "Null",
    "pe": "PW-Ether",
    "tt": "tunnel-te",
}
_IOSXR_PREFIX_PATTERN = re.compile(
    r"^(?P<prefix>" + "|".join(_IOSXR_PREFIX_MAP) + r")(?P<suffix>\d.*)$",
    re.IGNORECASE,
)

# netutils maps "Vl" and "vlan" to "VLAN" but the canonical form is "Vlan".
# Uppercase names are something else: "VLAN0010" is a spanning-tree instance and
# "VL1" an NX-OS OSPF virtual link.
_VLAN_PATTERN = re.compile(r"[Vv]l(?:an)?(?=[\d.]+$)")

# Platforms whose names only need their prefix looked up.
_PREFIX_REWRITES = {
    OS.BROCADE_NETIRON: (_NETIRON_PREFIX_PATTERN, _NETIRON_PREFIX_MAP),
    OS.HP_COMWARE: (_COMWARE_PREFIX_PATTERN, _COMWARE_PREFIX_MAP),
    OS.HUAWEI_VRP: (_VRP_PREFIX_PATTERN, _VRP_PREFIX_MAP),
}

# Platforms where netutils canonicalization is incorrect — these use their
# own naming conventions (e.g. lo0, eth0, ge-0/0/0) that must not be rewritten.
_NETUTILS_PASSTHROUGH_OSES = frozenset(
    {
        OS.ALCATEL_AOS,
        OS.FORTINET_FORTIOS,
        OS.ARUBA_AOSCX,
        OS.CHECKPOINT_GAIA,
        OS.ARUBA_ARUBAOS,
        OS.EXTREME_EXOS,
        OS.HP_PROCURVE,
        OS.JUNIPER_JUNOS,
        OS.MIKROTIK_ROUTEROS,
        OS.NOKIA_SROS,
        OS.ONEACCESS_ONEOS,
        OS.PALOALTO_PANOS,
        OS.LINUX,
        OS.CISCO_AIREOS,
        OS.CISCO_ISE,
        OS.CISCO_VIPTELA,
    }
)


def _is_nxos_native_passthrough(name: str) -> bool:
    name_lower = name.lower()
    return any(name_lower.startswith(p) for p in _NXOS_PASSTHROUGH_PREFIXES)


def _apply_prefix_map(
    name: str,
    pattern: re.Pattern[str],
    prefix_map: dict[str, str],
) -> str:
    """Rewrite an interface name using a prefix lookup table.

    If *name* matches *pattern*, the captured ``prefix`` group is
    looked up (case-insensitively) in *prefix_map* and the name is
    rebuilt as ``<canonical_prefix><suffix>``.  Otherwise *name* is
    returned unchanged.
    """
    match = pattern.match(name)
    if match:
        canonical = prefix_map[match.group("prefix").lower()]
        return f"{canonical}{match.group('suffix')}"
    return name


def _rewrite_ios_prefix(name: str) -> str:
    match = _IOS_FOUR_HUNDRED_GIGE_PATTERN.match(name)
    if match:
        return f"FourHundredGigabitEthernet{match.group('suffix')}"
    match = _IOS_FIVE_GIGE_PATTERN.match(name)
    if match:
        return f"FiveGigabitEthernet{match.group('suffix')}"
    match = _IOS_FIFTY_GIGE_PATTERN.match(name)
    if match:
        return f"FiftyGigabitEthernet{match.group('suffix')}"
    match = _IOS_CELLULAR_PATTERN.match(name)
    if match:
        return f"Cellular{match.group('suffix')}"
    match = _IOS_VIRTUAL_PPP_PATTERN.match(name)
    if match:
        return f"Virtual-PPP{match.group('suffix')}"
    return name


def canonical_interface_name(name: str, *, os: OS) -> str:
    """Return the canonical form of an interface name.

    Thin shim around ``netutils.interface.canonical_interface_name`` that
    corrects platform-specific quirks.

    Args:
        name: Raw interface name (e.g. ``"Eth1/1"``, ``"mgmt0"``).
        os: Operating system context.  When *OS.CISCO_NXOS* or
            *OS.CISCO_ACI* (ACI switches use NX-OS interface naming), the
            NX-OS native ``mgmt0`` form is preserved instead of being
            expanded to ``Management0``.

    Returns:
        Canonical interface name string.
    """
    if rewrite := _PREFIX_REWRITES.get(os):
        return _apply_prefix_map(name, *rewrite)

    if os is OS.HUAWEI_SMARTAX:
        # Frame/slot/port columns can be padded on either side of a slash.
        return re.sub(r"\s*/\s*", "/", name)

    if os is OS.RUCKUS_FASTIRON:
        # The brief table identifies ports without the hardware type.
        return re.sub(
            r"^(?:(?:(?:10|40)?GigabitEthernet\s*|ethernet\s+)(?=\d+(?:/\d+){0,2}$)"
            r"|GigEthernet(?=mgmt\d+$)|Lag\s+(?=lg\d+$))",
            "",
            name,
        )

    if os in _NETUTILS_PASSTHROUGH_OSES:
        return name

    if os in {OS.CISCO_NXOS, OS.CISCO_ACI} and _is_nxos_native_passthrough(name):
        return name

    if os in {OS.CISCO_IOS, OS.CISCO_IOSXE}:
        name = _rewrite_ios_prefix(name)
    elif os is OS.CISCO_IOSXR:
        name = _apply_prefix_map(name, _IOSXR_PREFIX_PATTERN, _IOSXR_PREFIX_MAP)

    if match := _VLAN_PATTERN.match(name):
        return f"Vlan{name[match.end() :]}"
    return _upstream_canonical(name)
