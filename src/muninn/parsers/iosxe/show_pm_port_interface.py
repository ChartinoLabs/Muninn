"""Parse IOS-XE show pm port interface output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._pm_state import StateMachine, state_machine
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_ARGUMENT, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pm_port_interface import (
        ShowPmPortInterfaceResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Port protocol name.")]


class Settings(TypedDict, total=False):
    """Values printed in both operational and configured sections."""

    speed: str
    duplex: str
    mode: str
    encap: str
    dtp_nonegotiate: str
    flowcontrol_receive: str
    flowcontrol_send: str
    unidirectional: str
    protocols: dict[Protocol, str]


class Config(Settings, total=False):
    """Configured VLAN, link, and diagnostic settings."""

    access_mode: str
    access_vlan_id: str
    native_vlan_id: str
    trunk_vlans: str
    prune_vlans: str
    primary_host_vlan_id: str
    secondary_host_vlan_id: str
    primary_promiscuous_vlan_id: str
    secondary_prom_vlans: str
    speedauto: str
    nonegotiate: str
    jumbo_cap: str
    jumbo: str
    mtu: int
    sync_delay: int
    hol: str
    bcast_supp_level: int
    mcast_supp_level: int
    ucast_supp_level: int
    disl: str
    media: str
    dualmode: int
    tdr_ever_run: str
    tdr_in_progress: str
    tdr_result_valid: str
    tdr_err_code: int
    prbs_err_code: int
    prbs: str


class ShowPmPortInterfaceResult(Settings):
    """Port identifiers, operational settings, state machine, and configuration."""

    port: str
    pd: str
    swidb: str
    swidb_type: str
    sb: str
    hwidb: NotRequired[str]
    if_number: NotRequired[int]
    hw_if_index: NotRequired[int]
    snmp_if_index: NotRequired[int]
    snmp_if_index_parenthetical: NotRequired[int]
    ptrunkgroup: NotRequired[int]
    ptrunkgroup_type: NotRequired[str]
    admin: NotRequired[str]
    admin_parenthetical: NotRequired[str]
    line: NotRequired[str]
    line_parenthetical: NotRequired[str]
    oper_error: NotRequired[str]
    assigned_mac_address: NotRequired[str]
    idb_port_vlan_id: NotRequired[str]
    default_vlan_id: NotRequired[str]
    internal_vlan: NotRequired[str]
    remap_vlan: NotRequired[str]
    dtp_special: NotRequired[str]
    pagp_special: NotRequired[str]
    link_flap_count: NotRequired[int]
    dtp_flap_count: NotRequired[int]
    pagp_flap_count: NotRequired[int]
    oper_vlan: NotRequired[str]
    flag: NotRequired[int]
    state_machine: NotRequired[StateMachine]
    vp: NotRequired[list[str]]
    vlans: NotRequired[list[str]]
    trunk_vlans: NotRequired[list[str]]
    fwd_vlans: NotRequired[list[str]]
    currently_pruned_vlans: NotRequired[list[str]]
    previously_pruned_vlans: NotRequired[list[str]]
    config: NotRequired[Config]


_COMMON = (
    r"flowcontrol receive: (?P<flowcontrol_receive>\S+) "
    r"flowcontrol send: (?P<flowcontrol_send>\S+)",
    r"unidirectional: (?P<unidirectional>.+)",
    r"protocols: (?P<protocols>.+)",
)
_OPERATIONAL = (
    r"hwidb (?P<hwidb>\S+)",
    r"if_number = (?P<if_number>\S+) hw_if_index = (?P<hw_if_index>\S+) "
    r"snmp_if_index = (?P<snmp_if_index>\S+)\((?P<snmp_if_index_parenthetical>\S+)\) "
    r"ptrunkgroup = (?P<ptrunkgroup>\S+)\((?P<ptrunkgroup_type>.+)\)",
    r"admin (?P<admin>.+?)\((?P<admin_parenthetical>.+?)\) "
    r"line (?P<line>.+?)\((?P<line_parenthetical>.+?)\) operErr (?P<oper_error>.+)",
    rf"port assigned mac address (?P<assigned_mac_address>{MAC_ADDRESS})",
    r"idb port vlan id (?P<idb_port_vlan_id>\S+) default "
    r"vlan id (?P<default_vlan_id>\S+)",
    r"internalVlan (?P<internal_vlan>\S+) remapVlan (?P<remap_vlan>\S+)",
    r"dtp special (?P<dtp_special>\S+) pagp special (?P<pagp_special>\S+)",
    r"speed: (?P<speed>\S+) duplex: (?P<duplex>\S+) mode: "
    r"(?P<mode>.+?) encap: (?P<encap>\S+)",
    r"dtp nonegotiate: (?P<dtp_nonegotiate>\S+)",
    r"linkflapcnt: (?P<link_flap_count>\S+) dtpflapcnt: (?P<dtp_flap_count>\S+) "
    r"pagpflapcnt: (?P<pagp_flap_count>\S+)",
    r"operVlan: (?P<oper_vlan>\S+)",
    r"flag: (?P<flag>\S+)",
    r"vp: (?P<vp>.+)",
    r"vlans: (?P<vlans>.+)",
    r"trunkVlans: (?P<trunk_vlans>.+)",
    r"fwdVlans: (?P<fwd_vlans>.+)",
    r"currentlyPrunedVlans: (?P<currently_pruned_vlans>.+)",
    r"previouslyPrunedVlans: (?P<previously_pruned_vlans>.+)",
    *_COMMON,
)
_CONFIG = (
    r"access mode: (?P<access_mode>.+?) access vlanid: (?P<access_vlan_id>\S+) "
    r"native vlanid: (?P<native_vlan_id>\S+)",
    r"trunkVlans: (?P<trunk_vlans>.+)",
    # The range can run directly into the primary host label.
    r"pruneVlans: (?P<prune_vlans>.+?)\s*"
    r"primary host vlanid: (?P<primary_host_vlan_id>\S+) "
    r"secondary host vlanid: (?P<secondary_host_vlan_id>\S+)",
    r"primary promiscuous vlanid: (?P<primary_promiscuous_vlan_id>\S+)",
    r"secondary prom vlans: (?P<secondary_prom_vlans>.+)",
    r"speed: (?P<speed>\S+) speedauto: (?P<speedauto>\S+) "
    r"duplex: (?P<duplex>\S+) mode: (?P<mode>.+)",
    r"encap: (?P<encap>\S+) nonegotiate: (?P<nonegotiate>\S+)",
    r"jumbo cap: (?P<jumbo_cap>\S+) jumbo: (?P<jumbo>\S+) mtu: (?P<mtu>\S+) "
    r"sync-delay: (?P<sync_delay>\S+) HOL: (?P<hol>.+)",
    r"bcast-supp-level: (?P<bcast_supp_level>\S+) "
    r"mcast-supp-level: (?P<mcast_supp_level>\S+) "
    r"ucast-supp-level: (?P<ucast_supp_level>\S+)",
    r"disl: (?P<disl>\S+) dtp nonegotiate: (?P<dtp_nonegotiate>\S+) "
    r"media: (?P<media>.+?) dualmode (?P<dualmode>\S+)",
    r"tdr_ever_run: (?P<tdr_ever_run>\S+) tdr_in_progress: (?P<tdr_in_progress>\S+) "
    r"tdr_result_valid: (?P<tdr_result_valid>\S+)",
    r"tdr_err_code: (?P<tdr_err_code>\S+), prbs_err_code: (?P<prbs_err_code>\S+)",
    r"PRBS: (?P<prbs>.+)",
    *_COMMON,
)
_NUMBERS = {
    "if_number",
    "hw_if_index",
    "snmp_if_index",
    "snmp_if_index_parenthetical",
    "ptrunkgroup",
    "link_flap_count",
    "dtp_flap_count",
    "pagp_flap_count",
    "flag",
    "mtu",
    "sync_delay",
    "bcast_supp_level",
    "mcast_supp_level",
    "ucast_supp_level",
    "dualmode",
    "tdr_err_code",
    "prbs_err_code",
}


def _value(key: str, value: str, config: bool) -> object:
    if key in _NUMBERS:
        return int(value)
    if key == "protocols":
        protocols: dict[str, str] = {}
        for token in value.split():
            name, state = token.split("=")
            if not name or not state:
                raise ValueError(f"Invalid protocol: {token}")
            add(protocols, name, state, value)
        return {name: state for name, state in protocols.items() if reported(state)}
    if key in {"vp", "vlans"} or key.endswith("_vlans"):
        if not re.fullmatch(r"\d+(?:[- ,]\d+)*", value):
            raise ValueError(f"Invalid VLAN list: {value}")
        return value if config else value.split()
    return value


def _fields(lines: Lines, *, config: bool) -> dict[str, object]:
    result: dict[str, object] = {}
    seen: set[str] = set()
    patterns = _CONFIG if config else _OPERATIONAL
    while lines.rows and lines.next_line != "Config values:":
        if not config and lines.next_line.startswith("sm("):
            header = lines.next_line
            add(result, "state_machine", state_machine(lines), header)
            continue
        line = " ".join(lines.rows.popleft().split())
        for pattern in patterns:
            if match := re.fullmatch(pattern, line):
                break
        else:
            raise ValueError(f"Invalid port setting: {line}")
        for key, value in match.groupdict().items():
            if key in seen:
                raise ValueError(f"Duplicate port setting: {line}")
            seen.add(key)
            if reported(value):
                try:
                    result[key] = _value(key, value, config)
                except ValueError as exc:
                    raise ValueError(f"Invalid port value: {line}") from exc
    return result


@register(
    OS.CISCO_IOSXE,
    rf"show pm port interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show pm port interface <interface>",
)
class ShowPmPortInterfaceParser(
    BaseParser[ShowPmPortInterfaceResult, "ShowPmPortInterfaceResultWithNulls"]
):
    """Parse show pm port interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPmPortInterfaceResult:
        """Read the live settings separately from Config values."""
        lines = Lines("\n".join(cli_lines(output)))
        header = lines.expect(
            r"port (?P<port>\d+/\d+)\s+pd (?P<pd>\S+) swidb (?P<swidb>\S+)"
            r"\((?P<swidb_type>.+?)\)\s+sb (?P<sb>\S+)"
        )
        result: dict[str, object] = dict(header.groupdict())
        result.update(_fields(lines, config=False))
        if lines.take("Config values:"):
            result["config"] = _fields(lines, config=True)
        lines.finish()
        return cast(ShowPmPortInterfaceResult, result)
