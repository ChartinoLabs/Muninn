"""Parse IOS-XE show cts output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_servers import ListName, ServerList, installed_lists
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_cts_role_based_sgt_map_all import (
    BindingSource,
    read_binding_summary,
)
from muninn.parsers.iosxe.show_cts_sxp_connections import (
    ShowCtsSxpConnectionsResult,
    read_sxp_connections,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts import ShowCtsResultWithNulls


Mode = Annotated[str, SchemaDoc("CTS interface mode.")]
IfcState = Annotated[str, SchemaDoc("CTS interface state.")]
Event = Annotated[str, SchemaDoc("CTS event, such as authentication success.")]


class ShowCtsResult(TypedDict):
    """TrustSec settings, statistics, and operational summaries."""

    device_identity: NotRequired[str]
    global_sgt_caching: NotRequired[str]
    ingress_sgt_caching: NotRequired[str]
    sg_epg_translation_status: NotRequired[str]
    interfaces_by_mode: NotRequired[dict[Mode, int]]
    interfaces_by_ifc_state: NotRequired[dict[IfcState, int]]
    events: NotRequired[dict[Event, int]]
    installed_lists: NotRequired[dict[ListName, ServerList]]
    pac_valid_until: NotRequired[str]
    environment_data_last_received: NotRequired[str]
    environment_data_valid_until: NotRequired[str]
    sxp_connections: NotRequired[ShowCtsSxpConnectionsResult]
    active_bindings: NotRequired[dict[AddressFamily, dict[BindingSource, int]]]
    role_based_enforcement: NotRequired[str]
    role_based_vlan_enforcement: NotRequired[str]
    trusted_interfaces: NotRequired[int]
    untrusted_interfaces: NotRequired[int]


def _global(lines: Lines, result: ShowCtsResult) -> None:
    if identity := lines.value(r'CTS device identity: "(.*)"'):
        result["device_identity"] = identity
    if caching := lines.value("CTS global sgt-caching: (.+)"):
        result["global_sgt_caching"] = caching
    if ingress := lines.value("CTS Ingress sgt-caching: (.+)"):
        result["ingress_sgt_caching"] = ingress
    if translation := lines.value("CTS sg-epg translation status: (.+)"):
        result["sg_epg_translation_status"] = translation
    if modes := lines.counts(r"Number of CTS interfaces in (.+) mode: "):
        result["interfaces_by_mode"] = modes
    if lines.take("Number of CTS interfaces in corresponding IFC state"):
        result["interfaces_by_ifc_state"] = lines.counts(r"(\S+)\s+state:\s+")
    if lines.take("CTS events statistics:"):
        result["events"] = lines.counts(r"([^:]+?)\s*:\s*")
    if lists := installed_lists(lines):
        result["installed_lists"] = lists


def _heading(lines: Lines, title: str) -> bool:
    if not lines.rows or not lines.next_line.startswith("==="):
        return False
    if len(lines.rows) < 2 or lines.rows[1] != title:
        return False
    lines.expect("=+")
    lines.expect(title)
    lines.expect("=+")
    return True


def _summaries(lines: Lines, result: ShowCtsResult) -> None:
    if (
        _heading(lines, "CTS PAC Summary")
        and lines.take("PAC-Info:")
        and (valid := lines.value("PAC Valid Until: (.+)"))
    ):
        result["pac_valid_until"] = valid
    if _heading(lines, "CTS Environment-Data Summary"):
        if last := lines.value("Environment Data Last Received: (.+)"):
            result["environment_data_last_received"] = last
        if until := lines.value(r"Environment Data Valid Until: (.+) \(dd:hr:mm:sec\)"):
            result["environment_data_valid_until"] = until
    if _heading(lines, "SXP Connections Summary"):
        result["sxp_connections"] = read_sxp_connections(lines)
        lines.take("=+")
    if _heading(lines, "Summary of IPv4 & IPv6 IP-SGT bindings"):
        bindings: dict[str, dict[str, int]] = {}
        while family := lines.take(r"-(IPv[46])-"):
            if family[1] in bindings:
                raise ValueError(f"Duplicate binding family: {family[0]}")
            lines.expect("IP-SGT Active Bindings Summary")
            bindings[family[1]] = read_binding_summary(lines)
        result["active_bindings"] = bindings


def _enforcement(lines: Lines, result: ShowCtsResult) -> None:
    if role := lines.value(r"CTS Role Based Enforcement:\s*(.+)"):
        result["role_based_enforcement"] = role
    if vlan := lines.value(r"CTS Role Based VLAN Enforcement:\s*(.+)"):
        result["role_based_vlan_enforcement"] = vlan
    if _heading(lines, "Trusted/Un-Trusted Links"):
        if (trusted := lines.number("Number of Trusted interfaces = (.+)")) is not None:
            result["trusted_interfaces"] = trusted
        if (
            untrusted := lines.number("Number of Un-Trusted interfaces = (.+)")
        ) is not None:
            result["untrusted_interfaces"] = untrusted


@register(OS.CISCO_IOSXE, "show cts")
class ShowCtsParser(BaseParser[ShowCtsResult, "ShowCtsResultWithNulls"]):
    """Parse show cts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsResult:
        """Read the global settings and each reported summary."""
        lines = Lines.cts(output, "show cts")
        result = ShowCtsResult()
        _global(lines, result)
        _summaries(lines, result)
        _enforcement(lines, result)
        if lines.next_line.startswith("===") and len(lines.rows) > 1:
            raise ValueError(f"Unexpected CTS heading: {lines.rows[1]}")
        lines.finish()
        if not result:
            raise ValueError("Missing CTS data")
        return result
