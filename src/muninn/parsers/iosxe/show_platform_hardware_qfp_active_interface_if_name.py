"""Parse IOS-XE QFP interface information."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, cli_lines, is_placeholder, read_fields
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_interface_if_name import (
        ShowQfpActiveInterfaceIfNameResultWithNulls,
    )


FeatureId = Annotated[str, SchemaDoc("Bound feature number.")]
ProtocolId = Annotated[str, SchemaDoc("FIA protocol number.")]
ProtocolName = Annotated[str, SchemaDoc("Protocol path name.")]
LinkIndex = Annotated[str, SchemaDoc("Member link index.")]
Bucket = Annotated[str, SchemaDoc("Load balance bucket.")]


class Policy(TypedDict, total=False):
    """BGPPA or QPPB configuration and flags."""

    configuration: str
    flags: str


class Protocol(TypedDict):
    """FIA handles and ordered features, including any printed markers."""

    name: NotRequired[str]
    fia_handle_cp: NotRequired[str]
    fia_handle_dp: NotRequired[str]
    features: NotRequired[list[str]]


class PortChannel(TypedDict, total=False):
    """QfpEth bundle configuration and load distribution."""

    bundle_id: int
    dps_address: str
    submap_table_address: str
    bundle_config_table_address: str
    load_balance_table_address: str
    link_config_table_address: str
    bucket: int
    distribution_algorithm: str
    member_links: dict[LinkIndex, str]
    load_balance_table: dict[Bucket, int]
    qos_mode: str
    schedule_id: str
    queue_id: str
    vlan_autosense: str


class Member(TypedDict, total=False):
    """Relationship handle when assigned to a member interface."""

    if_h: int


class Interface(TypedDict, total=False):
    """Interface identifiers, relationships, features, and protocols."""

    state: str
    platform_interface_handle: int
    qfp_interface_handle: int
    rx_uidb: int
    tx_uidb: int
    channel: int
    member_interfaces: dict[InterfaceName, Member]
    ingress: Policy
    egress: Policy
    protocol_states: dict[ProtocolName, str]
    bound_features: dict[FeatureId, str]
    protocols: dict[ProtocolId, Protocol]
    port_channel: PortChannel


class ShowQfpActiveInterfaceIfNameResult(TypedDict):
    """Interface records by canonical name."""

    interfaces: dict[InterfaceName, Interface]


_GENERAL = {
    "Interface state": "state",
    "Platform interface handle": "platform_interface_handle",
    "QFP interface handle": "qfp_interface_handle",
    "Rx uidb": "rx_uidb",
    "Tx uidb": "tx_uidb",
    "Channel": "channel",
}
_BUNDLE = {
    "Bundle ID": "bundle_id",
    "DPS Addr": "dps_address",
    "Submap Table Addr": "submap_table_address",
    "Bundle Config Table Addr": "bundle_config_table_address",
    "Load Balance Table Addr": "load_balance_table_address",
    "Link Config Table Addr": "link_config_table_address",
    "Bucket": "bucket",
    "Distribution Algorithm": "distribution_algorithm",
    "QOS Mode": "qos_mode",
    "Schedule ID": "schedule_id",
    "Queue ID": "queue_id",
    "VLAN AutoSense": "vlan_autosense",
}


def _unique_fields(
    rows: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, str | int]:
    # Check labels before read_fields discards placeholders.
    unique: dict[str, str] = {}
    for row in rows:
        add(unique, " ".join(row.partition(":")[0].split()), row, row)
    return read_fields(rows, labels, integers, strict=True)


def _bundle(lines: Lines) -> PortChannel:
    fields = []
    while row := lines.take(r"[^:]+:\s*.+"):
        fields.append(row[0])
    links: dict[str, str] = {}
    if lines.take(r"\s*Member Link Information"):
        while link := lines.take(rf"\s*Idx:(\d+)\s+->\s+({CELL})"):
            add(links, link[1], link[2], link[0])
    table: dict[str, str | None] = {}
    if lines.take(r"\s*Load Balance Table"):
        while bucket := lines.take(rf"\s*bucket\[(\d+)\]={NUMBER}"):
            add(table, bucket[1], bucket[2], bucket[0])
    fields.extend(lines.rows)
    lines.rows.clear()
    entry = cast(PortChannel, _unique_fields(fields, _BUNDLE, {"bucket", "bundle_id"}))
    if links:
        entry["member_links"] = {
            k: canonical_interface_name(v, os=OS.CISCO_IOSXE)
            for k, v in links.items()
            if not is_placeholder(v)
        }
    if table:
        entry["load_balance_table"] = {k: int(v) for k, v in table.items() if v}
    return entry


def _policy(lines: Lines, direction: str) -> Policy:
    policy = Policy()
    if row := lines.take(rf"\s*{direction}\s*:\s*(.+)\.\s+flags: ({CELL})"):
        if not is_placeholder(row[1]):
            policy["configuration"] = row[1]
        if not is_placeholder(row[2]):
            policy["flags"] = row[2]
    return policy


def _relationships(lines: Lines, entry: Interface) -> None:
    if lines.take("Interface Relationships") and lines.take(
        r"\s*if_h\s+Member Interface Name"
    ):
        members: dict[str, Member] = {}
        while row := lines.take(rf"\s*(?:{NUMBER}\s+)?({INTERFACE_NAME})"):
            name = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
            member = Member(if_h=int(row[1])) if row[1] else Member()
            add(members, name, member, row[0])
        if members:
            entry["member_interfaces"] = members
    if lines.take("BGPPA/QPPB interface configuration information"):
        if ingress := _policy(lines, "Ingress"):
            entry["ingress"] = ingress
        if egress := _policy(lines, "Egress"):
            entry["egress"] = egress
    states: dict[str, str] = {}
    while row := lines.take(r"(\S+)\s+(.+)\."):
        add(states, row[1], row[2], row[0])
    if states:
        entry["protocol_states"] = {
            k: v for k, v in states.items() if not is_placeholder(v)
        }


def _features(lines: Lines, entry: Interface) -> None:
    if lines.take("Features Bound to Interface:"):
        bound: dict[str, str] = {}
        while row := lines.take(r"\s*(\d+)\s+(.+)"):
            add(bound, row[1], row[2], row[0])
        if bound:
            entry["bound_features"] = {
                k: v for k, v in bound.items() if not is_placeholder(v)
            }


def _protocols(lines: Lines, entry: Interface) -> None:
    while row := lines.take(rf"Protocol (\d+) - ({CELL})"):
        protocol = Protocol()
        if not is_placeholder(row[2]):
            protocol["name"] = row[2]
        if handles := lines.take(rf"FIA handle - CP:({CELL})\s+DP:({CELL})"):
            if not is_placeholder(handles[1]):
                protocol["fia_handle_cp"] = handles[1]
            if not is_placeholder(handles[2]):
                protocol["fia_handle_dp"] = handles[2]
        while feature := lines.take(rf"\s+({PLACEHOLDER}|[\w-]+(?: \(\S+\))?)"):
            if has_value(feature[1]):
                protocol.setdefault("features", []).append(feature[1])
        add(entry.setdefault("protocols", {}), row[1], protocol, row[0])


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active interface if-name "
    rf"(?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show platform hardware qfp active interface if-name <interface>",
)
class ShowQfpActiveInterfaceIfNameParser(
    BaseParser[
        ShowQfpActiveInterfaceIfNameResult,
        "ShowQfpActiveInterfaceIfNameResultWithNulls",
    ]
):
    """Parse QFP interface information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpActiveInterfaceIfNameResult:
        """Read QFP interface information."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("General interface information")
        name = lines.expect(r"\s*Interface Name:\s*(\S+)")[1]
        fields = []
        while row := lines.take(r"[^:]+:\s*.+"):
            fields.append(row[0])
        entry = cast(
            Interface,
            _unique_fields(fields, _GENERAL, set(_GENERAL.values()) - {"state"}),
        )
        _relationships(lines, entry)
        _features(lines, entry)
        _protocols(lines, entry)
        if lines.take("QfpEth Port-Channel Information"):
            entry["port_channel"] = _bundle(lines)
        lines.finish()
        return {
            "interfaces": {canonical_interface_name(name, os=OS.CISCO_IOSXE): entry}
        }
