"""Parse IOS-XE show cts policy sgt <sgt> output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_rbacl import Rbacl, flags, read_acl
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_policy_sgt import ShowCtsPolicySgtResultWithNulls


PeerPolicy = Annotated[str, SchemaDoc("Peer policy address.")]
SourceSgt = Annotated[str, SchemaDoc("Source security group tag and name.")]
DestinationSgt = Annotated[str, SchemaDoc("Destination security group tag and name.")]
AclIndex = Annotated[str, SchemaDoc("RBACL index within the group pair.")]


class PolicyAcl(Rbacl):
    """ACL installed for a source and destination SGT pair."""

    rbacl_type: str
    name: str


SourceList = dict[SourceSgt, dict[DestinationSgt, dict[AclIndex, PolicyAcl]]]


class ShowCtsPolicySgtResult(TypedDict):
    """TrustSec policy settings, group references, ACLs, and timers."""

    rbacl_monitor_all: str
    rbacl_ip_version_supported: str
    sgt_tag: str
    bypass_rbm: NotRequired[int]
    sgt_download_disabled_flags: NotRequired[str]
    dynamic_ingress_filtering: str
    rbacl_download_list_req: NotRequired[int]
    sgt: str
    address: str
    peer_policies: NotRequired[dict[PeerPolicy, str]]
    sessions_waiting_for_installation: NotRequired[list[str]]
    sessions_waiting_for_uninstallation: NotRequired[list[str]]
    num_stale_rbacls: NotRequired[int]
    sgt_policy_flag: NotRequired[str]
    flags: NotRequired[list[str]]
    rbacl_source_list: NotRequired[SourceList]
    rbacl_destination_list: NotRequired[str]
    rbacl_multicast_list: NotRequired[str]
    rbacl_policy_lifetime_seconds: NotRequired[int]
    rbacl_policy_last_update_time: NotRequired[str]
    policy_expires_in: NotRequired[str]
    policy_refreshes_in: NotRequired[str]
    cache_data_applied: NotRequired[str]


def _source_list(lines: Lines) -> SourceList:
    sources: SourceList = {}
    while pair := lines.take(r"Source SGT:\s*(\S+), Destination SGT:\s*(\S+)"):
        kind = lines.expect(r"rbacl_type\s*=\s*(\S+)")[1]
        index = lines.expect(r"rbacl_index\s*=\s*(\d+)")
        name, acl = read_acl(lines)
        acls = sources.setdefault(pair[1], {}).setdefault(pair[2], {})
        add(acls, index[1], PolicyAcl(**acl, name=name, rbacl_type=kind), index[0])
    return sources


def _references(lines: Lines, result: ShowCtsPolicySgtResult) -> None:
    if lines.take("peer-policy referencing this SGT policy:"):
        peers: dict[str, str] = {}
        while peer := lines.take(r"peer_policy=(\S+) flag=(\S+)"):
            add(peers, peer[1], peer[2], peer[0])
        result["peer_policies"] = peers
    if lines.take("session waiting for installation:"):
        result["sessions_waiting_for_installation"] = []
    if lines.take("session waiting for un-installation:"):
        result["sessions_waiting_for_uninstallation"] = []


def _lists(lines: Lines, result: ShowCtsPolicySgtResult) -> None:
    if names := flags(lines):
        result["flags"] = names
    if lines.take("RBACL Source List:"):
        result["rbacl_source_list"] = _source_list(lines)
    if destination := lines.value(r"RBACL Destination List:\s*(.+)"):
        result["rbacl_destination_list"] = destination
    if multicast := lines.value(r"RBACL Multicast List:\s*(.+)"):
        result["rbacl_multicast_list"] = multicast


def _timers(lines: Lines, result: ShowCtsPolicySgtResult) -> None:
    if (lifetime := lines.number(r"RBACL Policy Lifetime = (\S+) secs")) is not None:
        result["rbacl_policy_lifetime_seconds"] = lifetime
    if updated := lines.value(r"RBACL Policy Last update time = (.+)"):
        result["rbacl_policy_last_update_time"] = updated
    if expires := lines.value(r"Policy expires in (\S+) \(dd:hr:mm:sec\)"):
        result["policy_expires_in"] = expires
    if refresh := lines.value(r"Policy refreshes in (\S+) \(dd:hr:mm:sec\)"):
        result["policy_refreshes_in"] = refresh
    if applied := lines.value("Cache data applied = (.+)"):
        result["cache_data_applied"] = applied


@register(
    OS.CISCO_IOSXE,
    r"show cts policy sgt (?P<sgt>\d+)",
    doc_template="show cts policy sgt <sgt>",
)
class ShowCtsPolicySgtParser(
    BaseParser[ShowCtsPolicySgtResult, "ShowCtsPolicySgtResultWithNulls"]
):
    """Parse show cts policy sgt <sgt>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsPolicySgtResult:
        """Read show cts policy sgt <sgt> output."""
        lines = Lines.cts(output, r"show cts policy sgt \d+")
        lines.expect("CTS SGT Policy")
        lines.expect("=+")
        monitor = lines.expect(r"RBACL Monitor All\s*:\s*(.+)")[1]
        versions = lines.expect(r"RBACL IP Version Supported:\s*(.+)")[1]
        tag = lines.expect(r"show sgt_tag:\s*(\S+)")[1]
        bypass = lines.number(r"bypass RBM:\s*(.+)")
        disabled = lines.value(r"sgt_download_disabled_flags:\s*(.+)")
        filtering = lines.expect(r"Dynamic ingress filtering:\s*(.+)")[1]
        requests = lines.number(r"rbacl_download_list req:\s*(.+)")
        sgt = lines.expect(r"SGT:\s*(\S+)\s+\(address=(\S+)\)")
        result = ShowCtsPolicySgtResult(
            rbacl_monitor_all=monitor,
            rbacl_ip_version_supported=versions,
            sgt_tag=tag,
            dynamic_ingress_filtering=filtering,
            sgt=sgt[1],
            address=sgt[2],
        )
        if disabled:
            result["sgt_download_disabled_flags"] = disabled
        if bypass is not None:
            result["bypass_rbm"] = bypass
        if requests is not None:
            result["rbacl_download_list_req"] = requests
        _references(lines, result)
        if (stale := lines.number(r"num_stale_rbacls = (.+):")) is not None:
            result["num_stale_rbacls"] = stale
        if flag := lines.value(r"SGT Policy Flag:\s*(.+)"):
            result["sgt_policy_flag"] = flag
        _lists(lines, result)
        _timers(lines, result)
        lines.finish()
        return result
