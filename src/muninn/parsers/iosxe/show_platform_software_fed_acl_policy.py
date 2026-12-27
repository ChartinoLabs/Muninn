"""Parse IOS-XE FED interface ACL policies."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_policy import (
        ShowFedAclPolicyResultWithNulls,
    )


AclNumber = Annotated[str, SchemaDoc("ACL number within the policy.")]
AceIndex = Annotated[str, SchemaDoc("ACE index within the ACL.")]
PolicyHandle = Annotated[str, SchemaDoc("Policy handle.")]


class Acl(TypedDict):
    """ACL attributes and handles by ACE index."""

    handle: str
    flags: str
    num_aces: NotRequired[int]
    ace_handles: dict[AceIndex, str]


class IndexedName(TypedDict):
    """Numeric code and symbolic name as printed together."""

    code: str
    name: str


class PolicyInstance(TypedDict):
    """Policy instance information."""

    policy_intf_handle: str
    policy_handle: str
    id: str
    protocol: IndexedName
    feature: IndexedName
    direction: IndexedName
    num_acls: NotRequired[int]
    num_vmrs: NotRequired[int]


class Policy(TypedDict):
    """Policy and ACL information for one interface."""

    direction: NotRequired[str]
    protocol_type: NotRequired[str]
    policy_intf_handle: NotRequired[str]
    name: str
    id: str
    protocol: IndexedName
    feature: IndexedName
    num_acls: NotRequired[int]
    acls: dict[AclNumber, Acl]
    interfaces: NotRequired[list[str]]
    instance: NotRequired[PolicyInstance]


class Interface(TypedDict):
    """Interface metadata and policy handles."""

    mac: NotRequired[str]
    intfinfo: NotRequired[str]
    interface_handle: NotRequired[str]
    interface_type: NotRequired[str]
    if_id: NotRequired[str]
    policies: dict[PolicyHandle, Policy]


class ShowFedAclPolicyResult(TypedDict):
    """Policies by interface and policy handle."""

    interfaces: dict[InterfaceName, Interface]


def _indexed(lines: Lines, label: str) -> IndexedName:
    row = lines.expect(rf"{label}\s*:\s*\[(\d+)\]\s+(\S+)")
    return IndexedName(code=row[1], name=row[2])


def _instance(lines: Lines) -> PolicyInstance:
    lines.expect("Policy instance information")
    instance = PolicyInstance(
        policy_intf_handle=lines.expect(r"Policy intf handle\s*:\s*(\S+)")[1],
        policy_handle=lines.expect(r"Policy handle\s*:\s*(\S+)")[1],
        id=lines.expect(r"ID\s*:\s*(\d+)")[1],
        protocol=_indexed(lines, "Protocol"),
        feature=_indexed(lines, "Feature"),
        direction=_indexed(lines, "Direction"),
    )
    if count := lines.expect(rf"Number of ACLs\s*:\s*{NUMBER}")[1]:
        instance["num_acls"] = int(count)
    if (vmrs := lines.take(rf"Number of VMRs\s*:\s*{NUMBER}-*")) and vmrs[1]:
        instance["num_vmrs"] = int(vmrs[1])
    return instance


def _acl(lines: Lines) -> Acl:
    entry = Acl(
        handle=lines.expect(r"Acl handle\s*:\s*(\S+)")[1],
        flags=lines.expect(r"Acl flags\s*:\s*(\S+)")[1],
        ace_handles={},
    )
    if count := lines.expect(rf"Number of ACEs\s*:\s*{NUMBER}")[1]:
        entry["num_aces"] = int(count)
    while ace := lines.take(r"Ace handle \[(\d+)\]\s*:\s*(\S+)"):
        add(entry["ace_handles"], ace[1], ace[2], ace[0])
    return entry


def _policy(lines: Lines) -> tuple[str, Policy]:
    direction = lines.take(r"Direction:\s*(\S+)")
    if direction:
        protocol = lines.expect(r"Protocol Type:\s*(\S+)")
        interface = lines.expect(r"Policy Intface Handle:\s*(\S+)")
        handle = lines.expect(r"Policy Handle:\s*(\S+)")
        lines.expect("Policy information")
    key = lines.expect(r"Policy handle\s*:\s*(\S+)")
    policy = Policy(
        name=lines.expect(r"Policy name\s*:\s*(.+)")[1],
        id=lines.expect(r"ID\s*:\s*(\d+)")[1],
        protocol=_indexed(lines, "Protocol"),
        feature=_indexed(lines, "Feature"),
        acls={},
    )
    if count := lines.expect(rf"Number of ACLs\s*:\s*{NUMBER}")[1]:
        policy["num_acls"] = int(count)
    if direction:
        if handle[1] != key[1]:
            raise ValueError(f"Conflicting policy handles: {handle[0]} {key[0]}")
        policy["direction"] = direction[1]
        policy["protocol_type"] = protocol[1]
        policy["policy_intf_handle"] = interface[1]
        lines.expect("Complete policy ACL information")
    while number := lines.take(r"Acl number\s*:\s*(\d+)"):
        add(policy["acls"], number[1], _acl(lines), number[0])
    if lines.take(r"Interface\(s\):"):
        policy["interfaces"] = []
        while name := lines.take(INTERFACE_NAME):
            policy["interfaces"].append(
                canonical_interface_name(name[0], os=OS.CISCO_IOSXE)
            )
    if lines.next_line == "Policy instance information":
        policy["instance"] = _instance(lines)
    return key[1], policy


def _interface(lines: Lines) -> Interface:
    interface = Interface(policies={})
    if mac := lines.value(rf"MAC ({MAC_ADDRESS}|{PLACEHOLDER})"):
        interface["mac"] = mac
    if info := lines.take(r"intfinfo:\s*(\S+)"):
        interface["intfinfo"] = info[1]
        interface["interface_handle"] = lines.expect(r"Interface handle:\s*(\S+)")[1]
        interface["interface_type"] = lines.expect(r"Interface Type:\s*(.+)")[1]
        interface["if_id"] = lines.expect(r"if-id:\s*(\S+)")[1]
    while lines.rows and not lines.next_line.startswith("INTERFACE:"):
        key, policy = _policy(lines)
        add(interface["policies"], key, policy, key)
    if not interface["policies"]:
        raise ValueError(f"Expected an ACL policy: {lines.next_line}")
    return interface


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl",
    doc_template="show platform software fed <mode> acl",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl",
    doc_template="show platform software fed switch <switch> acl",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl policy",
    doc_template="show platform software fed <mode> acl policy",
)
class ShowFedAclPolicyParser(
    BaseParser[ShowFedAclPolicyResult, "ShowFedAclPolicyResultWithNulls"]
):
    """Parse FED interface ACL policies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclPolicyResult:
        """Read FED interface ACL policies."""
        rows = [
            line.strip("# ") if line.startswith("#") else line
            for line in cli_lines(output)
            if line.strip("# =-")
        ]
        lines = Lines.from_rows(rows)
        lines.take("Printing Policy Infos")
        interfaces: dict[str, Interface] = {}
        while lines.rows:
            row = lines.expect(r"INTERFACE:\s*(\S+)")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, _interface(lines), row[0])
        if not interfaces:
            raise ValueError("Missing ACL interfaces")
        return {"interfaces": interfaces}
