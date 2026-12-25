"""Parse IOS-XE show group-policy traffic-steering policy sgt output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_group_policy_traffic_steering_policy_sgt import (
        ShowGroupPolicyTrafficSteeringPolicySgtResultWithNulls,
    )

Sgt = Annotated[str, SchemaDoc("Policy security group tag.")]
SourceSgt = Annotated[str, SchemaDoc("Source security group tag.")]
DestinationSgt = Annotated[str, SchemaDoc("Destination security group tag.")]


class SteeringAce(TypedDict, total=False):
    """Traffic steering access control entry."""

    action: str
    protocol: str
    source_port: str
    destination_port: str
    service: str


class Contract(TypedDict, total=False):
    """Steering contract between two security groups."""

    steer_type: int | str
    steer_index: int
    name: str
    ip_protocol_version: str
    refcnt: int
    flag: str
    stale: str
    aces: dict[SequenceNumber, SteeringAce]


class Policy(TypedDict):
    """Source contracts, list status, and policy timers."""

    policy_flag: NotRequired[str]
    source_list: NotRequired[dict[SourceSgt, dict[DestinationSgt, Contract]]]
    destination_list_status: NotRequired[str]
    multicast_list_status: NotRequired[str]
    lifetime_seconds: NotRequired[int]
    last_update_time: NotRequired[str]
    expires_in: NotRequired[str]
    refreshes_in: NotRequired[str]


class ShowGroupPolicyTrafficSteeringPolicySgtResult(TypedDict):
    """Traffic steering policies by security group tag."""

    policies: dict[Sgt, Policy]


def _ace(action: str, protocol: str, src: str, dst: str, service: str) -> SteeringAce:
    ace = SteeringAce()
    if has_value(action):
        ace["action"] = action
    if has_value(protocol):
        ace["protocol"] = protocol
    if has_value(src):
        ace["source_port"] = src
    if has_value(dst):
        ace["destination_port"] = dst
    if has_value(service):
        ace["service"] = service
    return ace


def _contract(lines: Lines) -> Contract:
    contract = Contract()
    if kind := lines.value(r"steer_type\s*=\s*(.+)"):
        contract["steer_type"] = int(kind) if kind.isdecimal() else kind
    if (index := lines.number(r"steer_index\s*=\s*(.+)")) is not None:
        contract["steer_index"] = index
    if name := lines.value(r"name\s*=\s*(.+)"):
        contract["name"] = name
    if version := lines.value(r"IP protocol version\s*=\s*(.+)"):
        contract["ip_protocol_version"] = version
    if (count := lines.number(r"refcnt\s*=\s*(.+)")) is not None:
        contract["refcnt"] = count
    if flag := lines.value(r"flag\s*=\s*(.+)"):
        contract["flag"] = flag
    if stale := lines.value(r"stale\s*=\s*(.+)"):
        contract["stale"] = stale
    if lines.take("Traffic-Steering ACEs:"):
        while row := lines.take(r"(\d+) (\S+) (\S+) (\S+) (\S+) service (\S+)"):
            ace = _ace(*row.groups()[1:])
            add(contract.setdefault("aces", {}), row[1], ace, row[0])
    return contract


def _policy(lines: Lines) -> Policy:
    policy = Policy()
    if flag := lines.value(r"SGT Policy Flag: (.+)"):
        policy["policy_flag"] = flag
    if lines.take("Traffic-Steering Source List:"):
        while pair := lines.take(r"Source SGT: (\S+), Destination SGT: (\S+)"):
            destinations = policy.setdefault("source_list", {}).setdefault(pair[1], {})
            add(destinations, pair[2], _contract(lines), pair[0])
    if destination := lines.value(r"Traffic-Steering Destination List: (.+)"):
        policy["destination_list_status"] = destination
    if multicast := lines.value(r"Traffic-Steering Multicast List: (.+)"):
        policy["multicast_list_status"] = multicast
    if (
        lifetime := lines.number(r"Traffic-Steering Policy Lifetime = (.+) secs")
    ) is not None:
        policy["lifetime_seconds"] = lifetime
    if updated := lines.value(r"Traffic-Steering Policy Last update time = (.+)"):
        policy["last_update_time"] = updated
    if expires := lines.value(r"Policy expires in (\S+) \(dd:hr:mm:sec\)"):
        policy["expires_in"] = expires
    if refreshes := lines.value(r"Policy refreshes in (\S+) \(dd:hr:mm:sec\)"):
        policy["refreshes_in"] = refreshes
    return policy


@register(OS.CISCO_IOSXE, "show group-policy traffic-steering policy sgt")
class ShowGroupPolicyTrafficSteeringPolicySgtParser(
    BaseParser[
        ShowGroupPolicyTrafficSteeringPolicySgtResult,
        "ShowGroupPolicyTrafficSteeringPolicySgtResultWithNulls",
    ]
):
    """Parse show group-policy traffic-steering policy sgt output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowGroupPolicyTrafficSteeringPolicySgtResult:
        """Read the reported group-policy traffic-steering policy sgt data."""
        lines = Lines(command_body(output, cls.command))
        lines.expect("Traffic-Steering SGT Policy")
        lines.expect("=+")
        policies: dict[str, Policy] = {}
        while lines.rows:
            sgt = lines.expect(r"SGT: (\S+)")
            add(policies, sgt[1], _policy(lines), sgt[0])
        if not policies:
            raise ValueError("Missing SGT policies")
        return ShowGroupPolicyTrafficSteeringPolicySgtResult(policies=policies)
