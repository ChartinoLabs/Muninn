"""Parse IOS-XE show device-tracking capture-policy output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.parsers.iosxe._fhs_policy import PolicyName, TargetName
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_capture_policy import (
        ShowDeviceTrackingCapturePolicyResultWithNulls,
    )

Signature = Annotated[str, SchemaDoc("Hardware policy signature.")]
RuleName = Annotated[str, SchemaDoc("Capture rule name.")]


class Target(TypedDict):
    """A target in the hardware policy database."""

    type: str
    handle: str


class HardwarePolicy(TypedDict):
    """Target count and handles for one signature."""

    target_count: NotRequired[int]
    targets: dict[TargetName, Target]


class SoftwarePolicy(TypedDict):
    """Feature and status for one software policy."""

    feature: str
    status: NotRequired[str]


class Rule(TypedDict):
    """Capture rule and matching features."""

    protocol: str
    mask: str
    action: str
    match1: NotRequired[int]
    match2: NotRequired[int]
    feature_count: NotRequired[int]
    features: list[str]


class CaptureTarget(TypedDict):
    """Policies and capture rules for an interface or VLAN."""

    hardware_policy_signature: str
    policy_count: NotRequired[int]
    rule_count: NotRequired[int]
    sig: str
    software_policies: dict[PolicyName, SoftwarePolicy]
    rules: dict[RuleName, Rule]


class ShowDeviceTrackingCapturePolicyResult(TypedDict):
    """The optional hardware policy database and the target database."""

    hardware_policies: NotRequired[dict[Signature, HardwarePolicy]]
    targets: dict[TargetName, CaptureTarget]


_INTERFACE = (
    rf"show device-tracking capture-policy interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT})"
)
_VLAN = r"show device-tracking capture-policy vlan (?P<vlan>\d+)"
_TARGET = rf"(vlan \d+|{INTERFACE_NAME})\s+"


def _name(value: str) -> str:
    if value.startswith("vlan "):
        return value
    return canonical_interface_name(value, os=OS.CISCO_IOSXE)


def _policies(lines: Lines) -> dict[str, HardwarePolicy]:
    policies: dict[str, HardwarePolicy] = {}
    while row := lines.take(rf"HW Policy (\S+) #targets:({NUMBER})"):
        policy = HardwarePolicy(targets={})
        if row[2].isdecimal():
            policy["target_count"] = int(row[2])
        add(policies, row[1], policy, row[0])
        while target := lines.take("Target " + _TARGET + r"type (\S+) handle (\S+)"):
            add(
                policy["targets"],
                _name(target[1]),
                Target(type=target[2], handle=target[3]),
                target[0],
            )
    lines.expect("Target DB:")
    return policies


def _rules(lines: Lines) -> dict[str, Rule]:
    rules: dict[str, Rule] = {}
    while row := lines.take(
        r"Rule (.+?) Protocol (\S+) mask (\S+) action (\S+) "
        rf"match1 ({NUMBER}) match2 ({NUMBER})\s*#feat:({NUMBER})"
    ):
        rule = Rule(
            protocol=row[2],
            mask=row[3],
            action=row[4],
            features=[],
        )
        if row[5].isdecimal():
            rule["match1"] = int(row[5])
        if row[6].isdecimal():
            rule["match2"] = int(row[6])
        if row[7].isdecimal():
            rule["feature_count"] = int(row[7])
        add(rules, row[1], rule, row[0])
        while feature := lines.take(r"feature (.+)"):
            rule["features"].append(feature[1])
    return rules


def _target(row: re.Match[str], lines: Lines) -> CaptureTarget:
    policies: dict[str, SoftwarePolicy] = {}
    while lines.next_line.startswith("SW policy "):
        if start := lines.take(r"SW policy \S+"):
            lines.rows.appendleft(start[0] + " " + lines.expect(r"feature .+")[0])
        policy = lines.expect(r"SW policy (\S+) feature (.+?)(?: - (.+))?")
        entry = SoftwarePolicy(feature=policy[2])
        if present(policy[3]):
            entry["status"] = policy[3]
        add(policies, policy[1], entry, policy[0])
    target = CaptureTarget(
        hardware_policy_signature=row[2],
        sig=row[5],
        software_policies=policies,
        rules=_rules(lines),
    )
    if row[3].isdecimal():
        target["policy_count"] = int(row[3])
    if row[4].isdecimal():
        target["rule_count"] = int(row[4])
    return target


@register(
    OS.CISCO_IOSXE,
    _INTERFACE,
    doc_template="show device-tracking capture-policy interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    _VLAN,
    doc_template="show device-tracking capture-policy vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show device-tracking capture-policy")
class ShowDeviceTrackingCapturePolicyParser(
    BaseParser[
        ShowDeviceTrackingCapturePolicyResult,
        "ShowDeviceTrackingCapturePolicyResultWithNulls",
    ]
):
    """Parse show device-tracking capture-policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingCapturePolicyResult:
        """Read the CLI output."""
        lines = report_lines(
            output, rf"{_INTERFACE}|{_VLAN}|show device-tracking capture-policy"
        )
        result = ShowDeviceTrackingCapturePolicyResult(targets={})
        if lines.take("HW Policy DB:"):
            result["hardware_policies"] = _policies(lines)
        while lines.next_line:
            row = lines.expect(
                "HW Target "
                + _TARGET
                + rf"HW policy signature (\S+) policies#:({NUMBER}) "
                rf"rules(?:#:| )({NUMBER}) sig (\S+)"
            )
            add(result["targets"], _name(row[1]), _target(row, lines), row[0])
        if not result["targets"]:
            raise ValueError("Missing capture targets")
        return result
