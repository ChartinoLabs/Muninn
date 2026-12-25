"""Shared policy headings and target tables for IOS-XE first-hop security."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.os import OS
from muninn.parsers.iosxe._fhs import MISSING, present
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

TargetName = Annotated[str, SchemaDoc("Target interface or VLAN label.")]
PolicyName = Annotated[str, SchemaDoc("Applied policy name.")]
FeatureName = Annotated[str, SchemaDoc("Feature name.")]


class Application(TypedDict):
    """Range printed for a policy and feature on this target."""

    target_range: NotRequired[str]


class Target(TypedDict):
    """Policy names and features mapped to their target ranges."""

    type: NotRequired[str]
    policies: dict[PolicyName, dict[FeatureName, Application]]


Targets = dict[TargetName, Target]


def policy_name(lines: Lines, feature: str) -> str:
    """Read the configured policy name."""
    return lines.expect(rf"{feature} policy (\S+) configuration:")[1]


_TARGET = rf"(vlan \d+|{INTERFACE_NAME})"
_PREFIX = _TARGET + r"(?:\s+|(?=[A-Za-z]))(\S+)\s+"
_APPLICATION = rf"(\S+)\s+((?!vlan )\S+(?: \S+)*?)(?:\s+(vlan .+|{MISSING}))?"


def _target_row(lines: Lines, header: str) -> re.Match[str]:
    kind, policy = header.index("Type"), header.index("Policy")
    width = header.index("Feature") - policy
    # Long target or policy names can push subsequent columns onto the next line.
    if first := lines.take(_TARGET + rf"(?:\s+\S+\s+\S{{{width},}})?"):
        if not lines.next_line or re.match(_TARGET + r"\s", lines.next_line):
            raise ValueError(f"Incomplete policy target: {first[0]}")
        lines.rows[0] = first[0] + " " + lines.next_line
    line = lines.next_line
    if line[kind:policy].isspace():
        line = line[:kind] + "-" + line[kind + 1 :]
    # Split touching columns only when the range still lines up with the
    # heading. Longer, space-delimited policy names must remain intact.
    full = re.fullmatch(_PREFIX + rf"(\S{{{width}}})(\S+(?: \S+)*?)\s+(vlan .+)", line)
    if full and full.start(5) <= header.index("Target range") + 1:
        line = line[: full.start(4)] + " " + line[full.start(4) :]
    lines.rows[0] = line
    row = lines.expect(_PREFIX + _APPLICATION)
    if row.start(3) - row.end(2) >= width or not present(row[3]):
        raise ValueError(f"Missing policy: {row[0]}")
    return row


def targets(lines: Lines, policy: str | None = None) -> Targets:
    """Read all applications, including multiple features on one port."""
    if policy is not None:
        lines.expect(
            rf"Policy {re.escape(policy)} is applied on the following targets:"
        )
    header = lines.expect(r"Target\s+Type\s+Policy\s+Feature\s+Target range")
    result: Targets = {}
    while lines.next_line:
        row = _target_row(lines, header[0])
        name, kind, applied, feature, span = row.groups()
        if not name.startswith("vlan "):
            name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        target = result.setdefault(name, Target(policies={}))
        if present(kind) and target.setdefault("type", kind) != kind:
            raise ValueError(f"Conflicting target type: {row[0]}")
        features = target["policies"].setdefault(applied, {})
        if feature in features:
            raise ValueError(f"Conflicting policy target: {row[0]}")
        application = Application()
        if span and present(span):
            application["target_range"] = span
        features[feature] = application
    return result
