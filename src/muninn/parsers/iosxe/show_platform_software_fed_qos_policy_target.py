"""Parse IOS-XE FED QoS policy target output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fed_qos import HEX, interface, numbers, report
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_qos_policy_target import (
        ShowPlatformSoftwareFedQosPolicyTargetResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("Policy name.")]
Direction = Annotated[str, SchemaDoc("Target direction.")]


class Target(TypedDict, total=False):
    """Target location, states and brief action counts."""

    location: str
    iif_id: str
    config_state: str
    operational_state: str
    tccg: int
    child: int
    mark: int
    police: int
    queue: int
    handle: str


class ShowPlatformSoftwareFedQosPolicyTargetResult(TypedDict):
    """Policy targets by interface and direction."""

    policies: dict[PolicyName, dict[InterfaceName, dict[Direction, Target]]]


_ID = rf"(?:{HEX}|{PLACEHOLDER})"
_PREFIX = rf"(\S+:\S+) (.+?)(?: |(?=0x))({_ID}) (\S+) "
_STATES = r"([^, ]*),([^, ]*)"
# Match whole counters so N/A stays intact between m/p/q delimiters.
_COUNTS = rf"({NUMBER}) ({NUMBER}) ({NUMBER})/({NUMBER})/({NUMBER}) "


def _target_lines(output: str) -> Lines:
    """Handle a wrapped interface and blank right-aligned tccg or child count."""
    output = re.sub(
        rf"(?m)^(\S+:\S+ +{INTERFACE_NAME}) *\r?\n *(?={_ID} )", r"\1 ", output
    )
    # Empty IIF-ID, action counts or state columns still occupy their widths.
    output = re.sub(
        rf"(?m)^(\S+:\S+ +(?:\S+|Control Plane)) {{18,}}(?!(?: |{_ID} ))",
        r"\1 - ",
        output,
    )
    output = re.sub(
        rf"({_ID} +\S+ +{NUMBER} +{NUMBER}) {{9,}}(?=\S+,)", r"\1 -/-/- ", output
    )
    output = re.sub(
        rf"({_ID} +\S+|{NUMBER}/{NUMBER}/{NUMBER}) {{17,}}(?=\S)", r"\1 -,- ", output
    )
    # Column widths start after Dir, even when Loc or Interface overflows.
    output = re.sub(
        rf"({_ID} +\S+)( [ \d]{{4}})( [ \d]{{5}}) (?={NUMBER}/)",
        lambda m: f"{m[1]} {m[2].strip() or '-'} {m[3].strip() or '-'} ",
        output,
    )
    return report(output)


def _target(
    lines: Lines,
    policy: str | None,
    result: ShowPlatformSoftwareFedQosPolicyTargetResult,
) -> None:
    if policy is None:
        row = lines.expect(_PREFIX + _STATES + r" (.+)")
        policy = row[7]
        states = row[5], row[6]
        target = Target()
    else:
        row = lines.expect(_PREFIX + _COUNTS + _STATES + rf"(?: ({_ID}))?")
        states = row[10], row[11]
        target = cast(
            Target,
            numbers(row[0], "tccg child mark police queue", list(row.groups()[4:9])),
        )
        if row[12] and not is_placeholder(row[12]):
            target["handle"] = row[12]
    if is_placeholder(policy):
        raise ValueError(f"Missing policy name: {row[0]}")
    target["location"] = row[1]
    if not is_placeholder(row[3]):
        target["iif_id"] = row[3]
    if not is_placeholder(states[0]):
        target["config_state"] = states[0]
    if not is_placeholder(states[1]):
        target["operational_state"] = states[1]
    targets = (
        result["policies"].setdefault(policy, {}).setdefault(interface(row[2]), {})
    )
    add(targets, row[4], target, row[0])


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos policy"
    r" target brief",
    doc_template=("show platform software fed <mode> qos policy target brief"),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos policy"
    r" target brief",
    doc_template=("show platform software fed switch <switch> qos policy target brief"),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos policy"
    r" target status",
    doc_template=("show platform software fed <mode> qos policy target status"),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos policy"
    r" target status",
    doc_template=(
        "show platform software fed switch <switch> qos policy target status"
    ),
)
class ShowPlatformSoftwareFedQosPolicyTargetParser(
    BaseParser[
        ShowPlatformSoftwareFedQosPolicyTargetResult,
        "ShowPlatformSoftwareFedQosPolicyTargetResultWithNulls",
    ]
):
    """Parse FED QoS policy target output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedQosPolicyTargetResult:
        """Read the reported QoS policy target data."""
        lines = _target_lines(output)
        result = ShowPlatformSoftwareFedQosPolicyTargetResult(policies={})
        if lines.take("TCG status summary:"):
            lines.expect(r"Loc Interface IIF-ID Dir State:\(cfg,opr\) Policy")
            while lines.rows:
                _target(lines, None, result)
        else:
            while lines.rows:
                h = lines.expect("TCG summary for policy: (.+)")
                lines.expect(
                    r"Loc Interface IIF-ID Dir tccg Child #m/p/q State:\(cfg,opr\)"
                )
                _target(lines, h[1], result)
                while lines.rows and not lines.next_line.startswith(
                    "TCG summary for policy:"
                ):
                    _target(lines, h[1], result)
        if not result["policies"]:
            raise ValueError("No policy targets")
        return result
