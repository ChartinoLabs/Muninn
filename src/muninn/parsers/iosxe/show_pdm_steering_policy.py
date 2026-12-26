"""Parse IOS-XE show pdm steering policy output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

from ._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
    named_blocks,
)
from ._pdm_steering import ServiceDetail, ServiceName, service_details

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pdm_steering_policy import (
        ShowPdmSteeringPolicyResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("Steering policy name.")]


class SteeringRule(TypedDict, total=False):
    """Protocol, ports, action and match count for a policy rule."""

    action: str
    protocol: str
    src_port: str
    dst_port: str
    service: str
    matches: int
    service_details: dict[ServiceName, ServiceDetail]


class SteeringPolicy(TypedDict):
    """Steering rules by sequence number."""

    policy_id: NotRequired[int]
    rules: dict[SequenceNumber, SteeringRule]


class ShowPdmSteeringPolicyResult(TypedDict):
    """Steering policies and optional service details."""

    policies: dict[PolicyName, SteeringPolicy]


_POLICY = re.compile(r"Steering Policy\s+(\S+)")
_RULE = (
    rf"(\d+)\s+(?P<action>{CELL})\s+protocol\s+(?P<protocol>{CELL})"
    r"\s+src-port\s+(?P<src_port>.+?)\s+dst-port\s+(?P<dst_port>.+?)"
    rf"\s+service\s+(?P<service>{CELL})\s+\((?P<matches>{CELL})\s+match(?:es)?\)"
)


def _policy(rows: list[str]) -> SteeringPolicy:
    policy = SteeringPolicy(rules={})
    if rows and (match := re.fullmatch(r"Policy ID:\s*(.+)", rows[0])):
        if (number := counter_value(match[1], rows[0])) is not None:
            policy["policy_id"] = number
        rows = rows[1:]
    for header, details in blocks(rows, _RULE):
        fields = header.groupdict()
        count = counter_value(fields.pop("matches"), header[0])
        rule = cast(
            SteeringRule,
            {key: value for key, value in fields.items() if not is_placeholder(value)},
        )
        if count is not None:
            rule["matches"] = count
        if details:
            rule["service_details"] = service_details(details)
        add(policy["rules"], header[1], rule, header[0])
    if not policy["rules"]:
        raise ValueError("Missing steering policy rules")
    return policy


@register(
    OS.CISCO_IOSXE,
    r"show pdm steering policy (?P<policy>\S+) detail",
    doc_template="show pdm steering policy <policy> detail",
)
@register(OS.CISCO_IOSXE, "show pdm steering policy")
class ShowPdmSteeringPolicyParser(
    BaseParser[ShowPdmSteeringPolicyResult, "ShowPdmSteeringPolicyResultWithNulls"]
):
    """Parse show pdm steering policy."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPdmSteeringPolicyResult:
        """Read the CLI output."""
        policies = named_blocks(cli_lines(output), _POLICY)
        return {"policies": {name: _policy(rows) for name, rows in policies.items()}}
