"""Parse NX-OS IPv4 and IPv6 rules with multiple protocols."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._fields import field_value
from muninn.parsers.nxos._routing import present
from muninn.parsers.nxos._tables import NUMBER, blocks, check_new
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.service_hypershield_agwctl_policies_show import (
        ServiceHypershieldAgwctlPoliciesShowResultWithNulls,
    )


PolicyName = Annotated[
    str, SchemaDoc("Policy name as printed, including its namespace.")
]
RuleNumber = Annotated[str, SchemaDoc("Policy rule number.")]
Protocol = Annotated[str, SchemaDoc("Policy protocol name.")]


class Endpoint(TypedDict, total=False):
    """Endpoint selectors and port ranges by protocol."""

    cidr: str
    vrf: VrfName
    protocols: dict[Protocol, list[str]]


class Rule(TypedDict):
    """Policy action and optional endpoint selectors."""

    action: NotRequired[str]
    rule_name: NotRequired[str]
    source: NotRequired[Endpoint]
    destination: NotRequired[Endpoint]


class Policy(TypedDict):
    """Printed rule count and rules by number."""

    total_rules: NotRequired[int]
    rules: dict[RuleNumber, Rule]


class ServiceHypershieldAgwctlPoliciesShowResult(TypedDict):
    """Client response and policies in the returned excerpt."""

    client_response: str
    total_policies: NotRequired[int]
    policies: dict[PolicyName, Policy]


def _endpoint(rows: list[str]) -> Endpoint:
    endpoint: Endpoint = {}
    protocol = ""
    for row in rows:
        label, value = field_value(row)
        if label in {"• CIDR", "• VRF", "• Port"} and not present(value):
            continue
        if label == "• CIDR":
            check_new(endpoint, "cidr", row)
            endpoint["cidr"] = value
        elif label == "• VRF":
            check_new(endpoint, "vrf", row)
            endpoint["vrf"] = value
        elif label == "• Protocol":
            protocol = value if present(value) else ""
            if not protocol:
                continue
            insert(endpoint.setdefault("protocols", {}), protocol, [], row)
        elif label == "• Port" and protocol:
            endpoint["protocols"][protocol].append(value)
        else:
            raise ValueError(f"Invalid endpoint selector: {row}")
    if not endpoint:
        raise ValueError("Missing endpoint selectors")
    return endpoint


def _rule(rows: list[str]) -> Rule:
    if not rows or not (action := re.fullmatch(r"Action:\s+(.+)", rows[0])):
        raise ValueError(f"Invalid policy rule: {rows[:1]}")
    rule: Rule = {}
    if present(action[1]):
        rule["action"] = action[1]
    selectors = rows[1:]
    if selectors and (name := re.fullmatch(r"Rule Name:\s+(.+)", selectors[0])):
        if present(name[1]):
            rule["rule_name"] = name[1]
        selectors = selectors[1:]
    if selectors:
        for header, body in blocks(selectors, r"(Source|Destination):"):
            key = header[1].lower()
            check_new(rule, key, header[0])
            if key == "source":
                rule["source"] = _endpoint(body)
            else:
                rule["destination"] = _endpoint(body)
    return rule


def _policy(rows: list[str]) -> Policy:
    if not rows or not (total := re.fullmatch(rf"Total Rules:\s+({NUMBER})", rows[0])):
        raise ValueError(f"Expected rule count: {rows[:1]}")
    policy = Policy(rules={})
    if present(total[1]):
        policy["total_rules"] = int(total[1])
    for header, body in blocks(rows[1:], r"┌─ Rule (\d+) ─+"):
        insert(policy["rules"], header[1], _rule(body), header[0])
    return policy


@register(
    OS.CISCO_NXOS, "service system hypershield connect session ./agwctl policies show"
)
class ServiceHypershieldAgwctlPoliciesShowParser(
    BaseParser[
        ServiceHypershieldAgwctlPoliciesShowResult,
        "ServiceHypershieldAgwctlPoliciesShowResultWithNulls",
    ]
):
    """Parse IPv4 and IPv6 rules with multiple protocols."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ServiceHypershieldAgwctlPoliciesShowResult:
        """Parse the CLI output."""
        rows = lines(
            output,
            r"service system hypershield connect session \./agwctl policies show",
        )
        content = [
            row.removeprefix("│").strip()
            for row in rows
            if not re.fullmatch(r"╔═+╗|╚═+╝|━+|└─+|│", row)
        ]
        if (
            len(content) < 3
            or not (client := re.fullmatch(r"Client got: (.+)", content[0]))
            or content[1] != "Data:"
            or not (
                total := re.fullmatch(
                    rf"║\s+Total Policies: ({NUMBER})\s+║", content[2]
                )
            )
        ):
            raise ValueError(f"Invalid policy header: {content[:3]}")
        result = ServiceHypershieldAgwctlPoliciesShowResult(
            client_response=client[1], policies={}
        )
        if present(total[1]):
            result["total_policies"] = int(total[1])
        for header, body in blocks(content[3:], r"Policy: (.+)"):
            insert(result["policies"], header[1], _policy(body), header[0])
        return result
