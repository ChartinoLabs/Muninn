"""Parse IOS-XE BGP peer policy templates."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import NUMBER, present
from muninn.parsers.iosxe._bgp_templates import (
    TemplateHeader,
    TemplateName,
    sections,
    template_blocks,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_template_peer_policy import (
        ShowIpBgpTemplatePeerPolicyResultWithNulls,
    )

Direction = Annotated[str, SchemaDoc("Route map direction, such as in or out.")]


class MaximumPrefix(TypedDict, total=False):
    """Maximum prefix limit, optional threshold, and restart interval."""

    limit: int
    threshold: int
    restart: int


class Policies(TypedDict, total=False):
    """Policies in a local or inherited section."""

    route_maps: dict[Direction, str]
    default_originate_route_map: str
    soft_reconfiguration: str
    maximum_prefix: MaximumPrefix
    as_override: bool
    allowas_in: int
    route_reflector_client: bool
    next_hop_self: bool
    send_community: str
    soo: str


class PolicyTemplate(TemplateHeader):
    """Policy masks and configuration for a peer policy template."""

    local_disable_policy_mask: NotRequired[str]
    inherited_disable_policy_mask: NotRequired[str]
    locally_configured_policies: NotRequired[Policies]
    inherited_policies: NotRequired[Policies]


class ShowIpBgpTemplatePeerPolicyResult(TypedDict):
    """Peer policy templates by name."""

    templates: dict[TemplateName, PolicyTemplate]


_DISABLE = re.compile(
    r"Local disable policies:\s*(\S+),\s*Inherited disable policies:\s*(\S+)"
)
_MAX = re.compile(rf"maximum-prefix ({NUMBER})(?: ({NUMBER}))? restart ({NUMBER})")
_VALUES = re.compile(
    r"default-originate route-map (?P<default_originate_route_map>\S+)"
    r"|soft-reconfiguration (?P<soft_reconfiguration>\S+)"
    r"|send-community (?P<send_community>\S+)|soo (?P<soo>\S+)"
)
_FLAGS = {"as-override", "route-reflector-client", "next-hop-self"}


def _policy(line: str) -> Policies:
    if match := _MAX.fullmatch(line):
        maximum: MaximumPrefix = {}
        if match[1].isdigit():
            maximum["limit"] = int(match[1])
        if match[2] and match[2].isdigit():
            maximum["threshold"] = int(match[2])
        if match[3].isdigit():
            maximum["restart"] = int(match[3])
        return {"maximum_prefix": maximum}
    if match := re.fullmatch(rf"allowas-in ({NUMBER})", line):
        return {"allowas_in": int(match[1])} if match[1].isdigit() else {}
    if match := _VALUES.fullmatch(line):
        return Policies(**{k: v for k, v in match.groupdict().items() if present(v)})
    if line in _FLAGS:
        return Policies(**{line.replace("-", "_"): True})
    raise ValueError(f"Invalid BGP policy: {line}")


def parse_policies(lines: list[str]) -> Policies:
    """Keep each route map by direction and reject duplicate commands."""
    policies: Policies = {}
    for line in lines:
        if match := re.fullmatch(r"route-map (\S+) (\S+)", line):
            if not present(match[1]) or not present(match[2]):
                continue
            maps = policies.setdefault("route_maps", {})
            if match[2] in maps:
                raise ValueError(f"Duplicate route map: {line}")
            maps[match[2]] = match[1]
        else:
            command = _policy(line)
            if policies.keys() & command.keys():
                raise ValueError(f"Duplicate BGP policy: {line}")
            policies.update(command)
    return policies


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp template peer-policy (?P<template>[^\s|]+)",
    doc_template="show ip bgp template peer-policy <template>",
)
@register(OS.CISCO_IOSXE, "show ip bgp template peer-policy")
class ShowIpBgpTemplatePeerPolicyParser(
    BaseParser[
        ShowIpBgpTemplatePeerPolicyResult, "ShowIpBgpTemplatePeerPolicyResultWithNulls"
    ]
):
    """Parse peer policy templates."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpTemplatePeerPolicyResult:
        """Separate locally configured policies from inherited policies."""
        templates: dict[str, PolicyTemplate] = {}
        for name, header, lines in template_blocks(output):
            entry = PolicyTemplate(**header)
            if lines and (match := _DISABLE.fullmatch(lines[0])):
                if present(match[1]):
                    entry["local_disable_policy_mask"] = match[1]
                if present(match[2]):
                    entry["inherited_disable_policy_mask"] = match[2]
                lines = lines[1:]
            for title, rows in sections(lines, "policies"):
                if title.startswith("Locally"):
                    entry["locally_configured_policies"] = parse_policies(rows)
                else:
                    entry["inherited_policies"] = parse_policies(rows)
            templates[name] = entry
        return {"templates": templates}
