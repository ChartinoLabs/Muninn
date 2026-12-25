"""Parse IOS-XE BGP peer session templates."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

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
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_template_peer_session import (
        ShowIpBgpTemplatePeerSessionResultWithNulls,
    )


class SessionCommands(TypedDict, total=False):
    """Session commands, keeping AS numbers in their printed notation."""

    remote_as: str
    local_as: str
    password_configured: bool
    shutdown: bool
    ebgp_multihop: int
    update_source: str
    transport_connection_mode: str
    description: str
    dont_capability_negotiate: str
    keepalive_interval: int
    hold_time: int
    disable_connected_check: bool
    fall_over: str


class SessionTemplate(TemplateHeader):
    """Local and inherited commands for one session template."""

    locally_configured_session_commands: NotRequired[SessionCommands]
    inherited_session_commands: NotRequired[SessionCommands]


class ShowIpBgpTemplatePeerSessionResult(TypedDict):
    """Peer session templates by name."""

    templates: dict[TemplateName, SessionTemplate]


_FLAGS = {
    "password is configured": "password_configured",
    "shutdown": "shutdown",
    "disable-connected-check": "disable_connected_check",
}
_VALUES = re.compile(
    r"remote-as (?P<remote_as>\S+)|local-as (?P<local_as>\S+)"
    r"|transport connection-mode (?P<transport_connection_mode>\S+)"
    r"|description (?P<description>.+)"
    r"|dont-capability-negotiate (?P<dont_capability_negotiate>\S+)"
    r"|fall-over (?P<fall_over>\S+)"
)


def _command(line: str) -> SessionCommands:
    if line in _FLAGS:
        return {_FLAGS[line]: True}
    if match := re.fullmatch(rf"timers ({NUMBER}) ({NUMBER})", line):
        timers: SessionCommands = {}
        if match[1].isdigit():
            timers["keepalive_interval"] = int(match[1])
        if match[2].isdigit():
            timers["hold_time"] = int(match[2])
        return timers
    if match := re.fullmatch(rf"ebgp-multihop ({NUMBER})", line):
        return {"ebgp_multihop": int(match[1])} if match[1].isdigit() else {}
    if match := re.fullmatch(r"update-source (\S+)", line):
        if not present(match[1]):
            return {}
        return {"update_source": canonical_interface_name(match[1], os=OS.CISCO_IOSXE)}
    if match := _VALUES.fullmatch(line):
        return cast(
            SessionCommands, {k: v for k, v in match.groupdict().items() if present(v)}
        )
    raise ValueError(f"Invalid BGP session command: {line}")


def _commands(rows: list[str]) -> SessionCommands:
    commands: SessionCommands = {}
    for line in rows:
        command = _command(line)
        if commands.keys() & command.keys():
            raise ValueError(f"Duplicate BGP session command: {line}")
        commands.update(command)
    return commands


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp template peer-session (?P<template>[^\s|]+)",
    doc_template="show ip bgp template peer-session <template>",
)
@register(OS.CISCO_IOSXE, "show ip bgp template peer-session")
class ShowIpBgpTemplatePeerSessionParser(
    BaseParser[
        ShowIpBgpTemplatePeerSessionResult,
        "ShowIpBgpTemplatePeerSessionResultWithNulls",
    ]
):
    """Parse peer session templates."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpTemplatePeerSessionResult:
        """Read peer session templates by name."""
        templates: dict[str, SessionTemplate] = {}
        for name, header, lines in template_blocks(output):
            entry = SessionTemplate(**header)
            for title, rows in sections(lines, "session commands"):
                if title.startswith("Locally"):
                    entry["locally_configured_session_commands"] = _commands(rows)
                else:
                    entry["inherited_session_commands"] = _commands(rows)
            templates[name] = entry
        return {"templates": templates}
