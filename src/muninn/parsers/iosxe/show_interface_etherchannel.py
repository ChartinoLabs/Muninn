"""Parse IOS-XE 'show interface <interface> etherchannel' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._etherchannel import MemberPort, member_port
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lag import interface, lag_lines, present
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interface_etherchannel import (
        ShowInterfaceEtherchannelResultWithNulls,
    )


class ConfiguredPort(TypedDict, total=False):
    """Port in the list of configured interfaces."""

    index: int


class ActiveMember(TypedDict, total=False):
    """Settings for an active member."""

    lacp_mode: str


class ShowInterfaceEtherchannelResult(MemberPort, total=False):
    """A member's state or a port-channel's member and bucket lists."""

    num_configured_interfaces: int
    configured_interfaces: dict[InterfaceName, ConfiguredPort]
    num_active_members: int
    active_members: dict[InterfaceName, ActiveMember]
    num_passive_members: int
    passive_members: list[InterfaceName]
    load_balancing_method: str
    buckets: dict[InterfaceName, list[int]]


def _number(value: str, line: str) -> int:
    if not value.isdecimal():
        raise ValueError(f"Invalid interface quantity: {line}")
    return int(value)


def _configured(lines: list[str]) -> dict[str, ConfiguredPort]:
    ports: dict[str, ConfiguredPort] = {}
    for line in lines:
        match = re.fullmatch(rf"Port:\s+({INTERFACE_NAME})\s+\(index: (.+)\)", line)
        if not match:
            raise ValueError(f"Invalid configured interface: {line}")
        port = ConfiguredPort()
        if present(match[2]):
            port["index"] = _number(match[2], line)
        add(ports, interface(match[1]), port, line)
    return ports


def _active(lines: list[str]) -> dict[str, ActiveMember]:
    ports: dict[str, ActiveMember] = {}
    for header, body in blocks(lines, rf"Port:\s+({INTERFACE_NAME})"):
        member = ActiveMember()
        if len(body) > 1:
            raise ValueError(f"Unexpected member setting: {body[1]}")
        for line in body:
            mode = re.fullmatch(r"LACP Mode:\s+(.+)", line)
            if not mode:
                raise ValueError(f"Invalid member setting: {line}")
            if present(mode[1]):
                member["lacp_mode"] = mode[1]
        add(ports, interface(header[1]), member, header[0])
    return ports


def _buckets(lines: list[str]) -> dict[str, list[int]]:
    if lines and " ".join(lines[0].split()) == "Interface: Buckets":
        lines.pop(0)
    ports: dict[str, list[int]] = {}
    for header, body in blocks(lines, rf"({INTERFACE_NAME}):"):
        numbers: list[int] = []
        for line in body:
            for item in line.split(","):
                match = re.fullmatch(r"Bucket (.+)", item.strip())
                if match and not present(match[1]):
                    continue
                if not match or not match[1].isdecimal() or int(match[1]) in numbers:
                    raise ValueError(f"Invalid bucket row: {line}")
                numbers.append(int(match[1]))
        if not numbers:
            raise ValueError(f"Missing buckets for {header[0]}")
        add(ports, interface(header[1]), numbers, header[0])
    return ports


_SECTIONS = (
    r"All IDBs List contains (.+) configured interfaces"
    r"|Active Member List contains (.+) interfaces"
    r"|Passive Member List contains (.+) interfaces"
    r"|Load-Balancing method applied:\s+(.+)"
    r"|Bucket Information for Flow-Based LB:"
)


def _member_list(
    result: ShowInterfaceEtherchannelResult, header: re.Match[str], body: list[str]
) -> None:
    if header[1]:
        if present(header[1]):
            result["num_configured_interfaces"] = _number(header[1], header[0])
        result["configured_interfaces"] = _configured(body)
    elif header[2]:
        if present(header[2]):
            result["num_active_members"] = _number(header[2], header[0])
        result["active_members"] = _active(body)
    elif body or (present(header[3]) and header[3] != "0"):
        raise ValueError(f"Unexpected passive members: {header[0]} {body}")
    elif present(header[3]):
        result["num_passive_members"] = int(header[3])
        result["passive_members"] = []


def _aggregate(rows: list[str]) -> ShowInterfaceEtherchannelResult:
    result = ShowInterfaceEtherchannelResult()
    seen = set()
    for header, body in blocks(rows, _SECTIONS):
        if header.lastindex in seen:
            raise ValueError(f"Duplicate interface section: {header[0]}")
        seen.add(header.lastindex)
        if header[1] or header[2] or header[3]:
            _member_list(result, header, body)
        elif header[4]:
            if body:
                raise ValueError(f"Unexpected load-balancing row: {body[0]}")
            if present(header[4]):
                result["load_balancing_method"] = header[4]
        else:
            result["buckets"] = _buckets(body)
    return result


@register(
    OS.CISCO_IOSXE,
    rf"show interface (?P<interface>{INTERFACE_ARGUMENT}) etherchannel",
    doc_template="show interface <interface> etherchannel",
)
class ShowInterfaceEtherchannelParser(
    BaseParser[
        ShowInterfaceEtherchannelResult, "ShowInterfaceEtherchannelResultWithNulls"
    ]
):
    """Parse 'show interface <interface> etherchannel'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceEtherchannelResult:
        """Distinguish the logical interface report from a physical member."""
        rows = lag_lines(output)
        if rows and re.fullmatch(_SECTIONS, rows[0]):
            return _aggregate(rows)
        return cast(ShowInterfaceEtherchannelResult, member_port(rows))
