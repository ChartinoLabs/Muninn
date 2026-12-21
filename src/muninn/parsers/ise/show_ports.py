"""Parse ISE listening sockets grouped by process name and transport."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_ports import ShowPortsResultWithNulls


class ShowPortsResult(TypedDict):
    """Distinct bind endpoints by process name, then protocol."""

    processes: dict[str, dict[str, list[str]]]


@register(OS.CISCO_ISE, "show ports")
class ShowPortsParser(BaseParser[ShowPortsResult, "ShowPortsResultWithNulls"]):
    """Combine workers of the same name without losing their sockets."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowPortsResult:
        """Keep IPv6 bind strings intact and ignore empty comma fields."""
        listeners: dict[str, dict[str, set[str]]] = {}
        name = ""
        for line in output.splitlines():
            line = line.strip()
            if not line or line == "ports":
                continue
            if match := re.fullmatch(r"process\s*:\s*\d+/(.+)", line):
                name = match[1]
                continue
            sockets = re.fullmatch(r"(tcp|udp):\s*(.*)", line)
            if not name or not sockets:
                raise ValueError(f"Unexpected port row: {line}")
            endpoints = {item.strip() for item in sockets[2].split(",") if item.strip()}
            if endpoints:
                protocols = listeners.setdefault(name, {})
                protocols.setdefault(sockets[1], set()).update(endpoints)
        if not listeners:
            raise ValueError("No listening sockets")
        return ShowPortsResult(
            processes={
                process: {proto: sorted(binds) for proto, binds in protocols.items()}
                for process, protocols in listeners.items()
            }
        )
