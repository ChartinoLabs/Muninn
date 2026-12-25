"""Parse IOS-XE 'show interfaces capabilities' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import data_lines, reported
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_capabilities import (
        ShowInterfacesCapabilitiesResultWithNulls,
    )


_LABELS = {
    "Model": "model",
    "Type": "type",
    "Speed": "speed",
    "Duplex": "duplex",
    "Trunk encap. type": "trunk_encap_type",
    "Trunk mode": "trunk_mode",
    "Channel": "channel",
    "Broadcast suppression": "broadcast_suppression",
    "Unicast suppression": "unicast_suppression",
    "Multicast suppression": "multicast_suppression",
    "Flowcontrol": "flowcontrol",
    "Fast Start": "fast_start",
    "QoS scheduling": "qos_scheduling",
    "CoS rewrite": "cos_rewrite",
    "ToS rewrite": "tos_rewrite",
    "UDLD": "udld",
    "Inline power": "inline_power",
    "SPAN": "span",
    "PortSecure": "port_secure",
    "Dot1x": "dot1x",
    "Multiple Media Types": "multiple_media_types",
    "Breakout Support": "breakout_support",
}


class InterfaceCapabilities(TypedDict, total=False):
    """Supported settings and features reported for one port."""

    model: str
    type: str
    speed: list[str]
    duplex: list[str]
    trunk_encap_type: str
    trunk_mode: list[str]
    channel: str
    broadcast_suppression: str
    unicast_suppression: str
    multicast_suppression: str
    flowcontrol: str
    fast_start: str
    qos_scheduling: str
    cos_rewrite: str
    tos_rewrite: str
    udld: str
    inline_power: str
    span: str
    port_secure: str
    dot1x: str
    multiple_media_types: str
    breakout_support: str


class ShowInterfacesCapabilitiesResult(TypedDict):
    """Parsed 'show interfaces capabilities' output."""

    interfaces: dict[InterfaceName, InterfaceCapabilities]


def _add_capability(
    entry: dict[str, str | list[str]], seen: set[str], line: str
) -> None:
    label, sep, raw = line.partition(":")
    key = _LABELS.get(label)
    if not sep or not key or key in seen:
        raise ValueError(f"Invalid or repeated capability: {line}")
    seen.add(key)
    value = raw.strip()
    if not reported(value) or value.casefold() == "not applicable":
        return
    if key in {"speed", "duplex", "trunk_mode"}:
        entry[key] = [
            item.strip() for item in value.split(",") if reported(item.strip())
        ]
    else:
        entry[key] = value


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) capabilities",
    doc_template="show interfaces <interface> capabilities",
)
@register(OS.CISCO_IOSXE, "show interfaces capabilities")
class ShowInterfacesCapabilitiesParser(
    BaseParser[
        ShowInterfacesCapabilitiesResult, "ShowInterfacesCapabilitiesResultWithNulls"
    ]
):
    """Parse 'show interfaces capabilities' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesCapabilitiesResult:
        """Join wrapped QoS directions before reading port capabilities."""
        interfaces: dict[str, InterfaceCapabilities] = {}
        lines = re.sub(r",[ \t]*\r?\n[ \t]+(?=tx-\(|\d)", ",", output)
        entry: dict[str, str | list[str]] | None = None
        seen: set[str] = set()
        for line in data_lines(lines):
            if INTERFACE_NAME_RE.fullmatch(line):
                name = canonical_interface_name(line, os=OS.CISCO_IOSXE)
                if name in interfaces:
                    raise ValueError(f"Duplicate interface: {line}")
                if entry is not None and not seen:
                    raise ValueError(f"Missing capabilities before {line}")
                entry = {}
                seen.clear()
                interfaces[name] = cast(InterfaceCapabilities, entry)
            elif entry is not None:
                _add_capability(entry, seen, line)
            else:
                raise ValueError(f"Expected interface: {line}")
        if not seen:
            raise ValueError("No interface capabilities found")
        return {"interfaces": interfaces}
