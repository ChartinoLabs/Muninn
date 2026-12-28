"""Parse IOS-XE 'show storm-control' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.parsers.iosxe._switching_ports import SELECTED_PORT
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_storm_control import ShowStormControlResultWithNulls

TrafficType = Annotated[str, SchemaDoc("Traffic type code, such as `B` for broadcast.")]


class StormFilter(TypedDict):
    """Storm-control thresholds with printed units."""

    filter_state: NotRequired[str]
    upper: NotRequired[str]
    lower: NotRequired[str]
    current: NotRequired[str]
    action: NotRequired[str]


_LEVEL = (
    r"\s+(\d+(?:\.\d+)?(?:%|[A-Za-z]*(?:\s+[A-Za-z]*[pP][sS])?+)|(?i:n/?a|none)|-{1,3})"
)
_ROW = re.compile(r"\S+\s+((?>Link Down|\S+))" + _LEVEL * 3 + r"\s+(\S+)\s+(\S+)")


def _filter(
    state: str, upper: str, lower: str, current: str, action: str
) -> StormFilter:
    entry = StormFilter()
    if not is_placeholder(state):
        entry["filter_state"] = state
    if not is_placeholder(upper):
        entry["upper"] = upper
    if not is_placeholder(lower):
        entry["lower"] = lower
    if not is_placeholder(current):
        entry["current"] = current
    if not is_placeholder(action):
        entry["action"] = action
    return entry


class ShowStormControlResult(TypedDict):
    """Parsed storm-control data."""

    interfaces: dict[InterfaceName, dict[TrafficType, StormFilter]]


@register(
    OS.CISCO_IOSXE,
    rf"show storm-control (?P<interface>{SELECTED_PORT})",
    doc_template="show storm-control <interface>",
)
@register(OS.CISCO_IOSXE, "show storm-control")
class ShowStormControlParser(
    BaseParser[ShowStormControlResult, "ShowStormControlResultWithNulls"]
):
    """Parse 'show storm-control'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowStormControlResult:
        """Extract storm-control data."""
        interfaces: dict[str, dict[str, StormFilter]] = {}
        for line in output.splitlines():
            parts = line.split()
            if not parts or not INTERFACE_NAME_RE.fullmatch(parts[0]):
                continue
            name = canonical_interface_name(parts[0], os=OS.CISCO_IOSXE)
            match = _ROW.fullmatch(line.strip())
            if not match:
                msg = f"Invalid storm-control row: {line}"
                raise ValueError(msg)
            state, upper, lower, current, action, kind = match.groups()
            filters = interfaces.setdefault(name, {})
            if is_placeholder(kind) or kind in filters:
                msg = f"Missing or duplicate filter on {name}: {kind}"
                raise ValueError(msg)
            filters[kind] = _filter(state, upper, lower, current, action)
        if not interfaces:
            msg = "No interface rows found"
            raise ValueError(msg)
        return {"interfaces": interfaces}
