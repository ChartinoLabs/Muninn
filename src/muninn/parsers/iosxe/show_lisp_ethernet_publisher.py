"""Parse IOS-XE LISP ethernet publisher output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._lisp_instances import (
    INSTANCE,
    IP_ADDRESS,
    LOCATOR,
    ROUTER_INSTANCE,
    VLAN,
    Publisher,
    lisp_lines,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_publisher import (
        ShowLispEthernetPublisherResultWithNulls,
    )


class PublisherState(TypedDict):
    """State and session of a publisher."""

    state: NotRequired[str]
    session: NotRequired[str]
    type: NotRequired[str]
    pubsub_state: NotRequired[str]


class ShowLispEthernetPublisherResult(TypedDict):
    """Publisher states by address."""

    publishers: dict[Publisher, PublisherState]


def _entry(
    line: str, columns: tuple[str, ...], starts: list[int]
) -> tuple[str, PublisherState]:
    values = re.split(r"\s{2,}", line)
    if len(values) < len(columns) + 1 and len(starts) == len(columns) + 1:
        values = cells(line, starts)
    if len(values) != len(columns) + 1 or not re.fullmatch(IP_ADDRESS, values[0]):
        raise ValueError(f"Invalid LISP publisher: {line}")
    fields = {
        key: value
        for key, value in zip(columns, values[1:], strict=True)
        if not is_placeholder(value)
    }
    return values[0], cast(PublisherState, fields)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} ethernet publisher",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ethernet publisher",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} {INSTANCE} ethernet publisher",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> ethernet publisher"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {VLAN} ethernet publisher",
    doc_template="show lisp eid-table vlan <vlan> ethernet publisher",
)
class ShowLispEthernetPublisherParser(
    BaseParser[
        ShowLispEthernetPublisherResult, "ShowLispEthernetPublisherResultWithNulls"
    ]
):
    """Parse LISP ethernet publisher reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispEthernetPublisherResult:
        """Use wide column separators to retain multiword state values."""
        lines = lisp_lines(output, aligned=True)
        if len(lines) < 3 or lines[0] != "LISP Publisher Information":
            raise ValueError(f"Invalid publisher table: {lines[:2]}")
        heading = " ".join(lines[1].split())
        columns: tuple[str, ...]
        if heading == "Publisher State Session Type PubSub State":
            columns = ("state", "session", "type", "pubsub_state")
        elif heading == "Publisher State Session PubSub State":
            columns = ("state", "session", "pubsub_state")
        else:
            raise ValueError(f"Invalid publisher columns: {lines[1]}")
        result = ShowLispEthernetPublisherResult(publishers={})
        starts = [0, *(m.end() for m in re.finditer(r"\s{2,}", lines[1]))]
        rows = iter(lines[2:])
        for line in rows:
            if re.fullmatch(IP_ADDRESS, line):
                rest = next(rows, "")
                if not rest.startswith(" "):
                    raise ValueError(f"Incomplete LISP publisher: {line}")
                line = line.ljust(lines[1].index("State")) + rest.lstrip()
            publisher, entry = _entry(line, columns, starts)
            add(result["publishers"], publisher, entry, line)
        return result
