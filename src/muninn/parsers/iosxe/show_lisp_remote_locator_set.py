"""Parse IOS-XE show lisp remote-locator-set <remote_locator_type> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    named_blocks,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._lisp_reports import NAME, table_lines, values
from ._lisp_tables import InstanceId, Locator

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_remote_locator_set import (
        ShowLispRemoteLocatorSetResultWithNulls,
    )


LocatorSetName = Annotated[str, SchemaDoc("Remote locator set name.")]


class RemoteLocator(TypedDict, total=False):
    """Locator preferences and ETR information in an instance."""

    priority: int
    weight: int
    metric: int
    domain_id: int
    mh_id: int
    etr: str
    si: str
    id: int


class ShowLispRemoteLocatorSetResult(TypedDict):
    """Remote locator sets by instance and routing locator."""

    locator_sets: dict[LocatorSetName, dict[InstanceId, dict[Locator, RemoteLocator]]]


_ROW = re.compile(
    rf"({IP_ADDRESS})\s+(?P<priority>{NUMBER})\s*/\s*(?P<weight>{NUMBER})\s*/\s*"
    rf"(?P<metric>{NUMBER})\s+(\d+)\s+(?P<domain_id>{NUMBER})/(?P<mh_id>{NUMBER})"
    rf"(?:\s+(?P<etr>{CELL}))??(?:\s+(?P<si>{CELL})\s*/\s*(?P<id>{NUMBER}))?"
)


@register(
    OS.CISCO_IOSXE,
    r"show lisp remote-locator-set (?P<remote_locator_type>ipv4|ipv6|default-etrs)",
    doc_template="show lisp remote-locator-set <remote-locator-type>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp remote-locator-set name (?P<remote_locator_name>{NAME})",
    doc_template="show lisp remote-locator-set name <remote-locator-name>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) remote-locator-set "
    r"(?P<remote_locator_type>ipv4|ipv6|default-etrs)",
    doc_template="show lisp <lisp-id> remote-locator-set <remote-locator-type>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) remote-locator-set name "
    rf"(?P<remote_locator_name>{NAME})",
    doc_template="show lisp <lisp-id> remote-locator-set name <remote-locator-name>",
)
class ShowLispRemoteLocatorSetParser(
    BaseParser[
        ShowLispRemoteLocatorSetResult, "ShowLispRemoteLocatorSetResultWithNulls"
    ]
):
    """Parse show lisp remote-locator-set <remote_locator_type> output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispRemoteLocatorSetResult:
        """Group repeated addresses by their printed instance IDs."""
        sets: dict[str, dict[str, dict[str, RemoteLocator]]] = {}
        sections = named_blocks(
            cli_lines(output), re.compile(r"LISP remote-locator-set (\S+) Information")
        )
        for name, rows in sections.items():
            if (
                len(rows) < 2
                or " ".join(rows[0].split())
                != "RLOC Pri/Wgt/Metric Inst Domain-ID/MH-ID ETR SI/ID"
            ):
                raise ValueError(f"Missing remote locator table for {name}: {rows[:1]}")
            instances = sets[name] = {}
            for line in table_lines(rows[1:], rows[0].index("Pri/")):
                match = _ROW.fullmatch(line)
                if not match:
                    raise ValueError(f"Invalid remote locator: {line}")
                fields = values(
                    match,
                    numbers=(
                        "priority",
                        "weight",
                        "metric",
                        "domain_id",
                        "mh_id",
                        "id",
                    ),
                )
                add(
                    instances.setdefault(match[5], {}),
                    match[1],
                    cast(RemoteLocator, fields),
                    line,
                )
        return {"locator_sets": sets}
