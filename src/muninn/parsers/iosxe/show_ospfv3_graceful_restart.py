"""Parse IOS-XE show ospfv3 <process-id> graceful-restart output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import NUMBER, VALUE, parse_processes, read_fields
from muninn.registry import register
from muninn.schema import AddressFamily, OspfProcessId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_graceful_restart import (
        ShowOspfv3GracefulRestartResultWithNulls,
    )


class FamilyEntry(TypedDict):
    """Graceful restart and helper status."""

    router_id: str
    enabled: NotRequired[bool | str]
    restart_interval_limit_seconds: NotRequired[int]
    mode: NotRequired[str]
    helper_enabled: NotRequired[bool | str]
    restarting_neighbors: NotRequired[int]


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3GracefulRestartResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_FIELDS = (
    re.compile(rf"Graceful Restart (?P<enabled>{VALUE})"),
    re.compile(
        rf"restart-interval limit: (?P<restart_interval_limit_seconds>{NUMBER}) sec"
    ),
    re.compile(r"Router is running in (?P<mode>.+) mode"),
    re.compile(rf"Graceful Restart helper support (?P<helper_enabled>{VALUE})"),
    re.compile(
        r"Number of neighbors performing Graceful Restart is "
        rf"(?P<restarting_neighbors>{NUMBER})"
    ),
)
_NUMBERS = frozenset({"restart_interval_limit_seconds", "restarting_neighbors"})
_STATES = frozenset({"enabled", "helper_enabled"})


def _parse_family(lines: list[str]) -> dict:
    entry = {}
    for line in lines:
        if not read_fields(line, entry, _FIELDS, numbers=_NUMBERS, states=_STATES):
            raise ValueError(f"Invalid graceful restart line: {line}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) graceful-restart",
    doc_template="show ospfv3 <process-id> graceful-restart",
)
class ShowOspfv3GracefulRestartParser(
    BaseParser[
        ShowOspfv3GracefulRestartResult, "ShowOspfv3GracefulRestartResultWithNulls"
    ]
):
    """Parse show ospfv3 <process-id> graceful-restart."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3GracefulRestartResult:
        """Read the reported ospfv3 graceful-restart data."""
        return ShowOspfv3GracefulRestartResult(
            processes=parse_processes(output, _parse_family)
        )
