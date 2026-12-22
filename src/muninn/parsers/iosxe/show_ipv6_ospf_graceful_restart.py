"""Parse IOS-XE show ipv6 ospf graceful-restart."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_ospf_graceful_restart import (
        ShowIpv6OspfGracefulRestartResultWithNulls,
    )


ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class RestartProcess(TypedDict):
    """Graceful restart support for one OSPFv3 process."""

    router_id: str
    helper_enabled: bool
    strict_lsa_checking: NotRequired[bool]
    restarting_neighbors: NotRequired[int]


class ShowIpv6OspfGracefulRestartResult(TypedDict):
    """Fields reported by show ipv6 ospf graceful-restart."""

    processes: dict[ProcessId, RestartProcess]


@register(OS.CISCO_IOSXE, r"show ipv6 ospf graceful-restart")
class ShowIpv6OspfGracefulRestartParser(
    BaseParser[
        ShowIpv6OspfGracefulRestartResult, "ShowIpv6OspfGracefulRestartResultWithNulls"
    ]
):
    """Parse show ipv6 ospf graceful-restart."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.OSPF})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6OspfGracefulRestartResult:
        """Extract structured data from the CLI reply."""
        processes: dict[str, RestartProcess] = {}
        for section in output.split("OSPFv3 Router with ID")[1:]:
            header = re.search(r"\((\S+)\)\s+\(Process ID (\d+)\)", section)
            helper = re.search(
                r"Graceful Restart helper support (enabled|disabled)", section
            )
            if header and helper:
                entry = RestartProcess(
                    router_id=header[1],
                    helper_enabled=helper[1] == "enabled",
                )
                strict = re.search(r"strict-lsa-checking (enabled|disabled)", section)
                if strict:
                    entry["strict_lsa_checking"] = strict[1] == "enabled"
                count = re.search(
                    r"neighbors performing Graceful Restart is (\d+)", section
                )
                if count:
                    entry["restarting_neighbors"] = int(count[1])
                processes[header[2]] = entry
        if not processes:
            msg = "Missing OSPFv3 helper state"
            raise ValueError(msg)
        return {"processes": processes}
