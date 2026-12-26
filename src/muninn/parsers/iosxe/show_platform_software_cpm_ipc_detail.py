"""Parse IOS-XE CPM IPC connection details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import is_placeholder, named_blocks
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_ipc_detail import (
        ShowPlatformSoftwareCpmIpcDetailResultWithNulls,
    )


Service = Annotated[str, SchemaDoc("IPC service name.")]


class Connection(TypedDict, total=False):
    """Peer state and IPC connection counters."""

    peer_location: int
    peer_state: int | str
    connection_drops: int
    flow_control: int
    transition_count: int
    received_msgs: int
    tdl_hdl_failure: int
    dispatch_failures: int
    rx_other_drops: int
    sent_msgs: int
    tx_no_mem_failures: int
    tx_other_drops: int
    tx_no_space_failures: int


class ShowPlatformSoftwareCpmIpcDetailResult(TypedDict):
    """Connections by service name."""

    services: dict[Service, Connection]


def _connection(rows: list[str]) -> Connection:
    fields: dict[str, str | int] = {}
    seen: set[str] = set()
    for line in rows:
        label, sep, value = line.partition(":")
        key = "_".join(label.lower().split())
        value = value.strip()
        if not sep or key not in Connection.__annotations__ or key in seen:
            raise ValueError(f"Invalid IPC field: {line}")
        seen.add(key)
        if is_placeholder(value):
            continue
        if key == "peer_state" and not value.isdecimal():
            fields[key] = value
        elif value.isdecimal() or (
            key == "peer_location" and re.fullmatch(r"-\d+", value)
        ):
            fields[key] = int(value)
        else:
            raise ValueError(f"Invalid IPC counter: {line}")
    return cast(Connection, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 ipc detail",
    doc_template="show platform software cpm switch <switch> b0 ipc detail",
)
class ShowPlatformSoftwareCpmIpcDetailParser(
    BaseParser[
        ShowPlatformSoftwareCpmIpcDetailResult,
        "ShowPlatformSoftwareCpmIpcDetailResultWithNulls",
    ]
):
    """Read CPM IPC connection details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmIpcDetailResult:
        """Parse CPM IPC connection details."""
        lines = Lines(output, r"show platform software cpm switch \S+ b0 ipc detail")
        lines.expect("-+Bipc Connection Status-+")
        services = named_blocks(lines.rows, re.compile(r"Service: (\S+)"))
        return ShowPlatformSoftwareCpmIpcDetailResult(
            services={name: _connection(rows) for name, rows in services.items()}
        )
