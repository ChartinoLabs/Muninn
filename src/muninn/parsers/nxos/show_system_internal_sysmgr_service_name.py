"""Parse NX-OS sysmgr service instances."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import fields
from muninn.parsers.nxos._tables import blocks
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_sysmgr_service_name import (
        ShowSystemInternalSysmgrServiceNameResultWithNulls,
    )


ProcessName = Annotated[str, SchemaDoc("Process name.")]
ServiceName = Annotated[str, SchemaDoc("Service instance name.")]


class Service(TypedDict, total=False):
    """Service identity, state transitions, and restart history."""

    service_id: int
    uuid: str
    pid: int
    sap: int
    sap_status: str
    running_status: str
    state: str
    entered_at: str
    restart_count: int
    last_restart: str
    history: str
    previous_pid: int
    last_termination_reason: str
    tag: str
    plugin_id: int


class ShowSystemInternalSysmgrServiceNameResult(TypedDict):
    """Service instances grouped by process."""

    processes: dict[ProcessName, dict[ServiceName, Service]]


_HEADER = r'Service "([^"]+)" \("([^"]+)", (\d+)\):'
_FIELDS = (
    (
        r"UUID = (?P<uuid>\S+), PID = (?P<pid>\S+), "
        r"(?:SAP = (?P<sap>\S+)|(?P<sap_status>no SAP))"
    ),
    r"UUID = (?P<uuid>\S+), -- (?P<running_status>.+) --",
    r"State: (?P<state>.+) \(entered at time (?P<entered_at>.+)\)\.",
    r"Restart count: (?P<restart_count>\S+)",
    r"Time of last restart: (?P<last_restart>.+)\.",
    r"(?P<history>The service .+ since the last reboot)\.",
    r"Previous PID: (?P<previous_pid>\S+)",
    r"Reason of last termination: (?P<last_termination_reason>.+)",
    r"Tag = (?P<tag>.+)",
    r"Plugin ID: (?P<plugin_id>\S+)",
)


@register(
    OS.CISCO_NXOS,
    r"show system internal sysmgr service name (?P<process>[^\s|]+)",
    doc_template="show system internal sysmgr service name <process>",
)
class ShowSystemInternalSysmgrServiceNameParser(
    BaseParser[
        ShowSystemInternalSysmgrServiceNameResult,
        "ShowSystemInternalSysmgrServiceNameResultWithNulls",
    ]
):
    """Parse sysmgr service instances."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalSysmgrServiceNameResult:
        """Parse the CLI output."""
        rows = lines(output, r"show system internal sysmgr service name \S+")
        result: ShowSystemInternalSysmgrServiceNameResult = {"processes": {}}
        for header, body in blocks(rows, _HEADER):
            entry = cast(
                Service,
                fields(
                    body,
                    _FIELDS,
                    pid=int,
                    sap=int,
                    restart_count=int,
                    previous_pid=int,
                    plugin_id=int,
                ),
            )
            if not entry:
                raise ValueError(f"Missing service details: {header[0]}")
            entry["service_id"] = int(header[3])
            insert(
                result["processes"].setdefault(header[2], {}),
                header[1],
                entry,
                header[0],
            )
        return result
