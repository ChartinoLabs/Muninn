"""Parse IOS-XR show frequency synchronization interfaces."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_frequency_synchronization_interfaces import (
        SynchronizationWithNulls,
    )


class Counters(TypedDict):
    """ESMC SSM counts."""

    total: int
    information: int
    event: int
    dnu_dus: int


class Input(TypedDict, total=False):
    """Input state and selection priorities."""

    state: str
    last_received_ql: str
    effective_ql: str
    priority: int
    time_of_day_priority: int
    extended_esmc_data: str
    supports: str


class Output(TypedDict, total=False):
    """Output clock and quality."""

    selected_source: str
    selected_source_ql: str
    effective_ql: str
    extended_ql_data: str


class Interface(TypedDict):
    """Synchronization settings and peer state."""

    state: str
    assigned_as_input: NotRequired[bool]
    wait_to_restore_minutes: NotRequired[int]
    ssm: NotRequired[str]
    peer_state: NotRequired[str]
    peer_duration: NotRequired[str]
    last_ssm_received: NotRequired[str]
    peer_up_count: NotRequired[int]
    peer_timeout_count: NotRequired[int]
    sent: NotRequired[Counters]
    received: NotRequired[Counters]
    input: NotRequired[Input]
    output: NotRequired[Output]
    next_selection_points: NotRequired[list[str]]


class Synchronization(TypedDict):
    """Synchronization data keyed by interface."""

    interfaces: dict[InterfaceName, Interface]


def _input(line: str, entry: Input) -> None:
    if line.startswith("Last received QL: "):
        entry["last_received_ql"] = line.partition(": ")[2]
    elif line.startswith("Effective QL: "):
        m = re.fullmatch(
            r"Effective QL: ([^,]+), Priority: (\d+), Time-of-day Priority (\d+)", line
        )
        if not m:
            raise ValueError(f"Invalid input quality: {line}")
        entry.update(
            effective_ql=m[1], priority=int(m[2]), time_of_day_priority=int(m[3])
        )
    elif line.startswith("Extended ESMC data "):
        entry["extended_esmc_data"] = line.removeprefix("Extended ESMC data ")
    elif line.startswith("Supports "):
        entry["supports"] = line.removeprefix("Supports ")
    elif (
        "state" not in entry
        and not line.startswith("show ")
        and re.fullmatch(r"\w[\w -]*(?: - .+)?", line)
    ):
        entry["state"] = line


def _output(line: str, entry: Output) -> None:
    if line.startswith("Selected source: "):
        source = line.partition(": ")[2]
        if source.lower() in {"none", "-", "n/a"}:
            return
        if INTERFACE_NAME_RE.fullmatch(source):
            source = canonical_interface_name(source, os=OS.CISCO_IOSXR)
        entry["selected_source"] = source
    elif line.startswith("Selected source QL: "):
        entry["selected_source_ql"] = line.partition(": ")[2]
    elif line.startswith("Effective QL: "):
        entry["effective_ql"] = line.partition(": ")[2]
    elif line.startswith("Extended QL data "):
        entry["extended_ql_data"] = line.removeprefix("Extended QL data ")


def _peer(line: str, entry: Interface) -> None:
    if line == "Assigned as input for selection":
        entry["assigned_as_input"] = True
    elif m := re.fullmatch(r"Wait-to-restore time (\d+) minutes", line):
        entry["wait_to_restore_minutes"] = int(m[1])
    elif line.startswith("SSM "):
        entry["ssm"] = line.removeprefix("SSM ")
    elif m := re.fullmatch(r"Peer (.+?) for (\S+), last SSM received (.+)", line):
        entry.update(peer_state=m[1], peer_duration=m[2], last_ssm_received=m[3])
    elif m := re.fullmatch(
        r"Peer has come up (\d+) times and timed out (\d+) times", line
    ):
        entry.update(peer_up_count=int(m[1]), peer_timeout_count=int(m[2]))
    elif line.startswith(("Wait-to-restore time ", "Peer has come up ")) or (
        line.startswith("Peer ") and " for " in line
    ):
        raise ValueError(f"Invalid synchronization peer data: {line}")
    elif line.startswith(("Sent:", "Received:")):
        direction, total, info, event, dnu = line.split()
        counts = Counters(
            total=int(total), information=int(info), event=int(event), dnu_dus=int(dnu)
        )
        if direction == "Sent:":
            entry["sent"] = counts
        else:
            entry["received"] = counts


def _new_interface(line: str, interfaces: dict[str, Interface]) -> Interface:
    match = re.fullmatch(r"Interface (\S+) \((.+)\)", line)
    if not match:
        raise ValueError(f"Malformed interface: {line}")
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXR)
    if name in interfaces:
        raise ValueError(f"Duplicate interface {name}")
    interfaces[name] = Interface(state=match[2])
    return interfaces[name]


def _detail(entry: Interface, section: str, line: str) -> str:
    if line.startswith("Next selection points: "):
        entry.setdefault("next_selection_points", []).extend(
            name.strip() for name in line.partition(": ")[2].split(",") if name.strip()
        )
    elif line.endswith(":"):
        return line
    elif section == "Output:":
        details = entry.get("output", Output())
        _output(line, details)
        if details:
            entry["output"] = details
    elif section == "Input:":
        fields = entry.get("input", Input())
        _input(line, fields)
        if fields:
            entry["input"] = fields
    elif not section:
        _peer(line, entry)
    return section


@register(
    OS.CISCO_IOSXR,
    r"show frequency synchronization interfaces(?: (?P<interface>(?!brief$)\S+))?",
    doc_template="show frequency synchronization interfaces [<interface>]",
)
class ShowFrequencySynchronizationInterfacesParser(
    BaseParser[Synchronization, "SynchronizationWithNulls"]
):
    """Parse show frequency synchronization interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> Synchronization:
        """Read IOS-XR frequency synchronization interfaces output."""
        interfaces: dict[str, Interface] = {}
        entry: Interface | None = None
        section = ""
        output = re.sub(r",\r?\n[ \t]+(?=[\w.-]+(?:,|\s|$))", ", ", output)
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Interface "):
                section = ""
                entry = _new_interface(line, interfaces)
            elif entry is not None and line:
                section = _detail(entry, section, line)
        if not interfaces:
            raise ValueError("No frequency synchronization interfaces")
        return {"interfaces": interfaces}
