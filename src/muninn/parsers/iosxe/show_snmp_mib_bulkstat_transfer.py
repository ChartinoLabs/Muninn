"""Parse IOS-XE SNMP bulk statistics transfers."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    counter_value,
    is_placeholder,
    named_blocks,
)
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_mib_bulkstat_transfer import (
        ShowSnmpMibBulkstatTransferResultWithNulls,
    )

TransferName = Annotated[str, SchemaDoc("SNMP bulk statistics transfer name.")]
FileName = Annotated[str, SchemaDoc("Retained file name.")]


class RetainedFile(TypedDict, total=False):
    """Remaining time and retry status for a retained file."""

    time_left_seconds: int
    state: str
    retry_attempts_left: int


class Transfer(TypedDict):
    """Transfer destination and retained files."""

    primary_url: NotRequired[str]
    retained_files: NotRequired[dict[FileName, RetainedFile]]


class ShowSnmpMibBulkstatTransferResult(TypedDict):
    """SNMP bulk statistics transfers by name."""

    transfers: dict[TransferName, Transfer]


_TRANSFER = re.compile(r"Transfer Name\s*:\s*(\S+)")
_COLUMNS = re.compile(r"File Name\s*:\s*Time Left\s*\(in seconds\)\s*:\s*STATE")
_FILE = re.compile(
    rf"(\S+?)\s*:\s*({CELL})?\s*:\s*([^:()]*?)"
    rf"(?:\s*\(({CELL}) Retry attempt\(s\) Left\))?"
)


def _files(lines: list[str]) -> dict[str, RetainedFile]:
    files: dict[str, RetainedFile] = {}
    for line in lines:
        match = _FILE.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid retained file: {line}")
        name, time, state, attempts = match.groups("")
        entry: RetainedFile = {}
        if (seconds := counter_value(time, line)) is not None:
            entry["time_left_seconds"] = seconds
        if not is_placeholder(state):
            entry["state"] = state
        if (left := counter_value(attempts, line)) is not None:
            entry["retry_attempts_left"] = left
        add(files, name, entry, line)
    if not files:
        raise ValueError("Missing retained file rows")
    return files


def _transfer(lines: list[str]) -> Transfer:
    transfer: Transfer = {}
    if lines and lines[0].startswith("Primary URL "):
        url = lines.pop(0).removeprefix("Primary URL ").strip()
        if not is_placeholder(url):
            transfer["primary_url"] = url
    if not lines:
        return transfer
    if lines[0].removesuffix(":") != "Retained files":
        raise ValueError(f"Expected retained files heading: {lines[:1]}")
    lines.pop(0)
    if not lines or not _COLUMNS.fullmatch(lines[0]):
        raise ValueError(f"Expected retained file columns: {lines[:1]}")
    lines.pop(0)
    if lines and SEPARATOR_DASH_RE.fullmatch(lines[0]):
        lines.pop(0)
    transfer["retained_files"] = _files(lines)
    return transfer


@register(OS.CISCO_IOSXE, "show snmp mib bulkstat transfer")
class ShowSnmpMibBulkstatTransferParser(
    BaseParser[
        ShowSnmpMibBulkstatTransferResult, "ShowSnmpMibBulkstatTransferResultWithNulls"
    ]
):
    """Parse 'show snmp mib bulkstat transfer'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpMibBulkstatTransferResult:
        """Group retained files by transfer name."""
        transfers = named_blocks(cli_lines(output), _TRANSFER)
        return {
            "transfers": {name: _transfer(rows) for name, rows in transfers.items()}
        }
