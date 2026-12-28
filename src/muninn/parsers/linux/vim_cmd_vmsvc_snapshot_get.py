"""Parse Linux vim-cmd vmsvc/snapshot.get <vmid> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.vim_cmd_vmsvc_snapshot_get import (
        VimCmdVmsvcSnapshotGetResultWithNulls,
    )

SnapshotId = Annotated[str, SchemaDoc("Snapshot ID.")]


class Snapshot(TypedDict, total=False):
    """Snapshot name, description, creation date, and state."""

    name: str
    description: str
    created_on: str
    state: str


class VimCmdVmsvcSnapshotGetResult(TypedDict):
    """Root snapshots keyed by ID."""

    root: dict[SnapshotId, Snapshot]


_FIELDS = {
    "Name": "name",
    "Desciption": "description",
    "Created On": "created_on",
    "State": "state",
    "Id": "id",
}


def _save(root: dict[str, Snapshot], values: dict[str, str]) -> None:
    snapshot_id = values.pop("id", "")
    if not snapshot_id.isdecimal() or not values or snapshot_id in root:
        raise ValueError(f"Incomplete or duplicate snapshot: {snapshot_id} {values}")
    root[snapshot_id] = cast(Snapshot, values)


@register(
    OS.LINUX,
    r"vim-cmd vmsvc/snapshot\.get (?P<vmid>\d+)",
    doc_template="vim-cmd vmsvc/snapshot.get <vmid>",
)
class VimCmdVmsvcSnapshotGetParser(
    BaseParser[VimCmdVmsvcSnapshotGetResult, "VimCmdVmsvcSnapshotGetResultWithNulls"]
):
    """Parse vim-cmd vmsvc/snapshot.get <vmid> on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> VimCmdVmsvcSnapshotGetResult:
        """Read the CLI output."""
        rows = iter(
            command_lines(output, re.compile(r"vim-cmd vmsvc/snapshot\.get \d+"))
        )
        for heading in ("Get Snapshot:", "|-ROOT"):
            if (line := next(rows, "")) != heading:
                raise ValueError(f"Expected {heading}, got {line}")
        root: dict[str, Snapshot] = {}
        values: dict[str, str] = {}
        seen: set[str] = set()
        for line in rows:
            m = re.fullmatch(r"--Snapshot (.+?)\s*:\s*(.*)", line)
            if m and m[1] == "Name" and "Id" in seen:
                _save(root, values)
                values = {}
                seen.clear()
            if not m or m[1] not in _FIELDS or m[1] in seen:
                raise ValueError(line)
            seen.add(m[1])
            if populated(m[2]):
                values[_FIELDS[m[1]]] = m[2]
        _save(root, values)
        return {"root": root}
