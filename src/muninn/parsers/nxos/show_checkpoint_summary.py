"""Parse NX-OS 'show checkpoint summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._tables import NUMBER, blocks, check_new, fields, insert, present, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_checkpoint_summary import (
        ShowCheckpointSummaryResultWithNulls,
    )


CheckpointName = Annotated[str, SchemaDoc("Checkpoint name.")]


class Checkpoint(TypedDict):
    """A numbered system or user checkpoint."""

    number: int
    created_by: NotRequired[str]
    created_at: NotRequired[str]
    size_bytes: NotRequired[int]
    checkpoint_type: NotRequired[str]
    description: NotRequired[str]


class ShowCheckpointSummaryResult(TypedDict):
    """Saved checkpoints by name."""

    checkpoints: dict[CheckpointName, Checkpoint]


_FIELDS = (
    r"Created by (?P<created_by>.+)",
    r"Created at (?P<created_at>.+)",
    r"(?P<checkpoint_type>\S+) Checkpoint Summary",
    r"Description: *(?P<description>.*)",
)


@register(OS.CISCO_NXOS, "show checkpoint summary")
class ShowCheckpointSummaryParser(
    BaseParser[ShowCheckpointSummaryResult, "ShowCheckpointSummaryResultWithNulls"]
):
    """Parse show checkpoint summary on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCheckpointSummaryResult:
        """Parse the CLI output."""
        checkpoints: dict[str, Checkpoint] = {}
        for header, rows in blocks(
            (row.strip() for row in raw_lines(output)), r"(\d+)\) (.+):"
        ):
            entry = insert(checkpoints, header[2], Checkpoint(number=int(header[1])))
            for row in rows:
                if re.fullmatch(r"-+", row):
                    continue
                if size := re.fullmatch(
                    rf"Size is ({NUMBER}|\d{{1,3}}(?:,\d{{3}})+) bytes", row
                ):
                    check_new(entry, "size_bytes", row)
                    if present(size[1]):
                        entry["size_bytes"] = int(size[1].replace(",", ""))
                elif not fields(row, _FIELDS, entry, set()):
                    raise ValueError(f"Invalid checkpoint summary: {row}")
        return {"checkpoints": checkpoints}
