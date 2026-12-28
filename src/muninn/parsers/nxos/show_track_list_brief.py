"""Parse the filtered NX-OS track list table."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import insert, placeholder, text_cells
from ._tables import raw_lines
from .show_track_brief import TrackId

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_track_list_brief import (
        ShowTrackListBriefResultWithNulls,
    )


class TrackListEntry(TypedDict, total=False):
    """List parameters, current state, and last transition."""

    tracktype: str
    instance: str
    parameter: str
    state: str
    last_change: str


class ShowTrackListBriefResult(TypedDict):
    """List tracks keyed by track ID."""

    track: dict[TrackId, TrackListEntry]


@register(OS.CISCO_NXOS, "show track list boolean and brief")
@register(
    OS.CISCO_NXOS,
    r"show track list (?P<subtype>[^\s|]+) brief",
    doc_template="show track list <subtype> brief",
)
class ShowTrackListBriefParser(
    BaseParser[ShowTrackListBriefResult, "ShowTrackListBriefResultWithNulls"]
):
    """Keep validation of filtered list rows separate from legacy track brief."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.TRACKING})

    @classmethod
    def parse(cls, output: str) -> ShowTrackListBriefResult:
        """Parse the CLI output."""
        rows = raw_lines(output)
        labels = ("Track", "Type", "Instance", "Parameter", "State", "Last Change")
        if not rows or " ".join(rows[0].split()) != " ".join(labels):
            raise ValueError(f"Invalid track heading: {rows[:1]}")
        offsets = tuple(rows[0].index(key) for key in labels)
        fields = ("tracktype", "instance", "parameter", "state", "last_change")
        tracks: dict[str, TrackListEntry] = {}
        for row in rows[1:]:
            track, *cells = text_cells(row, offsets)
            if not track.isdecimal():
                raise ValueError(f"Invalid track row: {row}")
            entry = {
                k: v
                for k, v in zip(fields, cells, strict=True)
                if not placeholder(v) and v != "-----"
            }
            insert(tracks, track, cast(TrackListEntry, entry), row)
        if not tracks:
            raise ValueError("No track list entries found")
        return {"track": tracks}
