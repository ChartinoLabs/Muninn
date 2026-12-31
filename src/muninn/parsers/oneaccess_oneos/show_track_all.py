"""Parse OneAccess OneOS 'show track all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    fields,
    insert,
    lines,
    port,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_track_all import ShowTrackAllResultWithNulls

TrackId = Annotated[str, SchemaDoc("Track number.")]


class Track(TypedDict):
    """Tracked object and polling state."""

    interface: NotRequired[str]
    mode: NotRequired[str]
    vrrp_id: NotRequired[int]
    type: NotRequired[str]
    state: NotRequired[str]
    changes: NotRequired[int]
    last_change: NotRequired[str]
    up_delay: NotRequired[int]
    down_delay: NotRequired[int]
    poll_interval_ms: NotRequired[int]


class ShowTrackAllResult(TypedDict):
    """Tracked interfaces and VRRP groups."""

    tracks: NotRequired[dict[TrackId, Track]]
    vrfs: NotRequired[dict[VrfName, dict[TrackId, Track]]]


_TRACK = {
    r"(.+) is (.+)": ("type", "state"),
    r"(\S+) Changes?, Last Change (.+)": ("changes", "last_change"),
    r"Up Delay (\S+), Down Delay (\S+)": ("up_delay", "down_delay"),
    r"Poll Interval \(in msec\) (\S+)": ("poll_interval_ms",),
}
_NUMBERS = dict.fromkeys(("changes", "up_delay", "down_delay", "poll_interval_ms"), int)


@register(OS.ONEACCESS_ONEOS, "show track all")
class ShowTrackAllParser(BaseParser[ShowTrackAllResult, "ShowTrackAllResultWithNulls"]):
    """Parse 'show track all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.TRACKING})

    @classmethod
    def parse(cls, output: str) -> ShowTrackAllResult:
        """Read tracked interfaces and VRRP groups."""
        result: dict = {}
        for head, rows in blocks(lines(output, cls.command), r"Track (\d+)"):
            if not rows:
                raise ValueError(f"Empty track: {head[0]}")
            if m := re.fullmatch(r"VRRP Id (\d+) vrf (\S+)", rows[0]):
                tracks = result.setdefault("vrfs", {}).setdefault(m[2], {})
                entry: dict = {"vrrp_id": int(m[1])}
            else:
                m = require(r"interface (.+) (\S+)", rows[0])
                tracks = result.setdefault("tracks", {})
                entry = {"interface": port(m[1]), "mode": m[2]}
            entry.update(fields(rows[1:], _TRACK, _NUMBERS))
            insert(tracks, head[1], entry, head[0])
        return cast(ShowTrackAllResult, result)
