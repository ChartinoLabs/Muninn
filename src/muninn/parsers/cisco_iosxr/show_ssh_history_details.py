"""Parse IOS-XR show ssh history details."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli_lines import aligned_cells, check_new, placeholder, without_prompt
from .show_ssh_history import SessionId, history_version

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ssh_history_details import HistoryWithNulls


class Session(TypedDict, total=False):
    """Negotiated algorithms and the printed session times."""

    key_exchange: str
    public_key: str
    in_cipher: str
    out_cipher: str
    in_mac: str
    out_mac: str
    start_time: str
    end_time: str


class History(TypedDict):
    """SSH session history by direction and session ID."""

    version: NotRequired[str]
    incoming: NotRequired[dict[SessionId, Session]]
    outgoing: NotRequired[dict[SessionId, Session]]


_COLUMNS = "id key-exchange pubkey incipher outcipher inmac outmac start_time end_time"


def _add_session(sessions: dict[str, Session], line: str, starts: list[int]) -> None:
    words = line.split()
    if len(words) == 11:
        cells = [*words[:7], " ".join(words[7:9]), " ".join(words[9:])]
    else:
        # Empty cells must not shift later algorithms or the two timestamps.
        cells = aligned_cells(line, *starts)
    sid, *values = cells
    if not sid.isdecimal() or any(" " in item for item in values[:6]):
        raise ValueError(line)
    check_new(sessions, sid, line)
    names = (
        "key_exchange",
        "public_key",
        "in_cipher",
        "out_cipher",
        "in_mac",
        "out_mac",
        "start_time",
        "end_time",
    )
    session = {
        name: value
        for name, value in zip(names, values, strict=True)
        if value and not placeholder(value)
    }
    for key in ("start_time", "end_time"):
        if key in session and not re.fullmatch(
            r"\d+-\d+-\d+ \d+:\d+:\d+", session[key]
        ):
            raise ValueError(line)
    if not session or len(words) < 3:
        raise ValueError(line)
    sessions[sid] = cast(Session, session)


@register(OS.CISCO_IOSXR, "show ssh history details")
class ShowSshHistoryDetailsParser(BaseParser[History, "HistoryWithNulls"]):
    """Read SSH session history with start and end times."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> History:
        """Parse the session table."""
        result = History()
        sessions = None
        starts = []
        output = re.sub(
            r"(?m)^([ \t]*\d+[ \t]+[^\r\n]+)\r?\n[ \t]+(?=[^\s\d])",
            r"\1 ",
            without_prompt(output),
        )
        for line in map(str.strip, output.splitlines()):
            if " ".join(line.split()) == _COLUMNS:
                starts = [line.index(name) for name in _COLUMNS.split()[1:]]
            elif line == "Incoming Session":
                sessions = result.setdefault("incoming", {})
            elif line == "Outgoing connection":
                sessions = result.setdefault("outgoing", {})
            elif starts and line.strip("-"):
                if sessions is None:
                    raise ValueError(f"Missing SSH session direction for {line}")
                _add_session(sessions, line, starts)
        if not starts or not result:
            raise ValueError("Missing SSH history details")
        if version := history_version(output):
            result["version"] = version
        return result
