"""Parse IOS-XR show line."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_line import LinesWithNulls

LineName = Annotated[
    str, SchemaDoc("Terminal line name, such as `con0/RP0/CPU0` or `vty0`.")
]


class Line(TypedDict):
    """Terminal line counters and access lists."""

    current: bool
    speed: NotRequired[int | str]
    overruns: str
    access_in: NotRequired[str]
    access_out: NotRequired[str]


class Lines(TypedDict):
    """Lines by TTY name."""

    lines: dict[LineName, Line]


@register(OS.CISCO_IOSXR, "show line")
class ShowLineParser(BaseParser[Lines, "LinesWithNulls"]):
    """Parse show line."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> Lines:
        """Read IOS-XR line output."""
        lines: dict[str, Line] = {}
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.split() == "Tty Speed Overruns Acc I/O".split():
                header = True
            elif header and re.match(r"\*?\s*[A-Za-z]+\d[\w/.-]*\s", line):
                name, speed, overruns, access = line.removeprefix("*").split()
                if name in lines or not re.fullmatch(r"\d+/\d+", overruns):
                    raise ValueError(f"Invalid or duplicate terminal line: {line}")
                entry = Line(current=line.startswith("*"), overruns=overruns)
                if speed.lower() not in {"-", "none", "n/a"}:
                    entry["speed"] = int(speed) if speed.isdigit() else speed
                inbound, outbound = access.split("/")
                if inbound.lower() not in {"", "-", "n/a", "none"}:
                    entry["access_in"] = inbound
                if outbound.lower() not in {"", "-", "n/a", "none"}:
                    entry["access_out"] = outbound
                lines[name] = entry
        if not header and not lines:
            raise ValueError("No terminal lines")
        return {"lines": lines}
