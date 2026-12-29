"""Parse Fortinet FortiOS 'execute log display' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    VdomName,
    lines,
    match_row,
    number,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.execute_log_display import (
        ExecuteLogDisplayResultWithNulls,
    )


class LogEntry(TypedDict, total=False):
    """Fields printed for a traffic event."""

    index: Required[int]
    date: str
    time: str
    logid: str
    type: str
    subtype: str
    level: str
    eventtime: int
    tz: str
    srcip: str
    srcname: str
    srcport: int
    srcintf: str
    srcintfrole: str
    dstip: str
    dstport: int
    dstintf: str
    dstintfrole: str
    srccountry: str
    dstcountry: str
    sessionid: str
    proto: int
    action: str
    policyid: str
    policytype: str
    poluuid: str
    policyname: str
    service: str
    trandisp: str
    duration: int
    sentbyte: int
    rcvdbyte: int
    sentpkt: int
    rcvdpkt: int
    vpn: str
    vpntype: str
    appcat: str
    sentdelta: int
    rcvddelta: int
    srchwvendor: str
    devtype: str
    srcfamily: str
    srchwversion: str
    mastersrcmac: str
    srcmac: str
    srcserver: int


class ExecuteLogDisplayResult(TypedDict):
    """Search statistics and logs grouped by virtual domain."""

    logs_found: int
    logs_returned: int
    searched_percent: NotRequired[float]
    vdoms: dict[VdomName, list[LogEntry]]


_FIELD = re.compile(r'(\w+)=(?:"([^"]*)"|([^\s"]+))(?:\s+|$)')


def _event(row: str) -> tuple[str, LogEntry]:
    index, data = match_row(r"(\d+):\s+(.+)", row).groups()
    event = LogEntry(index=int(index))
    seen = {"index"}
    start = 0
    vdom = None
    while start < len(data):
        match = _FIELD.match(data, start)
        if not match or match[1] in seen:
            raise ValueError(f"Invalid log field: {row}")
        key, quoted, plain = match.groups()
        start = match.end()
        seen.add(key)
        value = plain or quoted
        if key == "vd":
            vdom = value
        elif key not in LogEntry.__annotations__:
            raise ValueError(f"Unknown log field: {row}")
        elif populated(value):
            cast(dict, event)[key] = (
                number(value, row) if LogEntry.__annotations__[key] is int else value
            )
    if not populated(vdom) or len(event) == 1:
        raise ValueError(f"Incomplete event: {row}")
    return vdom, event


@register(OS.FORTINET_FORTIOS, "execute log display")
class ExecuteLogDisplayParser(
    BaseParser[ExecuteLogDisplayResult, "ExecuteLogDisplayResultWithNulls"]
):
    """Parse 'execute log display'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ExecuteLogDisplayResult:
        """Read search totals and preserve log order within each VDOM."""
        rows = lines(output)
        if len(rows) < 2:
            raise ValueError(f"Missing log totals: {rows}")
        result = ExecuteLogDisplayResult(
            logs_found=int(match_row(r"(\d+) logs found\.", rows[0])[1]),
            logs_returned=int(match_row(r"(\d+) logs returned\.", rows[1])[1]),
            vdoms={},
        )
        if len(rows) > 2 and (
            search := re.fullmatch(
                r"(\d+(?:\.\d+)?)% of logs has been searched\.", rows[2]
            )
        ):
            result["searched_percent"] = float(search[1])
            del rows[2]
        for row in rows[2:]:
            vdom, event = _event(row)
            result["vdoms"].setdefault(vdom, []).append(event)
        if bool(result["logs_returned"]) != bool(result["vdoms"]):
            raise ValueError(f"Log rows disagree with {rows[1]}")
        return result
