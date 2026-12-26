"""Parse serial ISDN status on IOS and IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._routing import add, interface
from ._security import NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isdn_status import ShowIsdnStatusResultWithNulls

CallId = Annotated[str, SchemaDoc("ISDN call ID.")]
Tei = Annotated[str, SchemaDoc("Layer 2 terminal endpoint identifier.")]


class Layer2(TypedDict, total=False):
    """Layer 2 endpoint and state."""

    ces: int
    sapi: int
    state: str


class Call(TypedDict, total=False):
    """Active Layer 3 call control block."""

    sapi: int
    ces: int
    b_channel: int
    call_type: str


class IsdnInterface(TypedDict, total=False):
    """Status and call counters on a single serial interface."""

    dsl: int
    switch_type: str
    layer_1_status: str
    layer_2: dict[Tei, Layer2]
    active_layer_3_calls: int
    calls: dict[CallId, Call]
    active_dsl: int
    active_ccbs: int
    free_channel_mask: str
    l2_discards: int
    l2_session_id: str


class ShowIsdnStatusResult(TypedDict):
    """Global ISDN switch type and interface status."""

    global_switch_type: NotRequired[str]
    interfaces: dict[InterfaceName, IsdnInterface]
    total_allocated_isdn_ccbs: NotRequired[int]


_SERIAL = r"show isdn status serial (?P<interface>\d+(?:/\d+)*(?::\d+)?)"


def _layers(lines: Lines, entry: IsdnInterface) -> None:
    if lines.take("Layer 1 Status:"):
        if status := lines.value(r"(\S+)"):
            entry["layer_1_status"] = status
    if lines.take("Layer 2 Status:"):
        while row := lines.take(
            rf"TEI = (\d+), Ces = {NUMBER}, SAPI = {NUMBER}, State =\s*(.*)"
        ):
            endpoint: Layer2 = {}
            if row[2]:
                endpoint["ces"] = int(row[2])
            if row[3]:
                endpoint["sapi"] = int(row[3])
            if has_value(row[4]):
                endpoint["state"] = row[4]
            add(entry.setdefault("layer_2", {}), row[1], endpoint, row[0])
    if lines.take("Layer 3 Status:"):
        _calls(lines, entry)


def _calls(lines: Lines, entry: IsdnInterface) -> None:
    if (count := lines.number(r"(.+) Active Layer 3 Call\(s\)")) is not None:
        entry["active_layer_3_calls"] = count
    while row := lines.take(
        rf"CCB:callid=(\S+), sapi={NUMBER}, ces={NUMBER}, "
        rf"B-chan={NUMBER}, calltype=(.*)"
    ):
        call: Call = {}
        if row[2]:
            call["sapi"] = int(row[2])
        if row[3]:
            call["ces"] = int(row[3])
        if row[4]:
            call["b_channel"] = int(row[4])
        if has_value(row[5]):
            call["call_type"] = row[5]
        add(entry.setdefault("calls", {}), row[1], call, row[0])


def _interface(lines: Lines) -> IsdnInterface:
    entry: IsdnInterface = {}
    if row := lines.take(r"dsl (\d+), interface ISDN Switchtype = (.+)"):
        entry["dsl"] = int(row[1])
        if has_value(row[2]):
            entry["switch_type"] = row[2]
    _layers(lines, entry)
    if row := lines.take(rf"Active dsl (\d+) CCBs = {NUMBER}"):
        entry["active_dsl"] = int(row[1])
        if row[2]:
            entry["active_ccbs"] = int(row[2])
    if mask := lines.value(r"The Free Channel Mask:\s+(\S+)"):
        entry["free_channel_mask"] = mask
    if row := lines.take(
        rf"Number of L2 Discards = {NUMBER}, L2 Session ID = {NUMBER}"
    ):
        if row[1]:
            entry["l2_discards"] = int(row[1])
        if row[2]:
            entry["l2_session_id"] = row[2]
    if not entry:
        raise ValueError(f"Missing ISDN status at {lines.next_line}")
    return entry


@register(OS.CISCO_IOSXE, _SERIAL, doc_template="show isdn status serial <interface>")
@register(OS.CISCO_IOS, "show isdn status")
class ShowIsdnStatusParser(
    BaseParser[ShowIsdnStatusResult, "ShowIsdnStatusResultWithNulls"]
):
    """Parse ISDN status for one or more serial interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowIsdnStatusResult:
        """Read the global settings, serial interface blocks, and CCB total."""
        lines = Lines(output, r"sh(?:ow)? isdn stat(?:us)?(?: serial \S+)?")
        result: ShowIsdnStatusResult = {"interfaces": {}}
        if value := lines.value(r"Global ISDN Switchtype = (.+)"):
            result["global_switch_type"] = value
        while row := lines.take(rf"ISDN ({INTERFACE_NAME}) interface"):
            add(result["interfaces"], interface(row[1]), _interface(lines), row[0])
        if (count := lines.number(r"Total Allocated ISDN CCBs = (.+)")) is not None:
            result["total_allocated_isdn_ccbs"] = count
        lines.finish()
        if not result["interfaces"]:
            raise ValueError("Missing ISDN interface")
        return result
