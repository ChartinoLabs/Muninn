"""Parse OneAccess OneOS 'show isdn led-status' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    PAIR,
    cells,
    insert,
    lines,
    port,
    present,
    read_fields,
    require,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_isdn_led_status import (
        ShowIsdnLedStatusResultWithNulls,
    )

PeerType = Annotated[str, SchemaDoc("Dial peer type.")]
State = Annotated[str, SchemaDoc("Dial peer state.")]
LedName = Annotated[str, SchemaDoc("System LED label.")]


class Led(TypedDict):
    """System LED."""

    color: NotRequired[str]
    state: str


class VirtualLed(TypedDict):
    """One unlabeled virtual LED column."""

    isdn_shut: NotRequired[int]
    layer_1_state: NotRequired[str]
    communications: NotRequired[int]


class ShowIsdnLedStatusResult(TypedDict):
    """VoIP service, tracking conditions, and LED states."""

    dial_peers: NotRequired[dict[PeerType, dict[State, int]]]
    sip_gateway_status: NotRequired[str]
    registration: NotRequired[str]
    registered_endpoints: NotRequired[int]
    total_endpoints: NotRequired[int]
    endpoint_status: NotRequired[str]
    registrar: NotRequired[str]
    interface: NotRequired[str]
    address: NotRequired[str]
    interface_state: NotRequired[str]
    sip_server_status: NotRequired[str]
    sip_server_present: NotRequired[bool]
    voice_communication: NotRequired[bool]
    virtual_leds: NotRequired[list[VirtualLed]]
    voice_gateway_track: NotRequired[str]
    voice_port_track: NotRequired[str]
    leds: NotRequired[dict[LedName, Led]]


_SERVICE = {
    r"Sip-gateway status is (.+),": ("sip_gateway_status",),
    r"-> is (.+)": ("registration",),
    rf"{PAIR} ep is (.+) with registrar (\S+)": (
        "registered_endpoints",
        "total_endpoints",
        "endpoint_status",
        "registrar",
    ),
    r"-> IF (.+) \[(.+)\] is (.+)\.": ("interface", "address", "interface_state"),
    r"Sip-server status is (.+),": ("sip_server_status",),
    r"voice-gw\s+(.+)": ("voice_gateway_track",),
    r"voice-port\s+(.+)": ("voice_port_track",),
}


def _service(result: dict, row: str) -> None:
    if m := re.fullmatch(rf"({COUNT}) Dial-peer (\S+) (.+)\.", row):
        if not present(m[1]):
            return
        insert(
            result.setdefault("dial_peers", {}).setdefault(m[2], {}),
            m[3],
            int(m[1]),
            row,
        )
    elif row == "No Sip-server,":
        insert(result, "sip_server_present", False, row)
    elif row == "no voice com...":
        insert(result, "voice_communication", False, row)
    else:
        read_fields(
            result,
            row,
            _SERVICE,
            {"registered_endpoints": int, "total_endpoints": int, "interface": port},
        )


def _leds(rows: list[str]) -> dict[str, Led]:
    leds: dict[str, Led] = {}
    for row in rows:
        m = require(r"SYS LED (\S+)\s+color=\s*(\S+)\s+,?\s*state=(\S+)", row)
        led = Led(state=m[3])
        if present(m[2]):
            led["color"] = m[2]
        insert(leds, m[1], led, row)
    return leds


def _virtual(rows: list[str]) -> list[VirtualLed]:
    columns = []
    for label in ("isdnshut", "Layer1State", "nbcomm"):
        if not rows:
            raise ValueError(f"Missing {label} row")
        columns.append(require(label + r"\s*=\s*(.+)", rows.pop(0))[1].split())
    keys = ("isdn_shut", "layer_1_state", "communications")
    return [
        cast(
            VirtualLed,
            cells(str(values), keys, values, {"isdn_shut": int, "communications": int}),
        )
        for values in zip(*columns, strict=True)
    ]


@register(OS.ONEACCESS_ONEOS, "show isdn led-status")
class ShowIsdnLedStatusParser(
    BaseParser[ShowIsdnLedStatusResult, "ShowIsdnLedStatusResultWithNulls"]
):
    """Parse 'show isdn led-status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIsdnLedStatusResult:
        """Read VoIP service, tracking conditions, and LED states."""
        rows = table(lines(output, cls.command), "Status of VOIP service")
        result: dict = {}
        while rows:
            row = rows.pop(0)
            if row == "Isdn virtual LEDs":
                insert(result, "virtual_leds", _virtual(rows), row)
            elif row == "voice led track-conditions":
                continue
            elif row == "Sys LEDs":
                result["leds"] = _leds(rows)
                break
            else:
                _service(result, row)
        return cast(ShowIsdnLedStatusResult, result)
