"""Rekey counts and KEK associations for IOS-XE GDOI group members."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import (
    GdoiLines,
    GroupName,
    fields,
    insert,
    present,
    table_cells,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_gm_rekey_detail import (
        ShowCryptoGdoiGmRekeyDetailResultWithNulls,
    )


RekeySlot = Annotated[str, SchemaDoc("Rekey SA slot, such as New or Current.")]


class RekeySa(TypedDict, total=False):
    """Addresses, connection ID, and cookies of a rekey association."""

    dst: str
    src: str
    conn_id: str
    my_cookie: str
    his_cookie: str


class RekeyGroup(TypedDict, total=False):
    """Rekey transport, counts, and populated association slots."""

    transport_type: str
    rekeys_received_cumulative: int
    rekeys_received_after_registration: int
    rekey_acks_sent: int
    rekey_sas: dict[RekeySlot, RekeySa]


class ShowCryptoGdoiGmRekeyDetailResult(TypedDict):
    """Rekey details by group name."""

    groups: dict[GroupName, RekeyGroup]


_COUNTS = {
    "Number of Rekeys received (cumulative)": "rekeys_received_cumulative",
    "Number of Rekeys received after registration": (
        "rekeys_received_after_registration"
    ),
    "Number of Rekey Acks sent": "rekey_acks_sent",
}


def _association(row: str, values: str, starts: list[int]) -> RekeySa:
    columns = ("dst", "src", "conn_id", "my_cookie", "his_cookie")
    try:
        pairs = zip(columns, table_cells(values, starts), strict=True)
        data = {key: value for key, value in pairs if present(value)}
        for key in ("dst", "src"):
            if key in data:
                ip_address(data[key])
    except ValueError as exc:
        raise ValueError(f"Invalid GDOI association: {row}") from exc
    return cast(RekeySa, data)


def _associations(lines: GdoiLines) -> dict[str, RekeySa]:
    header = lines.expect(r"(dst)\s+(src)\s+(conn-id)\s+(my-cookie)\s+(his-cookie)")
    starts = [header.start(i) for i in range(1, 6)]
    associations: dict[str, RekeySa] = {}
    seen: set[str] = set()
    while row := lines.take(r"(\S+?)\s*:\s(.+)"):
        slot = row[1]
        if slot in seen:
            raise ValueError(f"Duplicate rekey slot: {row[0]}")
        seen.add(slot)
        if data := _association(row[0], row[2], starts):
            associations[slot] = data
    if not seen:
        raise ValueError(f"Missing rekey SA rows: {lines.next_line}")
    return associations


@register(OS.CISCO_IOSXE, "show crypto gdoi gm rekey detail")
class ShowCryptoGdoiGmRekeyDetailParser(
    BaseParser[
        ShowCryptoGdoiGmRekeyDetailResult, "ShowCryptoGdoiGmRekeyDetailResultWithNulls"
    ]
):
    """Parse IOS-XE show crypto gdoi gm rekey detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiGmRekeyDetailResult:
        """Separate cumulative counts from the KEK SA table."""
        lines = GdoiLines(output, cls.command)
        groups: dict[str, RekeyGroup] = {}
        while lines.next_line:
            header = lines.expect(r"Group (\S+) \((.+)\)")
            group = cast(RekeyGroup, fields(lines, {}, _COUNTS))
            if present(header[2]):
                group["transport_type"] = header[2]
            if lines.take(r"Rekey \(KEK\) SA information\s*:"):
                group["rekey_sas"] = _associations(lines)
            insert(groups, header[1], group, header[0])
        if not groups:
            raise ValueError("No GDOI rekey groups")
        return {"groups": groups}
