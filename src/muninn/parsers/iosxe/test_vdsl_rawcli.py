"""Parse test vdsl rawcli "basic show summary <number>" on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import counters
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, is_reported
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.test_vdsl_rawcli import TestVdslRawcliResultWithNulls


class TestVdslRawcliResult(TypedDict, total=False):
    """Basic VDSL link summary."""

    link_time: int
    rate_us: int
    rate_ds: int
    mode: str
    status: str
    annex: str
    profile: str
    tx_pkts: int
    rx_pkts: int


@register(
    OS.CISCO_IOSXE,
    r'test vdsl rawcli "basic show summary (?P<number>\d+)"',
    doc_template='test vdsl rawcli "basic show summary <number>"',
)
class TestVdslRawcliParser(
    BaseParser[TestVdslRawcliResult, "TestVdslRawcliResultWithNulls"]
):
    """Parse test vdsl rawcli "basic show summary <number>" on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> TestVdslRawcliResult:
        """Read the modem summary and split directional rate and packet pairs."""
        lines = Lines(output, r'test vdsl rawcli "basic show summary \d+"')
        lines.expect(
            r"Link time\s+Rate US/DS\s+Mode\s+Status\s+Annex\s+Profile\s+TxPkts/RxPkts"
        )
        pair = rf"(?:{NUMBER}/{NUMBER}|{PLACEHOLDER})"
        row = lines.expect(
            rf"{NUMBER}\s+{pair}\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+{pair})?"
        )
        lines.finish()
        fields: dict[str, object] = {}
        fields.update(counters(("link_time", "rate_us", "rate_ds"), row.groups()[:3]))
        fields.update(counters(("tx_pkts", "rx_pkts"), row.groups()[7:]))
        for key, value in zip(
            ("mode", "status", "annex", "profile"), row.groups()[3:7], strict=True
        ):
            if is_reported(value):
                fields[key] = value
        return cast(TestVdslRawcliResult, fields)
