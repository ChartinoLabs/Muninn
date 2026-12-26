"""Parse IOS-XE `show crypto ikev2 stats ext-service` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import statistic_lines, statistic_row
from muninn.parsers.iosxe._fields import add, blocks
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_stats_ext_service import (
        ShowCryptoIkev2StatsExtServiceResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("External service heading before OPERATION.")]
OperationName = Annotated[str, SchemaDoc("Operation performed by the service.")]


class Operation(TypedDict):
    """Outcome counters for one external service operation."""

    passed: NotRequired[int]
    failed: NotRequired[int]


class ShowCryptoIkev2StatsExtServiceResult(TypedDict):
    """Operation counters by service and operation name."""

    services: dict[ServiceName, dict[OperationName, Operation]]


@register(OS.CISCO_IOSXE, "show crypto ikev2 stats ext-service")
class ShowCryptoIkev2StatsExtServiceParser(
    BaseParser[
        ShowCryptoIkev2StatsExtServiceResult,
        "ShowCryptoIkev2StatsExtServiceResultWithNulls",
    ]
):
    """Read show crypto ikev2 stats ext-service output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2StatsExtServiceResult:
        """Parse the CLI output."""
        lines = [
            line
            for line in statistic_lines(output)
            if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        services: dict[str, dict[str, Operation]] = {}
        for header, rows in blocks(lines, r"(.+?)\s+OPERATION\s+PASSED\s+FAILED"):
            operations: dict[str, Operation] = {}
            for line in rows:
                name, values = statistic_row(line, header[0], ("passed", "failed"))
                add(operations, name, cast(Operation, values), line)
            add(services, header[1], operations, header[0])
        if not any(services.values()):
            raise ValueError("Missing external service operations")
        return ShowCryptoIkev2StatsExtServiceResult(services=services)
