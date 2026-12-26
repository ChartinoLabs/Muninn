"""Parse acm log <index> on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, report_rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.acm_log_index import AcmLogIndexResultWithNulls


class AcmLogIndexResult(TypedDict):
    """Details of an individual ACM event."""

    username: NotRequired[str]
    event: str
    result: str
    time_of_event: str
    target_config: str
    net_config_location: NotRequired[str]
    net_config: NotRequired[list[str]]
    operation: NotRequired[str]
    operation_result: NotRequired[str]


@register(OS.CISCO_IOSXE, r"acm log (?P<index>\d+)", doc_template="acm log <index>")
class AcmLogIndexParser(BaseParser[AcmLogIndexResult, "AcmLogIndexResultWithNulls"]):
    """Parse acm log <index> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> AcmLogIndexResult:
        """Keep the optional configuration and its own operation footer."""
        rows = report_rows(output, r"acm log \d+")
        lines = Lines.from_rows([row.rstrip() for row in rows])
        user = lines.value(r"User Name\s*:\s*(.*)")
        result = AcmLogIndexResult(
            event=lines.expect(r"Event\s*:\s*(.+)")[1],
            result=lines.expect(r"Result\s*:\s*(.+)")[1],
            time_of_event=lines.expect(r"Time of Event\s*:\s*(.+)")[1],
            target_config=lines.expect(r"Target config\s*:\s*(.+)")[1],
        )
        if user:
            result["username"] = user
        if location := lines.value(r"Net-Config Location:\s*(.+)"):
            result["net_config_location"] = location
        if lines.take("Net-Config:"):
            commands = []
            while lines.rows and not lines.take("!-+"):
                commands.append(lines.rows.popleft())
            result["net_config"] = commands
            result["operation"] = lines.expect(r"! Operation\s*:\s*(.+)")[1]
            result["operation_result"] = lines.expect(r"! Result\s*:\s*(.+)")[1]
            lines.expect("!-+")
        lines.finish()
        return result
