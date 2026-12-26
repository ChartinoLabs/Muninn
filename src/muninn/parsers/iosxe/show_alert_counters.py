"""Parse show alert counters on IOS and IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_alert_counters import ShowAlertCountersResultWithNulls

AlertCode = Annotated[str, SchemaDoc("Alert error code.")]
Timestamp = Annotated[str, SchemaDoc("Alert timestamp.")]


class Alert(TypedDict):
    """Alert details."""

    description: str
    recommendation: NotRequired[str]


class ShowAlertCountersResult(TypedDict):
    """Interface and global alerts by code and timestamp."""

    interfaces: NotRequired[
        dict[InterfaceName, dict[AlertCode, dict[Timestamp, Alert]]]
    ]
    global_errors: NotRequired[dict[AlertCode, dict[Timestamp, Alert]]]


@register(OS.CISCO_IOS, "show alert counters")
@register(OS.CISCO_IOSXE, "show alert counters")
class ShowAlertCountersParser(
    BaseParser[ShowAlertCountersResult, "ShowAlertCountersResultWithNulls"]
):
    """Parse show alert counters on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAlertCountersResult:
        """Group alerts under each interface until the next heading."""
        lines = Lines(output, cls.command)
        result = ShowAlertCountersResult()
        alerts = None
        while lines.rows:
            if interface := lines.take(r"Interface:\s*(\S+)"):
                name = canonical_interface_name(interface[1], os=cls.os)
                alerts = {}
                add(result.setdefault("interfaces", {}), name, alerts, interface[0])
            elif lines.take(r"Global Errors\s*:"):
                # The empty global footer can print twice.
                alerts = result.setdefault("global_errors", {})
            else:
                if alerts is None:
                    raise ValueError(f"Alert without heading: {lines.next_line}")
                code = lines.expect(r"Error Code:\s*(\S+)")
                timestamp = lines.expect(r"Timestamp:\s*(.+)")
                entry = Alert(
                    description=lines.expect(r"Description:\s*(.+)")[1],
                )
                if recommendation := lines.value(r"Recommendation:\s*(.*)"):
                    entry["recommendation"] = recommendation
                add(alerts.setdefault(code[1], {}), timestamp[1], entry, timestamp[0])
        return result
