"""Parser for 'show vtemplate' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vtemplate import ShowVtemplateResultWithNulls

InterfaceType = Annotated[
    str, SchemaDoc("Virtual access interface type, such as `Serial`.")
]


class VirtualTemplate(TypedDict):
    """Active clones of one virtual template."""

    active_interfaces: int
    active_subinterfaces: int
    subinterface_capable: bool
    interface_type: str


class Usage(TypedDict):
    """Virtual access interface and subinterface counts."""

    interfaces: int
    subinterfaces: int


class CurrentUsage(TypedDict):
    """Current counts of one interface type."""

    in_use: NotRequired[Usage]
    free: NotRequired[Usage]


class UsageSummary(TypedDict):
    """The 'Usage Summary' table."""

    current: dict[InterfaceType, CurrentUsage]
    total: NotRequired[Usage]
    cumulative_created: NotRequired[Usage]
    cumulative_freed: NotRequired[Usage]


class ShowVtemplateResult(TypedDict):
    """Schema for 'show vtemplate' parsed output."""

    subinterface_creation_enabled: bool
    templates: dict[InterfaceName, VirtualTemplate]
    usage_summary: UsageSummary
    base_virtual_access_interfaces: NotRequired[int]
    total_create_or_clone_requests: NotRequired[int]
    cancelled_create_or_clone_requests: NotRequired[int]
    cumulative_create_request_waiting_for_sso_resources: NotRequired[int]
    current_request_queue_size: NotRequired[int]
    current_free_pending: NotRequired[int]
    current_recycle_pending: NotRequired[int]
    current_ordered_recycle_pending: NotRequired[int]
    maximum_request_duration_msec: NotRequired[int]
    average_request_duration_msec: NotRequired[int]
    last_request_duration_msec: NotRequired[int]
    maximum_processing_duration_msec: NotRequired[int]
    average_processing_duration_msec: NotRequired[int]
    last_processing_duration_msec: NotRequired[int]


_CREATION = re.compile(
    r"Virtual access subinterface creation is globally (enabled|disabled)"
)
_HEADING = re.compile(
    r"Active\s+Active\s+Subint\s+Interface"
    r"|Interface\s+Subinterface\s+Capable\s+Type"
    r"|Usage Summary|Interface\s+Subinterface|-+(?:\s+-+)+"
)
_TEMPLATE = re.compile(r"(Vt\d+)\s+(\d+)\s+(\d+)\s+(Yes|No)\s+(\S+)")
_CURRENT = re.compile(r"Current (\S+)\s+(in use|free)\s+(\d+)\s+(\d+)")
_TOTAL = re.compile(r"(Total|Cumulative created|Cumulative freed)\s+(\d+)\s+(\d+)")
_COUNTER = re.compile(r"([A-Z][\w ]+): (\d+)( msec)?")


def _usage(interfaces: str, subinterfaces: str) -> Usage:
    return Usage(interfaces=int(interfaces), subinterfaces=int(subinterfaces))


@register(OS.CISCO_IOSXE, "show vtemplate")
class ShowVtemplateParser(
    BaseParser[ShowVtemplateResult, "ShowVtemplateResultWithNulls"]
):
    """Parser for 'show vtemplate' command.

    Example output::

        Virtual access subinterface creation is globally enabled

                 Active     Active    Subint  Interface
               Interface Subinterface Capable Type
               --------- ------------ ------- ---------
        Vt1            0            1   Yes   Serial

        Usage Summary
                                      Interface   Subinterface
                                      ---------   ------------
        Current Serial  in use                2              1
        Total                                 2              2

        Base virtual access interfaces: 2
        Maximum request duration: 8 msec
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowVtemplateResult:
        """Parse 'show vtemplate' output.

        Args:
            output: Raw CLI output from 'show vtemplate' command.

        Returns:
            Virtual templates, usage counts and request statistics.

        Raises:
            ValueError: If a line is not recognized or the first one is missing.
        """
        creation: str | None = None
        templates: dict[str, VirtualTemplate] = {}
        usage = UsageSummary(current={})
        counters: dict[str, int] = {}
        for line in filter(None, map(str.strip, output.splitlines())):
            if match := _CREATION.fullmatch(line):
                creation = match[1]
            elif match := _TEMPLATE.fullmatch(line):
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
                templates[name] = VirtualTemplate(
                    active_interfaces=int(match[2]),
                    active_subinterfaces=int(match[3]),
                    subinterface_capable=match[4] == "Yes",
                    interface_type=match[5],
                )
            elif match := _CURRENT.fullmatch(line):
                kind = usage["current"].setdefault(match[1], {})
                state = "in_use" if match[2] == "in use" else "free"
                kind[state] = _usage(match[3], match[4])
            elif match := _TOTAL.fullmatch(line):
                field = match[1].lower().replace(" ", "_")
                cast(dict[str, Usage], usage)[field] = _usage(match[2], match[3])
            elif match := _COUNTER.fullmatch(line):
                field = match[1].lower().replace(" ", "_")
                counters[field + ("_msec" if match[3] else "")] = int(match[2])
            elif not _HEADING.fullmatch(line):
                raise ValueError(f"Unrecognized virtual template line: {line}")
        if creation is None:
            raise ValueError("Missing virtual access subinterface creation state")
        if unknown := counters.keys() - ShowVtemplateResult.__annotations__.keys():
            raise ValueError(f"Unrecognized virtual template counters: {unknown}")
        result = {
            "subinterface_creation_enabled": creation == "enabled",
            "templates": templates,
            "usage_summary": usage,
            **counters,
        }
        return cast(ShowVtemplateResult, result)
