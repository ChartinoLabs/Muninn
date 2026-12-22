"""Parse IOS-XE 'show etherchannel load-balancing' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_etherchannel_load_balancing import (
        ShowEtherchannelLoadBalancingResultWithNulls,
    )


class LoadBalancing(TypedDict):
    """Load balancing for one port-channel."""

    method: NotRequired[str]
    algorithm: NotRequired[str]


_LOAD = re.compile(
    r"Load for five secs:\s*(\d+)%/(\d+)%;"
    r"\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%"
)
_CLOCK = re.compile(r"(?:Time source is (\S+)|No time source),\s+(.+)")
_PORT = re.compile(r"(Port-channel\d+)\s+:\s+(\S+) \((.+)\)")


class ShowEtherchannelLoadBalancingResult(LoadBalancing):
    """Parsed etherchannel load-balancing data."""

    port_channels: NotRequired[dict[InterfaceName, LoadBalancing]]
    load_five_sec_percent: NotRequired[int]
    load_five_sec_interrupt_percent: NotRequired[int]
    load_one_min_percent: NotRequired[int]
    load_five_min_percent: NotRequired[int]
    time_source: NotRequired[str]
    time: NotRequired[str]


def _set_balance(entry: LoadBalancing, method: str, algorithm: str) -> None:
    if not is_placeholder(method):
        entry["method"] = method
    if not is_placeholder(algorithm):
        entry["algorithm"] = algorithm


def _add_port(ports: dict[str, LoadBalancing], line: str) -> None:
    match = _PORT.fullmatch(line)
    if not match:
        msg = f"Invalid load-balancing row: {line}"
        raise ValueError(msg)
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    if name in ports:
        msg = f"Duplicate port-channel: {name}"
        raise ValueError(msg)
    ports[name] = LoadBalancing()
    _set_balance(ports[name], match[2], match[3])


@register(OS.CISCO_IOSXE, "show etherchannel load-balancing")
class ShowEtherchannelLoadBalancingParser(
    BaseParser[
        ShowEtherchannelLoadBalancingResult,
        "ShowEtherchannelLoadBalancingResultWithNulls",
    ]
):
    """Parse 'show etherchannel load-balancing'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowEtherchannelLoadBalancingResult:
        """Extract etherchannel load-balancing data."""
        result = ShowEtherchannelLoadBalancingResult()
        method = algorithm = ""
        for line in output.splitlines():
            line = line.strip()
            if load := _LOAD.fullmatch(line):
                result["load_five_sec_percent"] = int(load[1])
                result["load_five_sec_interrupt_percent"] = int(load[2])
                result["load_one_min_percent"] = int(load[3])
                result["load_five_min_percent"] = int(load[4])
            elif clock := _CLOCK.fullmatch(line):
                if clock[1] and not is_placeholder(clock[1]):
                    result["time_source"] = clock[1]
                result["time"] = clock[2]
            elif line.startswith("Global LB Method:"):
                method = line.partition(":")[2].strip()
            elif line.startswith("LB Algo type:"):
                algorithm = line.partition(":")[2].strip()
            elif re.match(r"Port-channel\d+(?:\s|:|$)", line):
                _add_port(result.setdefault("port_channels", {}), line)
            elif line.lower().startswith("port-channel:"):
                result.setdefault("port_channels", {})
        if not method or not algorithm:
            msg = "Missing global load-balancing method or algorithm"
            raise ValueError(msg)
        _set_balance(result, method, algorithm)
        return result
