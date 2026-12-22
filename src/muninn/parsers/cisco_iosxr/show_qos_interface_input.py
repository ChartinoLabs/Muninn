"""Parse IOS XR show qos interface <interface> input."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_qos_interface_input import InputPolicyWithNulls

ClassName = Annotated[str, SchemaDoc("Class map name.")]


class QosClass(TypedDict, total=False):
    """Marking and policing programmed on a class."""

    committed_kbps: int
    peak_kbps: int
    traffic_class: int
    conform_action: str
    exceed_action: str
    violate_action: str


class InputPolicy(TypedDict, total=False):
    """Policy and hierarchical class settings for one ingress interface."""

    policy: str
    accounting: str
    classes: dict[ClassName, QosClass]
    children: dict[ClassName, dict[ClassName, QosClass]]


def _setting(item: QosClass, line: str) -> None:
    key, _, value = line.partition("=")
    value = value.strip()
    match key.strip():
        case "Policer committed rate":
            item["committed_kbps"] = int(value.split()[0])
        case "Policer peak rate":
            item["peak_kbps"] = int(value.split()[0])
        case "New traffic class":
            item["traffic_class"] = int(value)
        case "Policer conform action":
            item["conform_action"] = value
        case "Policer exceed action":
            item["exceed_action"] = value
        case "Policer violate action":
            item["violate_action"] = value


@register(OS.CISCO_IOSXR, r"show qos interface (?P<interface>\S+) input")
class ShowQosInterfaceInputParser(BaseParser[InputPolicy, "InputPolicyWithNulls"]):
    """Read hierarchical ingress classes, markings and policers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> InputPolicy:
        """Read hierarchical ingress classes, markings and policers."""
        result: InputPolicy = {}
        parent = ""
        current: QosClass | None = None
        for line in output.splitlines():
            if label := re.fullmatch(r"Policy Name:\s*(.+)", line.strip()):
                result["policy"] = label[1]
            elif mode := re.fullmatch(r"Accounting Type:\s*(\S+).*", line.strip()):
                result["accounting"] = mode[1]
            elif row := re.fullmatch(r"Level(\d+) Class\s*=\s*(.+)", line.strip()):
                if row[1] == "1":
                    parent = row[2]
                    group = result.setdefault("classes", {})
                elif row[1] == "2" and parent:
                    group = result.setdefault("children", {}).setdefault(parent, {})
                else:
                    raise ValueError("Unexpected QoS hierarchy")
                if row[2] in group:
                    raise ValueError("Duplicate class within one policy level")
                current = {}
                group[row[2]] = current
            elif current is not None:
                _setting(current, line)
        if not result.get("classes"):
            raise ValueError("No input classes")
        return result
