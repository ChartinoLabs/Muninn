"""Parse IOS XR show cef <prefix>."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cef_prefix import CefPrefixWithNulls


class CefPrefix(TypedDict, total=False):
    """Forwarding disposition and unique path properties for this lookup."""

    disposition: str
    weights: list[int]
    forwarding_classes: list[int]


@register(OS.CISCO_IOSXR, r"show cef (?P<prefix>[\d.]+(?:/\d+)?)")
class ShowCefPrefixParser(BaseParser[CefPrefix, "CefPrefixWithNulls"]):
    """Read the forwarding action and path properties."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefPrefix:
        """Read the forwarding action and path properties."""
        header = re.search(r"(?m)^[\d.]+/\d+, version \d+, (.+)", output)
        if not header:
            raise ValueError("Missing CEF prefix")
        result: CefPrefix = {}
        flags = header[1].split(", ")
        for action in (
            "broadcast",
            "receive",
            "attached",
            "drop",
            "external adjacency",
        ):
            if action in flags:
                result["disposition"] = action
                break
        if "disposition" not in result:
            if re.search(r"(?m)^\s*via .*?, recursive\b", output):
                result["disposition"] = "recursive"
            elif re.search(r"(?m)^\s*via ", output):
                result["disposition"] = "forward"
        paths = re.findall(r"(?m)^\s*via .+?, weight (\d+), class (\d+)", output)
        if paths:
            result["weights"] = sorted({int(w) for w, _ in paths})
            result["forwarding_classes"] = sorted({int(c) for _, c in paths})
        if not result:
            raise ValueError("No CEF disposition or paths")
        return result
