"""Parser for 'show install active' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import check_new, placeholder
from muninn.parsers.cisco_iosxr._igp_lines import Lines
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_install_active import (
        ShowInstallActiveResultWithNulls,
    )


class NodeInfo(TypedDict):
    """Schema for a single node's install information."""

    node_type: str
    sdr: NotRequired[str]
    boot_device: NotRequired[str]
    boot_image: NotRequired[str]
    boot_partition: NotRequired[str]
    active_packages: NotRequired[list[str]]


class ShowInstallActiveResult(TypedDict):
    """Schema for 'show install active' parsed output on IOS-XR.

    Top-level keys:
        label: The software label (e.g. "7.3.2").
        nodes: Dict keyed by node location (e.g. "0/RP0/CPU0") mapping to
            node details including type, boot partition, and active packages.
    """

    secure_domain_router: NotRequired[str]
    label: NotRequired[str]
    nodes: dict[NodeLocation, NodeInfo]


def read_disk_packages(lines: Lines) -> list[str]:
    """Read the uncounted, filesystem-qualified package list."""
    lines.require("Active Packages:")
    packages: list[str] = []
    while row := lines.take(r"\S+:\S+"):
        if row[0] in packages:
            raise ValueError(f"Duplicate package {row[0]}")
        packages.append(row[0])
    return packages


def _parse_sdr(lines: Lines, sdr: str) -> ShowInstallActiveResult:
    nodes: dict[str, NodeInfo] = {}
    while lines.line:
        node = lines.require(r"Node (\S+) \[([^\]]+)\] \[SDR: (\S+)\]")
        check_new(nodes, node[1], node[0])
        entry = nodes[node[1]] = NodeInfo(node_type=node[2], sdr=node[3])
        if (device := lines.take(r"Boot Device:\s+(\S+)")) and not placeholder(
            device[1]
        ):
            entry["boot_device"] = device[1]
        if (image := lines.take(r"Boot Image:\s+(\S+)")) and not placeholder(image[1]):
            entry["boot_image"] = image[1]
        if lines.line == "Active Packages:":
            entry["active_packages"] = read_disk_packages(lines)
    if not nodes:
        raise ValueError("Missing SDR nodes")
    return {"secure_domain_router": sdr, "nodes": nodes}


@register(OS.CISCO_IOSXR, "show install active")
class ShowInstallActiveParser(
    BaseParser[ShowInstallActiveResult, "ShowInstallActiveResultWithNulls"]
):
    """Parser for 'show install active' command on Cisco IOS-XR.

    Parses the active installed packages per node/location, including
    the software label, boot partition, and package list for each node.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _LABEL = re.compile(r"^Label\s*:\s*(?P<label>\S+)")
    _NODE = re.compile(r"^Node\s+(?P<location>\S+)\s+\[(?P<node_type>[^\]]+)\]")
    _BOOT_PARTITION = re.compile(r"^\s+Boot Partition:\s+(?P<partition>\S+)")
    _ACTIVE_PACKAGES_COUNT = re.compile(r"^\s+Active Packages:\s+(?P<count>\d+)")
    _PACKAGE = re.compile(r"^\s{8}(?P<package>.+\S)")

    @classmethod
    def _parse_node_line(
        cls,
        line: str,
        current_node: str | None,
        nodes: dict[str, NodeInfo],
        in_packages: bool,
    ) -> tuple[str | None, bool]:
        """Parse a line within a node block, updating node state.

        Returns:
            Tuple of (current_node, in_packages) after processing the line.
        """
        if match := cls._BOOT_PARTITION.match(line):
            if current_node is not None:
                nodes[current_node]["boot_partition"] = match.group("partition")
            return current_node, in_packages

        if count := cls._ACTIVE_PACKAGES_COUNT.match(line):
            if current_node is not None and int(count["count"]) == 0:
                nodes[current_node].setdefault("active_packages", [])
            return current_node, True

        if in_packages and current_node is not None:
            if match := cls._PACKAGE.match(line):
                nodes[current_node].setdefault("active_packages", []).append(
                    match.group("package")
                )

        return current_node, in_packages

    @classmethod
    def parse(cls, output: str) -> ShowInstallActiveResult:
        """Parse 'show install active' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed install information with nodes and their active packages.

        Raises:
            ValueError: If no node information can be parsed.
        """
        label: str | None = None
        nodes: dict[str, NodeInfo] = {}
        current_node: str | None = None
        in_packages = False

        for line in output.splitlines():
            if not line.strip():
                in_packages = False
                continue

            if match := cls._LABEL.match(line):
                label = match.group("label")
                continue

            if match := cls._NODE.match(line):
                current_node = match.group("location")
                nodes[current_node] = NodeInfo(
                    node_type=match.group("node_type"),
                )
                in_packages = False
                continue

            current_node, in_packages = cls._parse_node_line(
                line, current_node, nodes, in_packages
            )

        if not nodes:
            lines = Lines(output)
            if sdr := lines.take(r"Secure Domain Router:\s+(\S+)"):
                return _parse_sdr(lines, sdr[1])
            msg = "No node information found in output"
            raise ValueError(msg)

        result = ShowInstallActiveResult(nodes=nodes)
        if label is not None:
            result["label"] = label
        return result
