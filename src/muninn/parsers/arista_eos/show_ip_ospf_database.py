"""Parser for 'show ip ospf database' command on Arista EOS."""

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_ip_ospf_database import (
        ShowIpOspfDatabaseResultWithNulls,
    )

LsaType = Annotated[
    str, SchemaDoc("LSA type from the section heading, such as `Summary Net`.")
]
LinkStateId = Annotated[str, SchemaDoc("Link state ID from the Link ID column.")]


class LSAEntry(TypedDict):
    """Schema for a single LSA entry.

    The advertising router is not stored on the entry itself because it
    is already used as the innermost dict key.
    """

    age: str
    sequence: str
    checksum: str
    link_count: NotRequired[int]
    tag: NotRequired[int]


LsaTable = dict[LsaType, dict[LinkStateId, dict[AdvertisingRouter, LSAEntry]]]


class ShowIpOspfDatabaseResult(TypedDict):
    """Schema for 'show ip ospf database' parsed output on Arista EOS.

    Structure: top-level metadata plus areas dict keyed by area ID,
    then by LSA type, then by link-state ID, then by advertising router.
    Type-5 external LSAs are stored under a separate top-level key
    since they are not associated with an area.
    """

    router_id: str
    process_id: int
    vrf: NotRequired[str]
    areas: NotRequired[dict[AreaId, LsaTable]]
    external_lsas: NotRequired[LsaTable]


@dataclass
class _ParseState:
    """Mutable state accumulated while walking OSPF database output."""

    router_id: str | None = None
    process_id: int | None = None
    vrf: str | None = None
    areas: dict[str, LsaTable] = field(default_factory=dict)
    external_lsas: LsaTable = field(default_factory=dict)
    current_area: str | None = None
    current_lsa_type: str | None = None


@register(OS.ARISTA_EOS, "show ip ospf database")
class ShowIpOspfDatabaseParser(
    BaseParser[ShowIpOspfDatabaseResult, "ShowIpOspfDatabaseResultWithNulls"]
):
    """Parser for 'show ip ospf database' command on Arista EOS.

    Parses OSPF LSDB summary into a nested dict structure keyed by
    area, LSA type, link-state ID, and advertising router.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    _HEADER = re.compile(
        rf"OSPF Router with ID\((?P<router_id>{IPV4_ADDRESS})\)"
        r"\s+\(Process ID (?P<process_id>\d+)\)"
        r"(?:\s+\(VRF (?P<vrf>\S+)\))?"
    )
    _AREA_LSA_TYPE = re.compile(
        r"^\s*(?P<lsa_type>Router|Net|Summary Net|Summary ASB|Type-7 AS External)"
        r" Link States\s+\(Area (?P<area>\S+)\)"
    )
    _EXTERNAL_LSA_TYPE = re.compile(
        r"^\s*(?P<lsa_type>Type-5 AS External) Link States\s*$"
    )
    _LSA_ENTRY = re.compile(
        rf"^(?P<link_id>{IPV4_ADDRESS})\s+"
        rf"(?P<adv_router>{IPV4_ADDRESS})\s+"
        r"(?P<age>\S+)\s+"
        r"(?P<seq>0x\S+)\s+"
        r"(?P<checksum>0x\S+)"
        r"(?:\s+(?P<extra>\S+))?\s*$"
    )

    @classmethod
    def _build_lsa_entry(
        cls,
        match: re.Match[str],
        lsa_type: str,
    ) -> LSAEntry:
        """Build an LSAEntry dict from a regex match."""
        entry = LSAEntry(
            age=match.group("age"),
            sequence=match.group("seq"),
            checksum=match.group("checksum"),
        )
        extra = match.group("extra")
        if lsa_type == "Router" and extra is not None:
            entry["link_count"] = int(extra)
        elif lsa_type == "Type-5 AS External" and extra is not None:
            entry["tag"] = int(extra)
        return entry

    @classmethod
    def _handle_section_header(cls, line: str, state: _ParseState) -> bool:
        """Detect and apply LSA section headers. Return True if matched."""
        area_match = cls._AREA_LSA_TYPE.search(line)
        if area_match:
            state.current_area = area_match.group("area")
            state.current_lsa_type = area_match.group("lsa_type")
            state.areas.setdefault(state.current_area, {}).setdefault(
                state.current_lsa_type, {}
            )
            return True

        ext_match = cls._EXTERNAL_LSA_TYPE.search(line)
        if ext_match:
            state.current_lsa_type = ext_match.group("lsa_type")
            state.current_area = None
            return True

        return False

    @classmethod
    def _process_line(cls, line: str, state: _ParseState) -> None:
        """Process a single non-header line, updating state in place."""
        stripped = line.strip()
        if not stripped or stripped.startswith("Link ID"):
            return

        if cls._handle_section_header(line, state):
            return

        if state.current_lsa_type is None:
            return

        entry_match = cls._LSA_ENTRY.match(stripped)
        if entry_match:
            entry = cls._build_lsa_entry(entry_match, state.current_lsa_type)
            table = (
                state.external_lsas
                if state.current_area is None
                else state.areas[state.current_area]
            )
            bucket = table.setdefault(state.current_lsa_type, {})
            routers = bucket.setdefault(entry_match.group("link_id"), {})
            routers[entry_match.group("adv_router")] = entry

    @classmethod
    def _build_result(cls, state: _ParseState) -> ShowIpOspfDatabaseResult:
        """Validate state and build the final result dict."""
        if state.router_id is None or state.process_id is None:
            msg = "OSPF header not found in output"
            raise ValueError(msg)

        result = ShowIpOspfDatabaseResult(
            router_id=state.router_id,
            process_id=state.process_id,
        )
        if state.areas:
            result["areas"] = state.areas
        if state.vrf is not None:
            result["vrf"] = state.vrf
        if state.external_lsas:
            result["external_lsas"] = state.external_lsas
        return result

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfDatabaseResult:
        """Parse 'show ip ospf database' output on Arista EOS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed OSPF database information.

        Raises:
            ValueError: If the OSPF header cannot be found.
        """
        state = _ParseState()

        for line in output.splitlines():
            if state.router_id is None:
                header_match = cls._HEADER.search(line)
                if header_match:
                    state.router_id = header_match.group("router_id")
                    state.process_id = int(header_match.group("process_id"))
                    state.vrf = header_match.group("vrf")
                continue

            cls._process_line(line, state)

        return cls._build_result(state)
