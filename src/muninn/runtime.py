"""Runtime object that owns configuration, registry, and parser execution."""

from __future__ import annotations

import importlib
import logging
import pkgutil
import re
import sys
import threading
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol, cast

from muninn.config import Configuration, ExecutionMode
from muninn.exceptions import EmptyOutputError, ParseError, ParserNotFoundError
from muninn.os import OS, OperatingSystem, resolve_os
from muninn.parser import BaseParser
from muninn.registry import ParserCandidate, ParserSource, RuntimeRegistry

logger = logging.getLogger(__name__)

# Whole replies that mean there is nothing to report, usually because a feature is
# not configured. IOS-XR prints a timestamp before every reply, even an empty one.
_NOTHING_TO_REPORT = {
    OS.CISCO_IOSXE: re.compile(
        r"Protocol\s+Address\s+Age \(min\)\s+Hardware Addr\s+Type\s+Interface"
        r"|(?:(?:Tag \S+:\s+)?System Id\s+Type\s+Interface\s+IP Address\s+"
        r"State\s+Holdtime\s+Circuit Id\s*)+"
        r"|(?:(?:Tag \S+:\s+)?IS-IS Level-[12] Link State Database:\s+"
        r"LSPID\s+LSP Seq Num\s+LSP Checksum\s+LSP Holdtime/Rcvd\s+ATT/P/OL\s*)+"
        r"|(?:For address family: [\w-]+(?: [\w-]+)*\s*)+"
        r"|STATIC routemaps\s+DYNAMIC routemaps"
        r"(?:\s+Current active dynamic routemaps\s*=\s*0)?"
    ),
    OS.CISCO_IOSXR: re.compile(
        r"(?:\w{3} \w{3} +\d+ [\d:.]+ \S+(?:\s+|$))?"
        r"(?:No IS-IS instances found"
        r"|% (?:BGP(?: instance '[^'\n]+')?|BPM) (?:is )?not (?:active|running)"
        r"|Neighbor\s+Spk\s+AS\s+Description\s+Up/Down\s+NBRState"
        r"|(?:Number of BGP instances: 0\s+)?ID\s+Placed-Grp\s+Name\s+AS\s+VRFs"
        r"\s+Address Families\s+-+"
        r"|(?:VRF: \S+\s+-+\s*)+"
        r"|BGP Process Information:"
        r"|% BGP(?: instance '[^'\n]+'| is)? not (?:running|active)\.?"
        r"|(?:(?:BGP |VRF ID:|Non-stop routing |Table ID:|Status codes:|"
        r" +i - internal|Origin codes:)[^\n]*\n+)*[ \t]*Network\s+Next Hop\s+"
        r"(?:Rcvd Label\s+Local Label|Metric\s+LocPrf\s+Weight\s+Path)"
        r"(?:\s+Route Distinguisher(?: Version)?:[^\n]*)*"
        r"(?:\s+Processed 0 prefixes, 0 paths)?"
        r"|(?:(?:BGP |VRF ID:|Non-stop routing |Table ID:)[^\n]*\n+)*"
        r"(?:Process\s+RcvTblVer\s+bRIB/RIB\s+LabelVer\s+ImportVer\s+"
        r"SendTblVer\s+StandbyVer|Neighbor\s+Spk\s+AS\s+MsgRcvd\s+MsgSent\s+TblVer\s+InQ\s+OutQ"
        r"\s+Up/Down\s+St/PfxRcd)"
        r"|% None of the requested address families are configured"
        r" for instance '[^'\n]+'\(\d+\)"
        r"|Legend: pp = Partially Programmed\."
        r"|(?i:(?:%\s*)?(?:RSVP|MPLS[- ]TE|MPLS Traffic Engineering)"
        r"(?: process)? (?:is )?not (?:active|running|enabled|configured)\.?)"
        r"|(?:Global Neighbor:\s+\S+\s+)?Interface Neighbor\s+Interface(?:\s+-+\s+-+)?"
        r"|Type\s+Destination Add\s+DPort\s+Proto/ExtTunID\s+PSBs\s+RSBs\s+Reqs"
        r"(?:(?:\s+-+){7})?"
        r"|(?:\*: RDM: Default I/F B/W %[^\n]*\s+)?Interface\s+MaxBW \(bps\)"
        r"\s+MaxFlow \(bps\)\s+Allocated \(bps\)\s+MaxSub \(bps\)(?:(?:\s+-+){5})?"
        r"|Tunnel\s+LSP\s+Destination\s+Source\s+Tun\s+FRR\s+LSP\s+Path"
        r"\s+Name\s+ID\s+Address\s+Address\s+State\s+State\s+Role\s+Prot"
        r"(?:(?:\s+-+){8})?"
        r"|TUNNEL NAME\s+DESTINATION\s+STATUS\s+STATE"
        r"|(?:TUNNEL NAME\s+DESTINATION\s+STATUS\s+STATE\s+)?"
        r"Displayed 0 \(of 0\) heads, 0 \(of 0\) midpoints, 0 \(of 0\) tails"
        r"(?:\s+Displayed 0 up, 0 down, 0 recovering, 0 recovered heads)?"
        r"|(?:% )?(?i:(?:L2VPN|L2FIB|EVPN)(?: process| forwarding)?"
        r"(?: is)? not (?:active|running)\.?)"
        r"|Segment 1\s+Segment 2\s+State(?:\s+-+(?:\s+-+){2})?"
        r"|VPN-ID\s+Encap\s+Bridge Domain\s+Type(?:\s+-+(?:\s+-+){3})?"
        r"|L2FIB Platform Capabilities:"
        r"|Messages exchanged with L2FIB Collaborators:\s+-+\s+"
        r"Message\s+Count\s+Info1\s+Info2\s+Time\s+=+(?:\s+=+){4}"
        r"|(?:Legend: pp = Partially Programmed\.\s+)?"
        r"Bridge Group:Bridge-Domain Name\s+ID\s+State\s+Num ACs/up\s+"
        r"Num PWs/up\s+Num PBBs/up\s+Num VNIs/up\s+-+(?:\s+-+){6}"
        r"|(?:Legend: ST = State,[^\n]+\s+SB = Standby,[^\n]+"
        r"\s+LU = Local Up,[^\n]+\s+)?"
        r"XConnect\s+Segment 1\s+Segment 2\s+Group\s+Name\s+ST\s+"
        r"Description\s+ST\s+Description\s+ST\s+-+(?:\s+-+){2}"
        r"|VPN-ID\s+Encap\s+MAC address\s+IP address\s+Nexthop\s+Label\s+SID"
        r"\s+-+(?:\s+-+){6}"
        r"|(?:%\s*)?(?:CDP|SSH [Ss]erver|IS-IS)(?: is)? not "
        r"(?:active|running|enabled)\.?"
        r"|(?:Requested neighbor name '\S+' not found in "
        r"hostname table of IS-IS \S+\s*)+"
        r"|Global CDP information:|[-\s]*SSH Server Parameters[-\s]*"
        r"|Statistics for interface [^\n]+(?:\s+(?:Ingress|Egress):)*"
        r"|(?:Capability Codes:[^\n]+\s+[^\n]+\s+)?Device ID\s+Local Intrfce\s+"
        r"Holdtme\s+Capability\s+Platform\s+Port ID"
        r"|Name\s+\| IG\s+\| State[^\n]+\s+\|[^\n]+\s+[-|]+"
        r"|(?:IS-IS \S+ Level-[12] adjacencies:\s+System Id\s+Interface\s+SNPA\s+"
        r"State\s+Hold\s+Changed\s+NSF\s+IPv4\s+IPv6\s+BFD\s+BFD"
        r"(?:\s+Total adjacency count: 0)?\s*)+"
        r"|(?:IS-IS \S+\s+(?:IPv[46] Unicast\s+)?IS Label Table\s+"
        r"Label\s+Prefix\s+(?:Algorithm\s+)?Interface\s+[- ]+\s*)+"
        r"|(?:IS-IS \S+ IS Topology Summary [^\n]+\s+L[12][^\n]*\s+Reach[^\n]+"
        r"\s+In Top[^\n]*\s+[- ]+\s*)+"
        r"|(?:IS-IS \S+ \(Level-[12]\) Link State Database\s+LSPID\s+LSP Seq Num"
        r"\s+LSP Checksum\s+LSP Holdtime/Rcvd\s+ATT/P/OL"
        r"(?:\s+Total Level-[12] LSP count: 0\s+Local Level-[12] LSP count: 0)?\s*)+"
        r"|(?:VRF: \S+\s+% No matching routes found\s*)+"
        r"|% No matching routes found"
        r"|(?i:(?:%\s*)?(?:MPLS )?"
        r"(?:(?:LDP|CEF|MPLS|BGP)(?: process)?(?: is)? )?not (?:running|active)\.?)"
        r"|(?:Local\s+Outgoing\s+Prefix|Tunnel\s+Outgoing)\s+"
        r"Outgoing\s+Next Hop\s+Bytes"
        r"\s+(?:Label\s+Label\s+or ID|Name\s+Label)\s+"
        r"Interface\s+Switched(?:\s+-+){5,6}"
        r"|(?:(?:VRF: \S+\s+_+\s*)?Prefix\s+Next Hop\s+Interface(?:\s+-+){3}\s*)+"
        r"|(?:VRF: \S+\s+_+\s*)+"
        r"|Interface\s+VRF Name\s+Config\s+Enabled\s+"
        r"IGP-Auto-Cfg\s+TE-Mesh-Grp cfg(?:\s+-+){6}"
        r"|Peer\s+GR\s+NSR\s+Up Time\s+Discovery\s+Addresses\s+Labels"
        r"(?:\s+ipv4\s+ipv6){3}(?:\s+-+){7}"
        r"|LDP Parameters:|AFIs\s*:"
        r"|Route Source\s+Routes\s+Backup\s+Deleted\s+Memory\(bytes\))?"
    ),
}


def _source_order_for_mode(mode: ExecutionMode) -> tuple[ParserSource, ...]:
    if mode is ExecutionMode.CENTRALIZED_FIRST_FALLBACK:
        return ("built_in", "local")
    if mode is ExecutionMode.LOCAL_FIRST_FALLBACK:
        return ("local", "built_in")
    return ("local",)


def _is_invalid_result(result: object) -> bool:
    return result is None or result == {}


def _register_module_parsers(
    registry: RuntimeRegistry,
    module: ModuleType,
    source: ParserSource,
) -> None:
    for value in vars(module).values():
        if not isinstance(value, type):
            continue
        if BaseParser not in value.__bases__:
            continue
        if not hasattr(value, "_muninn_registrations"):
            continue
        for registration in value._muninn_registrations:
            registry.register_parser(
                registration.os,
                registration.command,
                value,
                source=source,
                doc_template=registration.doc_template,
            )


# The built-in parsers are identical for every runtime, so they are registered
# once per process and shared read-only as the base of each runtime's registry.
# Building them into a private copy per runtime cost about 0.4 MB and 70 ms
# each, which adds up when hundreds of runtimes exist in one process.
_builtin_registry: tuple[RuntimeRegistry, tuple[str, ...]] | None = None
_builtin_registry_lock = threading.Lock()


def _shared_builtin_registry() -> tuple[RuntimeRegistry, tuple[str, ...]]:
    """Return the process-wide built-in registry, building it on first use.

    The lock makes concurrent first calls build the registry exactly once.
    It is built into a local variable and published with one assignment, so
    a caller never sees a partially populated registry. Once built, callers
    take the unlocked fast path. A failed build publishes nothing, and the
    next call retries it.
    """
    global _builtin_registry  # noqa: PLW0603
    shared = _builtin_registry
    if shared is not None:
        return shared

    with _builtin_registry_lock:
        if _builtin_registry is None:
            import muninn.parsers

            registry = RuntimeRegistry()
            imported_modules: list[str] = []
            for module_info in pkgutil.walk_packages(
                muninn.parsers.__path__, prefix=muninn.parsers.__name__ + "."
            ):
                module = importlib.import_module(module_info.name)
                _register_module_parsers(registry, module, source="built_in")
                imported_modules.append(module_info.name)
            _builtin_registry = (registry, tuple(imported_modules))
        return _builtin_registry


class MuninnRuntime:
    """Runtime with its own configuration and parser registry.

    Built-in parsers live in a process-wide registry that every runtime reads
    but none writes, so parsers one runtime registers never reach another.
    """

    def __init__(
        self,
        configuration: Configuration | None = None,
        autoload_builtins: bool = True,
    ) -> None:
        """Create a runtime with its own configuration and registry."""
        self.configuration = configuration or Configuration()
        self.registry = RuntimeRegistry()
        self._autoload_builtins = autoload_builtins
        self._builtins_loaded = False

    def load_builtin_parsers(self) -> list[str]:
        """Make the built-in parsers available to this runtime.

        The first call in a process imports and registers them; later calls,
        from this or any other runtime, reuse that registry.
        """
        builtin_registry, imported_modules = _shared_builtin_registry()
        self.registry.set_base(builtin_registry)
        self._builtins_loaded = True
        return list(imported_modules)

    def load_local_parsers(
        self,
        paths: list[str | Path] | tuple[str | Path, ...] | None = None,
    ) -> list[str]:
        """Load and register local parser modules into this runtime."""
        overlay_paths = (
            self.configuration.get_parser_paths() if paths is None else paths
        )
        imported_modules: list[str] = []

        for path in overlay_paths:
            resolved_path = Path(path).expanduser().resolve()
            if not resolved_path.exists() or not resolved_path.is_dir():
                msg = (
                    f"Parser path does not exist or is not a directory: {resolved_path}"
                )
                raise ValueError(msg)

            path_str = str(resolved_path)
            if path_str not in sys.path:
                sys.path.insert(0, path_str)

            for module_info in pkgutil.walk_packages([path_str]):
                module = importlib.import_module(module_info.name)
                _register_module_parsers(self.registry, module, source="local")
                imported_modules.append(module_info.name)

        return imported_modules

    def _prepare_parse_candidates(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
    ) -> tuple[
        ExecutionMode, list[tuple[ParserSource, str]], list[ParserCandidate], bool
    ]:
        if self._autoload_builtins and not self._builtins_loaded:
            self.load_builtin_parsers()

        self.configuration.reload()
        execution_mode = self.configuration.get_execution_mode()
        source_order = _source_order_for_mode(execution_mode)
        candidates = self.registry.get_parser_candidates(
            os, command, source_order=source_order
        )
        candidate_order = [
            (candidate.source, candidate.parser_cls.__name__)
            for candidate in candidates
        ]
        fallback_on_invalid_result = self.configuration.get_fallback_on_invalid_result()
        return (
            execution_mode,
            candidate_order,
            candidates,
            fallback_on_invalid_result,
        )

    def _log_candidate_order(
        self,
        resolved_os: OS,
        command: str,
        execution_mode: ExecutionMode,
        candidate_order: list[tuple[ParserSource, str]],
    ) -> None:
        logger.debug(
            "Parser candidate order for os=%s command=%r mode=%s: %s",
            resolved_os.value.name,
            command,
            execution_mode.value,
            [f"{source}:{name}" for source, name in candidate_order],
        )

    def _try_candidate(
        self,
        candidate: ParserCandidate,
        resolved_os: OS,
        command: str,
        output: str,
        fallback_on_invalid_result: bool,
    ) -> tuple[dict[str, Any] | None, str | None]:
        parser_cls = candidate.parser_cls
        source = candidate.source
        logger.debug(
            "Attempting parser %s source=%s for os=%s command=%r",
            parser_cls.__name__,
            source,
            resolved_os.value.name,
            command,
        )

        try:
            result = parser_cls.parse(output)
        except Exception as exc:
            reason = f"exception:{type(exc).__name__}"
            logger.debug(
                "Fallback triggered for parser %s source=%s reason=%s",
                parser_cls.__name__,
                source,
                reason,
                exc_info=True,
            )
            detail = str(exc)
            outcome = f"raised {type(exc).__name__}"
            return None, f"{outcome}: {detail}" if detail else outcome

        if result is None and not fallback_on_invalid_result:
            logger.debug(
                "Parser %s source=%s returned None; trying next candidate",
                parser_cls.__name__,
                source,
            )
            return None, "returned None"

        if fallback_on_invalid_result and _is_invalid_result(result):
            reason = "invalid_result"
            logger.debug(
                "Fallback triggered for parser %s source=%s reason=%s",
                parser_cls.__name__,
                source,
                reason,
            )
            return None, f"returned an invalid result ({result!r})"

        logger.debug(
            "Parser selected %s source=%s for os=%s command=%r",
            parser_cls.__name__,
            source,
            resolved_os.value.name,
            command,
        )
        return cast(dict[str, Any], result), None

    def parse(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        """Parse CLI output into structured data with policy-based fallback."""
        resolved_os = resolve_os(os)
        nothing = _NOTHING_TO_REPORT.get(resolved_os)
        text = output.strip()
        # Other BGP commands can have an explicit inactive result schema.
        inactive_bgp = (
            resolved_os is OS.CISCO_IOSXE
            and text == "% BGP not active"
            and " ".join(command.lower().split())
            in {
                "show ip bgp",
                "show bgp all",
                "show ip bgp all",
                "show bgp all detail",
                "show ip bgp all detail",
            }
        )
        if not text or inactive_bgp or (nothing and nothing.fullmatch(text)):
            raise EmptyOutputError(resolved_os.value.name, command)

        execution_mode, candidate_order, candidates, fallback_on_invalid_result = (
            self._prepare_parse_candidates(os, command)
        )

        if not candidates:
            raise ParserNotFoundError(resolved_os.value.name, command)

        self._log_candidate_order(resolved_os, command, execution_mode, candidate_order)

        attempts: list[str] = []

        for candidate in candidates:
            result, failure_reason = self._try_candidate(
                candidate,
                resolved_os,
                command,
                output,
                fallback_on_invalid_result,
            )
            if failure_reason is None and result is not None:
                return result
            label = f"{candidate.source}:{candidate.parser_cls.__name__}"
            attempts.append(f"{label} -> {failure_reason or 'no result'}")

        raise ParseError(
            resolved_os.value.name,
            command,
            "no parser candidates produced a valid result. "
            f"Attempted {len(attempts)} candidate(s) in order: " + "; ".join(attempts),
        )


class ParseCallable(Protocol):
    """Callable protocol preserving parse parameter names for type checkers."""

    def __call__(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        """Parse CLI output using positional or keyword arguments."""


class _ParseDispatcher:
    """Descriptor enabling `Muninn.parse(...)` and `mn.parse(...)` usage."""

    def __get__(
        self,
        instance: Muninn | None,
        owner: type[Muninn],
    ) -> ParseCallable:
        if instance is None:

            def parse_via_class(
                os: str | OS | type[OperatingSystem],
                command: str,
                output: str,
            ) -> dict[str, Any]:
                return owner()._parse(os, command, output)

            return parse_via_class

        return instance._parse


class Muninn(MuninnRuntime):
    """User-facing parser engine for local and built-in parsers."""

    parse = _ParseDispatcher()

    def _parse(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        output: str,
    ) -> dict[str, Any]:
        return super().parse(os, command, output)
