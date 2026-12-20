"""Check IOS collection keys against captured table rows."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError
from muninn.parsers.ios.show_crypto_session_detail import ShowCryptoSessionDetailParser
from muninn.parsers.ios.show_ip_ospf_database import ShowIpOspfDatabaseParser
from muninn.parsers.ios.show_version import ShowVersionParser
from muninn.parsers.iosxe.show_ip_ospf_database_opaque_area import (
    ShowIpOspfDatabaseOpaqueAreaParser,
)
from muninn.parsers.iosxe.show_ip_ospf_database_opaque_link import (
    ShowIpOspfDatabaseOpaqueLinkParser,
)
from muninn.parsers.iosxe.show_ip_ospf_database_summary import (
    ShowIpOspfDatabaseSummaryParser,
)

_FIXTURES = Path(__file__).parent


def test_repeated_observations_keep_capture_order(runtime: Muninn) -> None:
    """A repeated PID 0 category must not move ahead of intervening rows."""
    fixture = _FIXTURES / "ios/show_processes_memory/001_basic"
    lines = (fixture / "input.txt").read_text().splitlines()
    init = next(i for i, line in enumerate(lines) if line.endswith("*Init*"))
    lines.insert(init + 2, lines[init])
    result = runtime.parse("ios", "show processes memory", "\n".join(lines))
    expected = json.loads((fixture / "expected.json").read_text())["processes"]
    rows = expected["0"].copy()
    rows.insert(2, rows[0])
    assert result["processes"]["0"] == rows
    assert result["processes"]["1"] == expected["1"]


def test_repeated_source_rows(runtime: Muninn) -> None:
    """Keep repeated source interfaces in printed order."""
    fixture = _FIXTURES / "ios/show_logging/004_multiple_source_interfaces_with_vrfs"
    lines = (fixture / "input.txt").read_text().splitlines()
    start = next(
        i for i, line in enumerate(lines) if "Logging Source-Interface" in line
    )
    stop = next(i for i, line in enumerate(lines) if "Log Buffer (" in line)
    lines[stop:stop] = lines[start + 1 : stop]
    result = runtime.parse("ios", "show logging", "\n".join(lines))
    expected = json.loads((fixture / "expected.json").read_text())
    assert result["source_interfaces"] == expected["source_interfaces"] * 2


def test_summary_area_matches_full_database(runtime: Muninn) -> None:
    """The summary parser and the full database use the same printed area ID."""
    fixture = _FIXTURES / "ios/show_ip_ospf_database/001_basic"
    lines = (fixture / "input.txt").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if "Summary Net Link States" in line)
    stop = next(i for i, line in enumerate(lines) if "Summary ASB Link States" in line)
    header = next(line for line in lines if "OSPF Router with ID" in line)
    table = [line for line in lines[start:stop] if line]
    title, columns, first, second = table
    summary = "\n".join([header, title, columns, first, title, columns, first, second])
    result = runtime.parse("iosxe", "show ip ospf database summary", summary)
    database = json.loads((fixture / "expected.json").read_text())
    sections = database["processes"]["1"]["sections"]
    assert result["processes"]["1"]["sections"] == sections["Summary Net"]["areas"]
    for command in ("show ip ospf database", "show ip ospf database opaque-area"):
        result = runtime.parse("iosxe", command, summary)
        assert result["processes"]["1"]["sections"] == {
            "Summary Net": sections["Summary Net"]
        }

    # The same ID and router occur in the ASB table with a different checksum.
    conflict = next(line for line in lines[stop:] if line.startswith(second.split()[0]))
    for parser in (
        ShowIpOspfDatabaseParser,
        ShowIpOspfDatabaseSummaryParser,
        ShowIpOspfDatabaseOpaqueAreaParser,
    ):
        with pytest.raises(ParseError, match="Conflicting LSA"):
            parser.parse("\n".join([summary, title, columns, conflict]))


@pytest.mark.parametrize("spi", ["0xD4C3B2A1", "0xA1B2C3D4"])
def test_duplicate_esp_spi(spi: str) -> None:
    """Report the repeated SPI in either direction."""
    raw = (_FIXTURES / "ios/show_crypto_session_detail/001_basic/input.txt").read_text()
    row = next(
        line for line in raw.splitlines() if line.strip().startswith(f"spi: {spi}")
    )
    with pytest.raises(ParseError, match=spi):
        ShowCryptoSessionDetailParser.parse(raw.replace(row, f"{row}\n{row}"))


def test_repeated_switch_number() -> None:
    """Allow identical rows and reject conflicting members with the same number."""
    root = _FIXTURES / "iosxe/show_version"
    raw = (root / "001_c3850_stack/input.txt").read_text()
    other = (root / "003_c9300_switch/input.txt").read_text()
    row = next(line for line in raw.splitlines() if line.startswith("*    1 "))
    conflict = next(line for line in other.splitlines() if line.startswith("*    1 "))
    repeated = ShowVersionParser.parse(raw.replace(row, f"{row}\n{row}"))
    assert repeated == ShowVersionParser.parse(raw)
    with pytest.raises(ParseError, match="switch 1"):
        ShowVersionParser.parse(raw.replace(row, f"{row}\n{conflict}"))


def test_opaque_link_repeated_area() -> None:
    """Revisit an area and distinguish advertisers of the same link ID."""
    fixture = _FIXTURES / "ios/show_ip_ospf_database/001_basic/input.txt"
    lines = [line for line in fixture.read_text().splitlines() if line.strip()]
    start = next(i for i, line in enumerate(lines) if "Net Link States" in line)
    title, columns, first, second = lines[start : start + 4]
    # Adapt the captured table in memory for the type 9 header and a shared ID.
    title = title.replace("Net Link States", "Type-9 Opaque Link as Link States")
    link, router = first.split()[:2]
    other_link, other_router = second.split()[:2]
    shared = second.replace(other_link, link)
    raw = "\n".join([lines[0], title, columns, first, title, columns, shared, second])
    result = ShowIpOspfDatabaseOpaqueLinkParser.parse(raw)
    lsas = result["processes"]["1"]["areas"]["0"]["lsas"]
    assert list(lsas) == [link, other_link]
    assert list(lsas[link]) == [router, other_router]
    assert lsas[link][router]["checksum"] == first.split()[-1]
    assert lsas[link][other_router]["checksum"] == second.split()[-1]
    conflict = shared.replace(other_router, router)
    with pytest.raises(ParseError, match="Conflicting LSA"):
        ShowIpOspfDatabaseOpaqueLinkParser.parse(
            f"{raw}\n{title}\n{columns}\n{conflict}"
        )


def test_multiple_esp_sas_per_direction() -> None:
    """An SPI in the other direction can also occur in a continued ESP table."""
    fixture = _FIXTURES / "ios/show_crypto_session_detail/001_basic/input.txt"
    raw = fixture.read_text()
    outbound = raw.index("    outbound esp sas:")
    end = raw.index("    inbound ah sas:")
    extra = raw[outbound:end].replace("outbound esp sas:", "inbound esp sas:")
    result = ShowCryptoSessionDetailParser.parse(
        raw[:outbound] + extra + raw[outbound:]
    )
    flow = next(iter(result["sessions"]["10.1.1.1"]["ipsec_flow"].values()))
    assert list(flow["inbound_esp_sas"]) == ["0xD4C3B2A1", "0xA1B2C3D4"]
    assert (
        flow["inbound_esp_sas"]["0xA1B2C3D4"] == flow["outbound_esp_sas"]["0xA1B2C3D4"]
    )
