"""Check unreported archive tables and BGP columns using capture variations."""

from pathlib import Path

from muninn import Muninn

_FIXTURES = Path(__file__).parent


def test_archive_table_absent_or_empty(runtime: Muninn) -> None:
    """Distinguish archive settings alone from an empty table."""
    capture = (_FIXTURES / "iosxe/show_archive/002_tftp/input.txt").read_text()
    settings, heading, _ = capture.partition("Archive #  Name")
    assert "entries" not in runtime.parse("iosxe", "show archive", settings)
    assert runtime.parse("iosxe", "show archive", settings + heading)["entries"] == {}


def test_blank_bgp_status_and_missing_origin(runtime: Muninn) -> None:
    """A blank flag column reports no flags, while a missing path gives no origin."""
    capture = (_FIXTURES / "iosxe/show_bgp_all/001_basic/input.txt").read_text()
    text = capture.replace(" *>   10.1.1.0/24", "      10.1.1.0/24").replace(
        "32768 ?", "32768"
    )
    result = runtime.parse("iosxe", "show bgp all", text)
    family = result["address_families"]["VPNv4 Unicast"]
    routes = family["route_distinguishers"]["65535:1"]["routes"]
    path = routes["10.1.1.0/24"]["paths"][0]
    assert path["weight"] == 32768
    assert path["status_codes"] == ""
    assert "origin" not in path
