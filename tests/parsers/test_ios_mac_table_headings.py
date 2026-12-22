"""IOS MAC address table variants with per-supervisor headings."""

from pathlib import Path

from muninn.parsers.ios.show_mac_address_table import ShowMacAddressTableParser


def test_indented_vlan_and_secure_entry() -> None:
    """A deeply indented VLAN starts a row even after a secure entry."""
    capture = (
        Path(__file__).parent
        / "ios/show_mac_address-table/008_extended_multi_supervisor/input.txt"
    )
    output = capture.read_text().replace("R     51", "S     51", 1)
    output = output.replace(" 65 701f.5385.b307", "  5 701f.5385.b307", 1)
    output = output.replace("active supervisor: Earl [1]:", "active supervisor::")
    result = ShowMacAddressTableParser.parse(output)
    table = result["tables"]["active supervisor"]["mac_table"]
    secure = table["51"]["006c.bc1c.a865"]
    assert secure["secure"] is True
    assert secure["ports"] == ["Router"]
    assert table["5"]["701f.5385.b307"]["ports"] == ["TenGigabitEthernet1/4"]
