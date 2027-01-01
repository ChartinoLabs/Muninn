# Changelog

All notable changes to Muninn are documented in this file.

<!-- towncrier release notes start -->

## 0.21.0 - 2027-01-01

### Upgrading from 0.20.0

This release adds about 240 commands and command forms, ten platforms, and many layouts that existing parsers could not read. It also fixes commands that left out rows, such as an SD-WAN BFD session that is down. It changes the results of the commands below. Pin `muninn-parsers<0.21` if your scripts use them and aren't ready.

If you compare against saved results, save them again for the commands below. Do the same for IOS-XE `show dmvpn` on tunnels with both IPv4 and IPv6, which returned no peers before.

The new platforms are Alcatel-Lucent AOS (`alcatel_aos`), Aruba ArubaOS (`aruba_arubaos`), Brocade NetIron (`brocade_netiron`), Check Point Gaia (`checkpoint_gaia`), Cisco AireOS (`cisco_aireos`), Extreme EXOS (`extreme_exos`), HP ProCurve (`hp_procurve`), Huawei SmartAX (`huawei_smartax`), OneAccess OneOS (`oneaccess_oneos`) and Ruckus FastIron (`ruckus_fastiron`).

#### Moved values

| Platform | Command | Change |
|---|---|---|
| IOS, IOS-XE | `show vrrp brief` | `interfaces[name].groups[group].address_families[family]` instead of `interfaces[name].groups[group]` |
| IOS-XE | `show vrrp brief all`, `show vrrp interface <interface> brief` | The same change as `show vrrp brief` |
| IOS-XE | `show sdwan bfd sessions` | `sessions[system_ip][source_color][remote_color][encapsulation]` instead of `sessions[system_ip][source_color][remote_color]` |
| IOS-XE | `show sdwan tunnel statistics table` | `tunnels[system_ip][local_color][remote_color][protocol]` instead of `tunnels[source_ip][dest_ip]` |
| NX-OS | `show hsrp all` | `interfaces[name].address_families[family].groups[group]` instead of `interfaces[name].groups[group]` |
| NX-OS | `show interface transceiver` | New result with the fields of `show interface transceiver details` |
| NX-OS | `show interface transceiver details` | Readings printed under a lane number are in `lanes[lane]` |
| Viptela | `show bfd sessions` | The same change as IOS-XE `show sdwan bfd sessions` |

The VRRP family is `IPv4` when the CLI doesn't print one. SD-WAN tunnel entries now contain `source_ip` and `dest_ip`.

#### Values that are now lists

These are lists even when the CLI prints one value.

| Platform | Command | Fields |
|---|---|---|
| IOS-XR | `show redundancy summary` | `pairs.node`, `pairs.proc_group` |
| NX-OS | `show processes` | `processes[name]` |

#### Fields omitted instead of "none"

These fields are left out when the CLI prints "none" or an empty reason. Scripts that check for `"none"` or `"None"` should check for a missing field instead. Save results that contain them again before comparing.

| Platform | Command | Fields |
|---|---|---|
| IOS, IOS-XE | `show crypto session detail` | `fvrf`, `ivrf` |
| IOS, IOS-XE | `show redundancy` | `last_switchover_reason` |
| IOS, IOS-XE | `show switch detail` | `port1_neighbor`, `port2_neighbor` |
| IOS-XE | `show ip dhcp pool` | `pending_event` |
| IOS-XE | `show netconf-yang sessions` | `global_lock` |
| IOS-XR | `show redundancy details` | Reload reasons |
| NX-OS, ACI | `show interface brief` | `reason` |
| NX-OS | `show interface capabilities` | `port_group_members` |

#### Fields that can now be missing

Read the fields below with `.get()`, or call `parse_with_nulls()` to get `None` for them.

| Platform | Command | Fields |
|---|---|---|
| IOS, IOS-XE | `show vrrp brief` | `priority`, `time`, `owner`, `preempt`, `master_address`, `group_address` |
| IOS-XR | `show bgp nexthops`, `show bgp all all nexthops` | All fields except `colors`, when the CLI prints only colored rows for a next hop |
| IOS-XR | `show eigrp neighbors`, `show eigrp ipv4 neighbors` | `handle`, `hold_seconds`, `srtt_ms`, `rto`, `queue_count`, `sequence` |
| NX-OS | `show interface transceiver details` | `type`, `current` readings |
| NX-OS | `show processes` | `start_cnt` |
| NX-OS, ACI | `show version` | `bios_version` |

### Added Parsers

- Added Cisco ACI `show interface transceiver` and `show interface transceiver details`, and the forms for one interface on ACI and NX-OS.
- Added IOS-XE `show crypto gdoi gm acl` with downloaded and local rules and default bypass rules by interface.
- Added parser support for IOS-XR `show interfaces <interface>` with or without a space after the interface type.
- Added parser support for `cat bsa bsaboot.inf` on OneAccess OneOS.
- Added parser support for `display board serial-number` on Huawei SmartAX.
- Added parser support for `display board` on Huawei SmartAX.
- Added parser support for `display cpu` on Huawei SmartAX.
- Added parser support for `display location <mac> ont` on Huawei SmartAX.
- Added parser support for `display location <mac>` on Huawei SmartAX.
- Added parser support for `display location` on Huawei SmartAX.
- Added parser support for `display mac-address ont <frame> <slot> <port> <ont>` on Huawei SmartAX.
- Added parser support for `display mac-address` on Huawei SmartAX.
- Added parser support for `display mem` on Huawei SmartAX.
- Added parser support for `display ont autofind` on Huawei SmartAX.
- Added parser support for `display ont capability all` on Huawei SmartAX.
- Added parser support for `display ont gemport <port> ontid <ont>` on Huawei SmartAX.
- Added parser support for `display ont info <frame> <slot> <port> <ont>` on Huawei SmartAX.
- Added parser support for `display ont info <frame> <slot> <port>` on Huawei SmartAX.
- Added parser support for `display ont info <frame> <slot>` on Huawei SmartAX.
- Added parser support for `display ont info <frame>` on Huawei SmartAX.
- Added parser support for `display ont info by-sn <sn>` on Huawei SmartAX.
- Added parser support for `display ont info summary ont` on Huawei SmartAX.
- Added parser support for `display ont optical-info <port> all` on Huawei SmartAX.
- Added parser support for `display ont port state <port> <ont> eth-port` on Huawei SmartAX.
- Added parser support for `display ont port vlan <port> <ont> byport eth <port-id>` on Huawei SmartAX.
- Added parser support for `display ont port vlan <port> <ont> byvlan <vlan>` on Huawei SmartAX.
- Added parser support for `display ont snmp-profile <port> all` on Huawei SmartAX.
- Added parser support for `display ont version summary <port>` on Huawei SmartAX.
- Added parser support for `display ont wan-info <frame> <slot> <port> <ont>` on Huawei SmartAX.
- Added parser support for `display ont wlan-info <frame> <slot> <port> <ont>` on Huawei SmartAX.
- Added parser support for `display ont wlan-status <port> <ont>` on Huawei SmartAX.
- Added parser support for `display ont-lineprofile gpon all` on Huawei SmartAX.
- Added parser support for `display ont-srvprofile gpon all` on Huawei SmartAX.
- Added parser support for `display port info` on Huawei SmartAX.
- Added parser support for `display service-port all` on Huawei SmartAX.
- Added parser support for `display sysman service state` on Huawei SmartAX.
- Added parser support for `display sysuptime` on Huawei SmartAX.
- Added parser support for `display temperature` on Huawei SmartAX.
- Added parser support for `display version` on Huawei SmartAX.
- Added parser support for `fw stat` on Check Point Gaia.
- Added parser support for `interface wireless print terse` on MikroTik RouterOS.
- Added parser support for `interface wireless security-profiles print terse` on MikroTik RouterOS.
- Added parser support for `ls` on OneAccess OneOS.
- Added parser support for `ping <address>` with optional interface, count, and size arguments on Cisco AireOS.
- Added parser support for `show 802.11a cleanair config` on Cisco AireOS.
- Added parser support for `show 802.11a` on Cisco AireOS.
- Added parser support for `show advanced 802.11a channel` on Cisco AireOS.
- Added parser support for `show ap bss-table details` on Aruba ArubaOS.
- Added parser support for `show ap config general <ap>` on Cisco AireOS.
- Added parser support for `show ap database long` on Aruba ArubaOS.
- Added parser support for `show ap database` on Aruba ArubaOS.
- Added parser support for `show ap image all` on Cisco AireOS.
- Added parser support for `show ap radio-database` on Aruba ArubaOS.
- Added parser support for `show ap summary` on Cisco AireOS.
- Added parser support for `show arp dynamic all` on Check Point Gaia.
- Added parser support for `show arp` on Aruba ArubaOS.
- Added parser support for `show arp` on HP ProCurve.
- Added parser support for `show arp` on Ruckus FastIron.
- Added parser support for `show asset all` on Check Point Gaia.
- Added parser support for `show band-select` on Cisco AireOS.
- Added parser support for `show boot` on Cisco AireOS.
- Added parser support for `show cdp neighbors detail` on Cisco AireOS.
- Added parser support for `show cdp neighbors detail` on HP ProCurve.
- Added parser support for `show cellular-radio context` on OneAccess OneOS.
- Added parser support for `show cellular-radio equipment` on OneAccess OneOS.
- Added parser support for `show cellular-radio network` on OneAccess OneOS.
- Added parser support for `show chassis` on Alcatel-Lucent AOS.
- Added parser support for `show client detail <mac>` on Cisco AireOS.
- Added parser support for `show controllers vdsl <interface> local` on IOS-XE.
- Added parser support for `show controllers vdsl <interface>` on IOS-XE.
- Added parser support for `show dmvpn detail` on IOS-XE.
- Added parser support for `show dns` on Check Point Gaia.
- Added parser support for `show domainname` on Check Point Gaia.
- Added parser support for `show exclusionlist` on Cisco AireOS.
- Added parser support for `show fdb` on Extreme EXOS.
- Added parser support for `show flexconnect group summary` on Cisco AireOS.
- Added parser support for `show helpers` on OneAccess OneOS.
- Added parser support for `show hostname` on Aruba ArubaOS.
- Added parser support for `show hsrp brief` on NX-OS.
- Added parser support for `show hsrp` on NX-OS.
- Added parser support for `show interface <name>` on Check Point Gaia.
- Added parser support for `show interface detailed <name>` on Cisco AireOS.
- Added parser support for `show interface group summary` on Cisco AireOS.
- Added parser support for `show interface summary` on Cisco AireOS.
- Added parser support for `show interfaces alias` on Alcatel-Lucent AOS.
- Added parser support for `show interfaces all` on Check Point Gaia.
- Added parser support for `show interfaces brief` on Brocade NetIron.
- Added parser support for `show interfaces brief` on HP ProCurve.
- Added parser support for `show interfaces brief` on Ruckus FastIron.
- Added parser support for `show interfaces ethernet` on Alcatel-Lucent AOS.
- Added parser support for `show interfaces port` on Alcatel-Lucent AOS.
- Added parser support for `show interfaces status` on Alcatel-Lucent AOS.
- Added parser support for `show interfaces status` on HP ProCurve.
- Added parser support for `show interfaces` on Brocade NetIron.
- Added parser support for `show interfaces` on HP ProCurve.
- Added parser support for `show interfaces` on OneAccess OneOS.
- Added parser support for `show interfaces` on Ruckus FastIron.
- Added parser support for `show inventory` on Aruba ArubaOS.
- Added parser support for `show inventory` on Cisco AireOS.
- Added parser support for `show ip access-lists` on OneAccess OneOS.
- Added parser support for `show ip as-path-access-list` on OneAccess OneOS.
- Added parser support for `show ip bgp summary` on OneAccess OneOS.
- Added parser support for `show ip interface brief` on Aruba ArubaOS.
- Added parser support for `show ip interface brief` on OneAccess OneOS.
- Added parser support for `show ip interface` on Brocade NetIron.
- Added parser support for `show ip ospf database asbr-summary` on NX-OS.
- Added parser support for `show ip ospf database external` on NX-OS.
- Added parser support for `show ip ospf interface brief` on Brocade NetIron.
- Added parser support for `show ip ospf neighbor` on Brocade NetIron.
- Added parser support for `show ip prefix-list` on OneAccess OneOS.
- Added parser support for `show ip route summary` on Brocade NetIron.
- Added parser support for `show ip route` on Brocade NetIron.
- Added parser support for `show ip route` on HP ProCurve.
- Added parser support for `show ip ssh` on OneAccess OneOS.
- Added parser support for `show ip vrf brief` on OneAccess OneOS.
- Added parser support for `show ip` on HP ProCurve.
- Added parser support for `show iparp` on Extreme EXOS.
- Added parser support for `show ipconfig` on Extreme EXOS.
- Added parser support for `show ipv6 interface brief` on Aruba ArubaOS.
- Added parser support for `show ipv6 prefix-list` on IOS-XE.
- Added parser support for `show ipv6 route` on Check Point Gaia.
- Added parser support for `show isdn active` on OneAccess OneOS.
- Added parser support for `show isdn led-status` on OneAccess OneOS.
- Added parser support for `show isdn status all` on OneAccess OneOS.
- Added parser support for `show lag brief` on Brocade NetIron.
- Added parser support for `show lag brief` on Ruckus FastIron.
- Added parser support for `show linkagg alias` on Alcatel-Lucent AOS.
- Added parser support for `show linkagg port` on Alcatel-Lucent AOS.
- Added parser support for `show lldp info local-device` on HP ProCurve.
- Added parser support for `show lldp info remote-device detail` on HP ProCurve.
- Added parser support for `show lldp info remote-device` on HP ProCurve.
- Added parser support for `show lldp neighbors detail` on Brocade NetIron.
- Added parser support for `show lldp neighbors detail` on Ruckus FastIron.
- Added parser support for `show lldp neighbors` on Extreme EXOS.
- Added parser support for `show lldp neighbors` on Ruckus FastIron.
- Added parser support for `show lldp remote-system` on Alcatel-Lucent AOS.
- Added parser support for `show lom` on Check Point Gaia.
- Added parser support for `show mac-address-table` on Alcatel-Lucent AOS.
- Added parser support for `show mac-address` on HP ProCurve.
- Added parser support for `show mac-address` on Ruckus FastIron.
- Added parser support for `show media ethernet <interface>` on Brocade NetIron.
- Added parser support for `show media validation` on Ruckus FastIron.
- Added parser support for `show memory` on OneAccess OneOS.
- Added parser support for `show metro` on Brocade NetIron.
- Added parser support for `show metro` on Ruckus FastIron.
- Added parser support for `show mobility anchor` on Cisco AireOS.
- Added parser support for `show mobility summary` and `show mobility sum` on Cisco AireOS.
- Added parser support for `show monitor actual` on Brocade NetIron.
- Added parser support for `show monitor` on Ruckus FastIron.
- Added parser support for `show mpls ldp ipv6 bindings` on IOS-XR.
- Added parser support for `show mpls ldp ipv6 discovery detail` on IOS-XR.
- Added parser support for `show mpls lsp name <lsp-name> detail` on Junos.
- Added parser support for `show mpls lsp` on Brocade NetIron.
- Added parser support for `show mpls vll detail` on Brocade NetIron.
- Added parser support for `show mpls vll-local detail` on Brocade NetIron.
- Added parser support for `show ntp servers` on Check Point Gaia.
- Added parser support for `show optic` on Brocade NetIron.
- Added parser support for `show platform software live-protect shield` on IOS-XE.
- Added parser support for `show policy-interface output` on OneAccess OneOS.
- Added parser support for `show port summary` on Cisco AireOS.
- Added parser support for `show port-security` on Alcatel-Lucent AOS.
- Added parser support for `show port-security` on HP ProCurve.
- Added parser support for `show ports description` on Extreme EXOS.
- Added parser support for `show ports information detail` and `show ports <ports> information detail` on Extreme EXOS.
- Added parser support for `show ports information`, `show ports information port-number`, `show ports <ports> information`, and `show ports <ports> information port-number` on Extreme EXOS.
- Added parser support for `show ports transceiver information detail` and `show ports <ports> transceiver information detail` on Extreme EXOS.
- Added parser support for `show product-info-area` on OneAccess OneOS.
- Added parser support for `show radius summary` on Cisco AireOS.
- Added parser support for `show reboot counters` on OneAccess OneOS.
- Added parser support for `show redundancy detail` on Cisco AireOS.
- Added parser support for `show redundancy summary` on Cisco AireOS.
- Added parser support for `show rf-profile summary` on Cisco AireOS.
- Added parser support for `show route-map` on OneAccess OneOS.
- Added parser support for `show route` on Check Point Gaia.
- Added parser support for `show sharing` on Extreme EXOS.
- Added parser support for `show slot` on Extreme EXOS.
- Added parser support for `show snmp community` on OneAccess OneOS.
- Added parser support for `show sntp` on OneAccess OneOS.
- Added parser support for `show soft-file info` on OneAccess OneOS.
- Added parser support for `show software-image` on OneAccess OneOS.
- Added parser support for `show span` on Brocade NetIron.
- Added parser support for `show span` on Ruckus FastIron.
- Added parser support for `show stacking` on Extreme EXOS.
- Added parser support for `show stats port summary` on Cisco AireOS.
- Added parser support for `show switch` on Extreme EXOS.
- Added parser support for `show sysinfo` on Cisco AireOS.
- Added parser support for `show system hardware` on OneAccess OneOS.
- Added parser support for `show system secure-crashlog` on OneAccess OneOS.
- Added parser support for `show system status` on OneAccess OneOS.
- Added parser support for `show system` on Alcatel-Lucent AOS.
- Added parser support for `show system` on HP ProCurve.
- Added parser support for `show tacacs summary` on Cisco AireOS.
- Added parser support for `show tacacs-server` on OneAccess OneOS.
- Added parser support for `show tacacs` on OneAccess OneOS.
- Added parser support for `show tech buffers` on HP ProCurve.
- Added parser support for `show time` on Cisco AireOS.
- Added parser support for `show topo` on Brocade NetIron.
- Added parser support for `show topo` on Ruckus FastIron.
- Added parser support for `show track all` on OneAccess OneOS.
- Added parser support for `show transceiver equipment` on OneAccess OneOS.
- Added parser support for `show trunk` on Ruckus FastIron.
- Added parser support for `show trunks` on HP ProCurve.
- Added parser support for `show users` on Check Point Gaia.
- Added parser support for `show version all` on Check Point Gaia.
- Added parser support for `show version` on Check Point Gaia.
- Added parser support for `show version` on Extreme EXOS.
- Added parser support for `show version` on HP ProCurve.
- Added parser support for `show version` on Ruckus FastIron.
- Added parser support for `show virtual-system all` on Check Point Gaia.
- Added parser support for `show vlan description` on Extreme EXOS.
- Added parser support for `show vlan port` on Alcatel-Lucent AOS.
- Added parser support for `show vlan` on Alcatel-Lucent AOS.
- Added parser support for `show vlan` on Extreme EXOS.
- Added parser support for `show vlan` on HP ProCurve.
- Added parser support for `show vlan` on Ruckus FastIron.
- Added parser support for `show vlans` on HP ProCurve.
- Added parser support for `show voice dial-peer voice voip all` on OneAccess OneOS.
- Added parser support for `show voice mos` on OneAccess OneOS.
- Added parser support for `show voice sip-gateway` on OneAccess OneOS.
- Added parser support for `show voice voice-port all` on OneAccess OneOS.
- Added parser support for `show voice voice-port pri all histo` on OneAccess OneOS.
- Added parser support for `show voice voice-port pri all` on OneAccess OneOS.
- Added parser support for `show voice voip-call active all` on OneAccess OneOS.
- Added parser support for `show voice voip-call any all` on OneAccess OneOS.
- Added parser support for `show vrrp interface` on OneAccess OneOS.
- Added parser support for `show vrrp` on Extreme EXOS.
- Added parser support for `show vsf detail` on HP ProCurve.
- Added parser support for `show wlan summary` and `show wlan sum` on Cisco AireOS.
- Added support for IOS-XR `show isis fast-reroute detail` with protection metrics, labels, and prefix SIDs.
- Added support for IOS-XR `show isis fast-reroute` with per-path LFA and TI-LFA backups.
- Added support for IOS-XR `show segment-routing traffic-eng policy detail`, including per-LSP forwarding state.
- Added support for `show bgp ipv6 unicast dampened-paths` on IOS-XR.
- Added support for `show bgp ipv6 unicast flap-statistics` on IOS-XR.
- Added support for `show bgp ipv6 unicast nexthops <ip-address>` on IOS-XR.
- Added support for `show bgp ipv6 unicast nexthops` on IOS-XR.
- Added support for `show crypto pki trustpoints` on IOS.
- Added support for `show ip bgp summary vrf <vrf>` and `show ipv6 bgp summary vrf <vrf>` on Arista EOS.
- Added support for `show ip interface <interface>` on IOS.
- Added support for `show mpls l2transport vc detail` on IOS.
- Added support for `show ssh history details` on IOS-XR.

### Updated Parsers

- IOS-XE `show ip ospf nsr` returns the standby synchronization details of each process. ([#1727](https://github.com/ChartinoLabs/Muninn/pull/1727))
- Added TLS profiles keyed by name with ciphersuites, trustpoint, and TLS version to `show logging` on IOS and IOS-XE.
- Added `master_router_is_local` to IOS and IOS-XE `show vrrp brief` rows that mark the master address as local.
- Added chassis power and fan tray details, multiword fan states, and load and clock headers to IOS-XE `show environment all`.
- Added inactive message discriminators, filtering counts, and explicitly empty filter tables to `show logging` on IOS and IOS-XE.
- Added per-node reload and boot history, switch-over counts, reload reasons, and standby readiness details to IOS-XR `show redundancy`.
- Added relative event times, RMF state, and NSR details to IOS-XR `show redundancy details`.
- Added routing topologies, turbo vectors, route-cache flags, policy route maps, and inspection rules to `show ip interface` on IOS and IOS-XE.
- Added the default eBGP advertise and receive actions to Junos `show bgp summary` and `show bgp summary instance <instance>` when printed.
- Arista EOS `show ip bgp detail` now preserves dotted local AS numbers alongside their integer values.
- Arista EOS `show ip bgp detail` now returns AS path annotations, large communities, and contributing route counts.
- IOS-XE `show environment all` and `show environment status` now report supply and fan tables by printed fan number and identify absent supplies.
- IOS-XE `show sdwan tunnel statistics table` now returns IPv6 multicast packet and octet counters in both directions when printed.
- IOS-XE `show standby internal` now returns the global configuration value and explicitly empty MAC tables.
- IOS-XR BGP next-hop details now include the tree handle, sync slot, ORR AFI bits, encapsulation list, and linked next-hop count.
- IOS-XR CEF prefix details now include the context label from the Extensions line.
- IOS-XR CEF prefix details now include the printed accounting status.
- IOS-XR CEF prefix details now report the backup path index for each protected path that prints one.
- IOS-XR `show mpls traffic-eng tunnels` and its numbered forms now return path metrics, configuration, history, hops, remote LSP details, and displayed counts.
- IOS-XR `show pce lsp` now returns the maximum SID depth.
- IOS-XR `show protocols bgp` now reports individual update, NSR, and graceful restart fields alongside the original neighbor text.
- IOS-XR `show segment-routing traffic-eng policy` now returns indexed SIDs, explicit and inactive path details, SRv6 binding information, and separate candidate and path errors.
- IOS-XR `show tacacs` now reports idle timeouts, hold state, connection attempts, and additional error and timeout counters.
- NX-OS BGP summaries now retain VRFs and address families printed with only a heading.
- NX-OS `show hsrp all` now returns IPv6 secondary addresses, hello and expiry timers, and address and name qualifiers.
- Updated IOS-XR EIGRP neighbor commands to retain wrapped interface names and omit unavailable numeric fields, including hold time, SRTT, RTO, queue count, and sequence number.
- Updated IOS-XR `show interfaces` and its detail forms to return `data_rate_state` when the CLI reports disabled input and output data rates.
- Updated IOS-XR `show ospfv3 [<process-id>] database` to return Net, Inter Area Prefix, Inter Area Router, Type-7 AS External, and Type-5 AS External link states.

### Fixed Parsers

- Arista EOS BGP summaries and `show ip bgp detail` now flag malformed neighbor rows and missing paths while skipping unrelated CLI lines.
- Fixed Arista EOS `show ip bgp detail` to retain path attributes when optional counters contain placeholders.
- Fixed Arista EOS `show ip bgp detail` to retain paths with an IPv6 next hop or peer.
- Fixed Arista EOS `show ip bgp summary` to retain neighbors with descriptions and dotted AS numbers.
- Fixed Arista EOS `show ipv6 bgp summary` to retain neighbors when the Description column is present.
- Fixed IOS-XE `show crypto gdoi` and `show crypto gdoi gm` to retain `never` for members awaiting their first rekey.
- Fixed IOS-XE `show crypto gdoi` to parse key server settings and separate the group, retransmit, and IPsec SA timers.
- Fixed IOS-XE `show crypto isakmp key` to keep IPv6 wildcard entries under the preceding keyring.
- Fixed IOS-XE `show crypto isakmp sa` to retain ISAKMP profile names and report malformed address rows while skipping unrelated lines.
- Fixed IOS-XE `show crypto pki trustpoints` to preserve subject attributes and certificate status across unrelated lines.
- Fixed IOS-XE `show mpls l2transport vc detail` and `show mpls l2transport vc <vc-id> detail` to ignore unrelated lines between circuit details.
- Fixed IOS-XE `show platform hardware qfp active feature alg statistics sip l7data callid <id>` to raise `EmptyOutputError` when no call matches.
- Fixed IOS-XE `show policy-map interface <interface> input` reports that start with the service policy and omit the interface heading.
- Fixed IOS-XE `show policy-map` to read percentage bandwidth, single-rate policers, and fair queuing.
- Fixed IOS-XE `show sdwan bfd sessions` and Viptela `show bfd sessions` to retain sessions with blank optional columns or a multiword uptime placeholder.
- Fixed IOS-XE `show sdwan tunnel statistics` to parse records that include IPv6 multicast packet and octet counters.
- Fixed IOS-XR BGP neighbor commands, including `advertised-count`, to raise `EmptyOutputError` when the entire reply is `% Neighbor not found`.
- Fixed IOS-XR BGP prefix output to keep IPv6 update groups separate from the AS path and report the advertised address family.
- Fixed IOS-XR BGP prefix output to preserve the suppressed AS path and its dampening statistics.
- Fixed IOS-XR CEF prefix details to ignore informational lines in the load distribution hash table.
- Fixed IOS-XR EIGRP neighbor commands to flag unreadable peer rows while ignoring unfamiliar labels between rows.
- Fixed IOS-XR LDP neighbor commands to exclude unrelated lines from discovery sources and bound addresses.
- Fixed IOS-XR MPLS label tables to keep details with the correct owner when a second owner fills its column.
- Fixed IOS-XR `show bgp nexthops` and `show bgp all all nexthops` to keep colored rows alongside plain next hops, including wrapped and reference-only rows.
- Fixed IOS-XR `show cef <prefix> detail` and `show cef ipv6 <prefix> detail` to parse attached prefixes with wrapped receive adjacencies.
- Fixed IOS-XR `show eigrp neighbors` for older tables where the handle is absent and queue and sequence precede SRTT and RTO.
- Fixed IOS-XR `show mpls label table detail` and `show mpls label table private` to ignore informational lines between label rows.
- Fixed IOS-XR `show mrib ipv6 route` to read wrapped route flags across unfamiliar informational lines.
- Fixed IOS-XR `show pce lsp detail` parsing for SR policy tunnels with color, interface, node SIDs, and reverse path computation details.
- Fixed IOS-XR `show pim ipv6 interface detail` to retain both addresses and keep SRv6 interface details separate from the preceding interface.
- Fixed IOS-XR `show redundancy summary` to retain pairs without readiness.
- Fixed IOS-XR `show redundancy` and `show redundancy details` to detect duplicate history entries and keep NSR transitions with their jobs across unfamiliar lines.
- Fixed IOS-XR `show ssh history` to return the SSH version above the channel table.
- Fixed Junos BGP summaries and group displays to include routing tables whose path counts appear on the same line as the table name.
- Fixed Junos BGP summaries to reject malformed peer rows and duplicate entries while skipping unrelated lines.
- Fixed Junos `show bgp summary` and `show bgp summary instance <instance>` to read three or four prefix counters for each named routing table according to the heading.
- Fixed Junos `show bgp summary` to preserve dotted AS numbers as strings and associate route counts with the correct peer.
- Fixed NX-OS BGP summaries to retain neighbor counters when the table version, uptime, or state is absent.
- Fixed NX-OS BGP summaries to return the neighbor type and route counts by EVPN route type for each peer.
- Fixed NX-OS OSPF database output to distinguish empty external tables, missing route tags, and tags of zero.
- Fixed NX-OS `show version` on virtual switches that print blank BIOS fields and no last reset timestamp.
- Fixed `show dmvpn ipv6` and its interface form on IOS-XE to ignore unrelated lines within legends and peer blocks.
- Fixed `show dmvpn` on IOS and IOS-XE to retain IPv4 peers and report IPv6 peers under `interfaces.<name>.IPv6` on the same tunnel.
- Fixed `show dmvpn` on IOS and IOS-XE to retain IPv4 peers when counts are unavailable or messages interrupt a wrapped address.
- Fixed `show ip ospf database` on NX-OS to read the VRF in the process heading and retain Summary ASBR link states.
- Fixed `show ipv6 interface brief` on NX-OS to associate padded link-local addresses with the correct interface even when its name wraps or its status is unfamiliar.
- Fixed `show logging` on IOS and IOS-XE to flag duplicate entries and malformed host or TLS details while skipping unrelated lines.
- Fixed `show logging` on IOS and IOS-XE to read the alternate exception buffer size label and the disabled state.
- Fixed `show logging` on IOS and IOS-XE to retain TLS and VRF-qualified hosts, their counters, and their TLS profile names.
- Fixed `show logging` on IOS and IOS-XE to retain source interfaces, monitor terminal counts, ESM drops, disabled buffer settings, and persistent logging alerts.
- Fixed `show mpls l2transport vc` on IOS and IOS-XE to raise `EmptyOutputError` for a heading without circuits.
- Fixed `show vrrp brief` on IOS and IOS-XE to raise `EmptyOutputError` for a VRRPv2 heading without rows.
- Fixed missing Catalyst sensor readings, alarm counts, and temperature thresholds in IOS-XE `show environment all` and its aliases.
- Fixed missing IPv6 route prefixes and tracking parameters in IOS-XE `show track` and `show track <track-id>`.
- Fixed missing source verification settings, ACLs, and drop counters in `show ip interface` on IOS and IOS-XE.
- Fixed parsing of MikroTik RouterOS output that starts with a prompt and an echoed slash-separated menu path.
- IOS and IOS-XE `show policy-map interface` now reports rate-only policers in `police_config` at every class depth and retains percentage rates with counters.
- IOS-XR `show policy-map interface` now returns child policy statistics under each parent class in `child_policies`, keyed by policy and class name.
- NX-OS `show interface transceiver details` keeps readings marked with an alarm or warning, with the alarm or warning in `status`, and the thresholds of readings printed as N/A. It also keeps ports that print no type, reads Fibre Channel ports and returns the vendor ID, DOM state and 400G fields.

### Core Features

- Added Alcatel-Lucent AOS platform support.
- Added Aruba ArubaOS platform support for wireless controllers.
- Added Brocade NetIron platform support.
- Added Check Point Gaia platform support.
- Added Cisco AireOS platform support.
- Added Extreme EXOS platform support.
- Added HP ProCurve platform support.
- Added Huawei SmartAX platform support.
- Added OneAccess OneOS platform support.
- Added Ruckus FastIron platform support.

### Breaking Changes

- Fields whose value the CLI prints as "none" because there is nothing to report are now omitted: `reason` in NX-OS and ACI `show interface brief`, `port_group_members` in NX-OS `show interface capabilities`, `last_switchover_reason` in IOS-XE `show redundancy`, `port1_neighbor` and `port2_neighbor` in IOS-XE `show switch detail`, `global_lock` in IOS-XE `show netconf-yang sessions`, `pending_event` in IOS-XE `show ip dhcp pool`, and `fvrf` and `ivrf` in IOS and IOS-XE `show crypto session detail`. ([#764](https://github.com/ChartinoLabs/Muninn/pull/764))
- IOS-XE `show sdwan bfd sessions` and Viptela `show bfd sessions` moved from `sessions.<system_ip>.<source_color>.<remote_color>` to `sessions.<system_ip>.<source_color>.<remote_color>.<encapsulation>` to keep separate sessions for each encapsulation.
- IOS-XE `show sdwan tunnel statistics table` moved from `tunnels.<source_ip>.<dest_ip>` to `tunnels.<system_ip>.<local_color>.<remote_color>.<protocol>` to keep tunnels that share endpoints, with `source_ip` and `dest_ip` now stored in each entry.
- IOS-XR `show redundancy details` no longer returns reload reasons that are printed as an empty string.
- IOS-XR `show redundancy summary` now returns a list of pairs under `pairs.node` and `pairs.proc_group`, so several rows of the same type are all kept.
- Moved IOS and IOS-XE `show vrrp brief` rows, including the IOS-XE `brief all` and `interface <interface> brief` forms, from `interfaces.<name>.groups.<group>` to `interfaces.<name>.groups.<group>.address_families.<family>` so both families survive, using `IPv4` when the family column is absent and omitting unavailable priorities, times, flags, and addresses.
- NX-OS `show hsrp all` moved groups from `interfaces.<name>.groups.<group>` to `interfaces.<name>.address_families.<family>.groups.<group>` so an IPv4 and an IPv6 group with the same number are both kept.
- NX-OS `show interface transceiver details` returns readings printed under a lane number in `lanes`. Until now only the last lane was kept, next to the other fields.
- NX-OS `show interface transceiver` reads the layout the CLI prints and returns the same fields as `show interface transceiver details`. The old result, with `sfp`, `temperature_c`, `voltage_v`, `current_ma`, `tx_power_dbm` and `rx_power_dbm`, came from a table with no known source and is removed.
- NX-OS `show processes` now preserves every row in printed order, moving fields such as `processes.<name>.pid` to `processes.<name>[i].pid` and omitting `start_cnt` when the CLI prints a placeholder.

### Internal

- The IOS `show ip ospf database network` and `show ip dhcp binding` tests use real lab captures instead of likely generated ones. ([#1717](https://github.com/ChartinoLabs/Muninn/pull/1717))
- The parser library shows the release that added each command, and the installation page compares the install size with Genie.


## 0.20.0 - 2026-12-31

### Upgrading from 0.19.0

This release adds about 220 commands and command forms, three platforms (Aruba AOS-CX as `aruba_aoscx`, Fortinet FortiOS as `fortinet_fortios` and HP Comware as `hp_comware`), and many layouts that existing parsers could not read. It changes the results of the commands below. Pin `muninn-parsers<0.20` if your scripts use them and aren't ready.

#### VLAN interface names

IOS, IOS-XE, NX-OS, ACI and FTD interface names printed as `Vl100` or `vlan100` are returned as `Vlan100` instead of `VLAN100`. Update scripts that look for `VLAN100`, and save results that contain it again before comparing. Names printed in capitals, such as the spanning-tree instance `VLAN0010`, don't change.

#### Moved values

| Platform | Command | Change |
|---|---|---|
| Arista EOS | `show vrf` | `vrfs[vrf]` instead of `[vrf]` |
| IOS-XE | `show license all`, `show license status` | `trust_code_installed[serial][role]` instead of `trust_code_installed[serial]` |
| IOS-XE | `show license all`, `show license udi` | `ha_udi[serial][role]` instead of `ha_udi[serial]` |
| IOS-XE | `show license all`, `show license authorization` | `authorizations[serial][role]` instead of `authorizations[serial]` |
| IOS-XE | `show l2vpn evpn default-gateway`, `show l2vpn evpn default-gateway detail` | `evis[evi][address][mac][source]` instead of `evis[evi][address][mac]` |
| IOS-XE | `show vtemplate` | New result with `templates` keyed by interface name, `usage_summary` and request statistics |

The new keys replace the `role` and `source` fields.

#### Values that are now lists

These are lists even when the CLI prints one value.

| Platform | Command | Fields |
|---|---|---|
| IOS-XE | `show macsec status interface` | `receive_sc.receive_sa.an` |
| IOS-XR | `show diag details` | `eci_number`, `envmon_information` |
| Nokia SR OS | `show router isis adjacency` | `mt_id` |

#### Corrected values

IOS-XR `show platform` returned wrong values, such as `N/A` for the state, when the CLI prints a PLIM column. Save results from those routers again before comparing.

#### Fields that can now be missing

Layouts that raised `ParseError` in 0.19.0 can leave out the fields below. Read them with `.get()`, or call `parse_with_nulls()` to get `None` for them.

| Platform | Command | Fields |
|---|---|---|
| Arista EOS | `dir` | `total_bytes`, `free_bytes`, file `size` and `date` |
| Arista EOS | `show inventory` | Fan, power supply and transceiver `model`, `num_fans`, port `count`, transceiver `manufacturer` |
| IOS, IOS-XE | `ping` | `packets_sent`, `packets_received`, `success_rate_percent` |
| IOS, IOS-XE | `show environment` | `critical_alarms`, `sensors`, sensor `reading` |
| IOS, IOS-XE | `show inventory` | `name` |
| IOS, IOS-XE | `show line` | `uses`, `noise`, `hardware_overruns`, `software_overruns` |
| IOS, IOS-XE | `show lldp neighbors detail` | LLDP-MED policy `vlan`, `layer2_priority`, `dscp` |
| IOS, IOS-XE | `show processes cpu sorted` | Total CPU utilization, process runtime, invocations, CPU usage and `tty` |
| IOS, IOS-XE | `show spanning-tree` | Interface `cost`, `priority`, `port_number`, `type` |
| IOS-XE | `show environment all` | `switches`, power supply `status` |
| IOS-XE | `show ipv6 rip` | `vrfs` |
| IOS-XE | `show mpls traffic-eng fast-reroute database` | `prefixes` |
| IOS-XE | `show ospfv3 database nssa-external` | `address_families` |
| IOS-XE | `show policy-map <policy> class <class>` | `classes` |
| IOS-XE | `show vlan dot1q tag native` | `interfaces` |
| IOS-XR | `admin show platform` | `hw_state`, `config_state` |
| IOS-XR | `dir` | `total_bytes`, `free_bytes`, file `links` and `size_bytes` |
| IOS-XR | `show cdp` | `interval`, `hold_time` |
| IOS-XR | `show install active summary` | `label`, `packages` |
| IOS-XR | `show ip interface brief`, `show ipv4 interface brief` | `ip_address`, `interface_status`, `protocol_status`, `vrf_name` |
| IOS-XR | `show isis interface` | Topology `enabled` |
| IOS-XR | `show isis statistics` | Queue `current` and `maximum`, route calculation `total` |
| Junos | `show ddos-protection statistics` | All fields |
| Junos | `show system processes brief` | All fields, when the CLI prints a section per node; they are then under `nodes` |
| NX-OS | `show interface brief` | Management `speed` and `mtu` |
| NX-OS | `show license usage` | `installed`, `status` |
| PAN-OS | `show jobs all` | `result` |
| Viptela | `show control connections` | `connections` |

IOS and IOS-XE `show lldp neighbors detail` returns `"data"` as the LLDP-MED `vlan` when the CLI prints that instead of a number.

#### Replies without entries

More replies that list nothing raise `EmptyOutputError` or `FeatureNotEnabledError` instead of a plain `ParseError`. Replies that say a command failed, such as `%Error: Invalid file`, raise `CommandRejectedError`.

#### Local parsers

Local parser directories are no longer added to `sys.path`. Use relative imports between modules in the same directory: `from ._helpers import clean` instead of `from _helpers import clean`.

### Added Parsers

- Added parser support for `bluetoothctl show` on Linux.
- Added parser support for `curl -V` on Linux.
- Added parser support for `diagnose lldprx port neighbor details <port-name>` on Fortinet FortiOS.
- Added parser support for `diagnose sys top` on Fortinet FortiOS.
- Added parser support for `display arp` on HP Comware.
- Added parser support for `display bgp peer ipv4` on HP Comware.
- Added parser support for `display clock` on HP Comware.
- Added parser support for `display counters inbound interface` and `display counters outbound interface` on HP Comware.
- Added parser support for `display device manuinfo` on HP Comware.
- Added parser support for `display interface brief` on HP Comware.
- Added parser support for `display interface` on HP Comware.
- Added parser support for `display ip interface` on HP Comware.
- Added parser support for `display ip routing-table` on HP Comware.
- Added parser support for `display ip vpn-instance <instance-name>` on HP Comware.
- Added parser support for `display ip vpn-instance` on HP Comware.
- Added parser support for `display link-aggregation member-port` on HP Comware.
- Added parser support for `display link-aggregation verbose` on HP Comware.
- Added parser support for `display lldp neighbor-information list` on HP Comware.
- Added parser support for `display mac-address` on HP Comware.
- Added parser support for `display route-policy` on HP Comware.
- Added parser support for `display vlan all` on HP Comware.
- Added parser support for `display vlan brief` on HP Comware.
- Added parser support for `execute date` on Fortinet FortiOS.
- Added parser support for `execute dhcp lease-list` on Fortinet FortiOS.
- Added parser support for `execute log display` on Fortinet FortiOS.
- Added parser support for `execute ping` on Fortinet FortiOS.
- Added parser support for `execute time` on Fortinet FortiOS.
- Added parser support for `execute traceroute` on Fortinet FortiOS.
- Added parser support for `fnsysctl ifconfig` on Fortinet FortiOS.
- Added parser support for `get hardware nic <nic-name>` on Fortinet FortiOS.
- Added parser support for `get hardware nic` on Fortinet FortiOS.
- Added parser support for `get router info bgp neighbors` on Fortinet FortiOS.
- Added parser support for `get router info bgp summary` on Fortinet FortiOS.
- Added parser support for `get router info ospf status` on Fortinet FortiOS.
- Added parser support for `get router info routing-table all` on Fortinet FortiOS.
- Added parser support for `get system arp` on Fortinet FortiOS.
- Added parser support for `get system ha status` on Fortinet FortiOS.
- Added parser support for `get system interface physical` on Fortinet FortiOS.
- Added parser support for `get system interface` on Fortinet FortiOS.
- Added parser support for `get system status` on Fortinet FortiOS.
- Added parser support for `iwlist <interface> scanning` on Linux.
- Added parser support for `ls -l` and `ls -al <path>` on Linux.
- Added parser support for `pct list` on Linux.
- Added parser support for `pveversion` on Linux.
- Added parser support for `qm list` on Linux.
- Added parser support for `show aaa authentication port-access interface all client-status` on Aruba AOS-CX.
- Added parser support for `show arp all-vrfs` on Aruba AOS-CX.
- Added parser support for `show bfd all-vrfs` on Aruba AOS-CX.
- Added parser support for `show bgp all-vrfs all summary` on Aruba AOS-CX.
- Added parser support for `show bgp vrf <vrf> <address-family> unicast local-sids` on IOS-XR.
- Added parser support for `show flogi database` on NX-OS.
- Added parser support for `show interface dom detail` on Aruba AOS-CX.
- Added parser support for `show interface mgmt` on Aruba AOS-CX.
- Added parser support for `show interface` on Aruba AOS-CX.
- Added parser support for `show interfaces <interface>` on Junos.
- Added parser support for `show ip cef <address>` on IOS-XE.
- Added parser support for `show ip route all-vrfs` on Aruba AOS-CX.
- Added parser support for `show lldp neighbors-info detail` and `show lldp neighbor-info detail` on Aruba AOS-CX.
- Added parser support for `show mac-address-table` on Aruba AOS-CX.
- Added parser support for `show module` on Aruba AOS-CX.
- Added parser support for `show ntp associations` on Aruba AOS-CX.
- Added parser support for `show ospf <process> vrf all-inclusive neighbor` on IOS-XR.
- Added parser support for `show system inventory` on Aruba AOS-CX.
- Added parser support for `show system` on Aruba AOS-CX.
- Added parser support for `show utd engine standard statistics daq all` on IOS-XE.
- Added parser support for `show vlan` on Aruba AOS-CX.
- Added parser support for `show vpc peer-keepalive` on NX-OS.
- Added parser support for `show vrf` on Aruba AOS-CX.
- Added parser support for `show vsf detail` on Aruba AOS-CX.
- Added parser support for `vim-cmd vmsvc/getallvms` on Linux.
- Added parser support for `vim-cmd vmsvc/snapshot.get <vmid>` on Linux.
- Added parser support for `vzlist` on Linux.
- Added parser support for the four-column `show mpls interfaces all` table with VRF sections on IOS and IOS-XE.

### Updated Parsers

- Added ASIC temperatures, fan directions, and industrial switch readings to `show environment all` on IOS-XE.
- Added ASR 901 voltages, fans, temperature alerts, events, and alarm contacts to `show environment` on IOS and IOS-XE.
- Added IOS-XE parser support for `show diagnostic result module <module> test <test> detail` with test names and numeric ranges.
- Added IOS-XE parser support for `show firmware version switch <switch> fantray` and `show firmware version switch <switch> all`.
- Added IOS-XE parser support for `show idprom tan`.
- Added IOS-XE parser support for `show logging onboard rp standby clilog detail`, including empty logs.
- Added IOS-XE parser support for `show logging onboard rp standby counter detail`.
- Added IOS-XE parser support for `show logging onboard rp standby environment detail`.
- Added IOS-XE parser support for `show logging onboard rp standby message detail`.
- Added IOS-XE parser support for `show platform hardware fed switch <switch> fwd-asic resource tcam table sghash asic_no all`.
- Added IOS-XE parser support for `show platform software cpm switch <switch> bp active counters drop`.
- Added IOS-XE parser support for `show platform software cpm switch <switch> bp active counters interface isis`.
- Added IOS-XE parser support for `show platform software cpm switch <switch> bp active counters interface lacp`.
- Added IOS-XE parser support for `show platform software fed active ip route summary` and `show platform software fed standby ip route summary`.
- Added IOS-XE parser support for `show platform software infrastructure thread fastpath` without a trailing period.
- Added IOS-XE parser support for `show platform sudi certificate`.
- Added IOS-XE parser support for `show post switch <switch>`.
- Added IOS-XE parser support for `show power inline consumption <interface>`.
- Added IOS-XE parser support for single-number subslots in `show hw-module subslot <subslot> attribute`.
- Added IOS-XE parser support for source and destination MAC addresses in `show platform software fed switch <switch> etherchannel <port-channel> load-balance` with `mac-vlanid`, `mac-ip-*`, and `mac-vlan-ip-*` methods.
- Added IPv6 FQDN, per-user, MAC, and role-based rules to IOS-XE `show access-lists` and `show ip access-lists`.
- Added LLDP, NetFlow, and DHCP details to `show monitor capture` packet displays on IOS-XE.
- Added NX-OS parser support for `show monitor session all`.
- Added OSPFv3 policy names, AH associations, and IPv6 error counters to IPsec SA reports on IOS and IOS-XE.
- Added `default`, `ipv4`, `ipv6`, and `from <source-sgt> [to <destination-sgt>] <family>` selectors to `show cts role-based permissions` on IOS-XE.
- Added `established_peers` to IOS-XE `show crypto isakmp sa detail` and `show crypto ikev2 session`, with the negotiated settings of each peer that stay the same after a rekey.
- Added connection, IPv6, datalink, and MPLS records to IOS-XE `show flow monitor <name> cache`.
- Added current and proposed reserved scales to `show sdm prefer custom` on IOS-XE.
- Added interface service policies and class statistics to IOS-XE `show policy-map interface class <class-name>`.
- Added named power stacks and automatic shutoff details to `show stack-power detail` on IOS-XE.
- Added parser support for `show arp vrf <vrf> <interface-or-ip>` on IOS and IOS-XE.
- Added parser support for `show dns-lookup hostname <hostname>` on IOS-XE.
- Added parser support for `show ip dhcp snooping binding <mac>` on IOS and IOS-XE.
- Added parser support for `show ip igmp groups <group> detail` on IOS and IOS-XE.
- Added parser support for `show ip mrib vrf <vrf> route` on IOS-XE.
- Added parser support for `show ip multicast vrf <vrf>` on IOS-XE.
- Added parser support for `show ip nhrp vrf <vrf> <address>` on IOS-XE.
- Added parser support for `show ip pim interface` on IOS-XE.
- Added parser support for `show ip pim neighbor` on IOS-XE.
- Added parser support for `show ip pim vrf <vrf> interface df` on IOS-XE.
- Added parser support for `show ip vrf <vrf>` on IOS-XE.
- Added parser support for `show ipv6 mld vrf <vrf> groups detail` on IOS-XE.
- Added parser support for `show ipv6 mld vrf <vrf> interface` on IOS-XE.
- Added parser support for `show ipv6 neighbors vrf <vrf> <interface>` on IOS and IOS-XE.
- Added parser support for `show ipv6 nhrp stats` and `show ipv6 nhrp stats <tunnel>` on IOS-XE.
- Added parser support for `show ipv6 nhrp traffic interface <interface>` on IOS-XE.
- Added parser support for `show ipv6 pim vrf <vrf> interface` on IOS-XE.
- Added parser support for `show ipv6 pim vrf <vrf> tunnel` on IOS-XE.
- Added parser support for `show ipv6 routers vrf <vrf>` on IOS-XE.
- Added parser support for `show nat64 translations protocol tcp`, `show nat64 translations v4 original <address>`, and `show nat64 translations v6 translated <address>` on IOS-XE.
- Added parser support for `show route-map <name>` on IOS-XE.
- Added parser support for `show table-map <name>` on IOS-XE.
- Added parser support for `show vrf <vrf>` on IOS and IOS-XE.
- Added per-core utilization and process tables without percent signs to `show processes cpu sorted` on IOS and IOS-XE.
- Added priority levels, percentage shaping and policing, bandwidth ratios, and packet rates to IOS-XE `show policy-map`.
- Added retransmission counters to IOS-XE `show crypto ikev2 stats exchange`.
- Added running interfaces and their roles to `show cisp summary` on IOS-XE.
- Added spaced interface names and class filters to `show policy-map interface <interface> input|output [class <class-name>]` on IOS and IOS-XE, including policing percentages, excess bursts, and queues without a heading.
- Added support for `show bgp <address-family> unicast <prefix> detail` and `show bgp l2vpn evpn rd <rd> <prefix> detail` on IOS-XR.
- Added support for `show bgp ipv6` on IOS-XE.
- Added support for `show bgp l2vpn evpn all summary` and `show ip bgp l2vpn evpn all summary` on IOS-XE.
- Added support for `show bgp l2vpn evpn route-type <route-type> vrf <vrf>` on NX-OS.
- Added support for `show bgp l2vpn vpls all neighbors <neighbor>` on IOS and IOS-XE, including diverse-paths computation status.
- Added support for `show bgp sessions vrf all` on NX-OS.
- Added support for `show bgp vpnv4 unicast rd <rd> summary` and `show bgp vpnv4 unicast vrf <vrf> summary` on IOS and IOS-XE.
- Added support for `show bgp vpnv4 unicast vrf <vrf> <prefix>` on IOS-XR.
- Added support for `show bgp vrf <vrf> <prefix>`, `show bgp vpnv4 unicast vrf <vrf> <prefix>`, and `show ip bgp vpnv4 vrf <vrf> <prefix>` on IOS-XE, including VXLAN endpoints and additional paths.
- Added support for `show cdp interface <interface>` on IOS-XR.
- Added support for `show evpn evi vpn-id <vpn-id> mac` on IOS-XR.
- Added support for `show interface <interface> stats` and `show interfaces <interface> stats` on IOS-XE.
- Added support for `show interfaces <interface> summary` on IOS-XE.
- Added support for `show interfaces <interface> transceiver detail` on IOS-XE.
- Added support for `show ip bgp l2vpn evpn all`, `show ip bgp l2vpn vpls all`, `show ip bgp vpnv4 rd <rd>`, and `show ip bgp vpnv4 all neighbors <neighbor> received-routes` on IOS-XE.
- Added support for `show ip bgp l2vpn evpn neighbors <neighbor>` and `show ip bgp link-state link-state neighbors` on IOS and IOS-XE, including BFD settings and inherited templates.
- Added support for `show ip bgp vpnv4 rd <rd> neighbors <neighbor> advertised-routes` on IOS and IOS-XE.
- Added support for `show ip dhcp snooping statistics vlan <vlan>` on NX-OS.
- Added support for `show ip ospf interface vrf all` on NX-OS.
- Added support for `show ip vrf detail` on IOS and IOS-XE, including separate VRF and table flags when the CLI omits the address family name.
- Added support for `show ipv6 route vrf all` on NX-OS.
- Added support for `show isis topology flex-algo <algorithm>` on IOS-XE, including the printed algorithm number.
- Added support for `show lisp [<lisp-id>] remote-locator-set default-etrs` on IOS-XE.
- Added support for `show lisp all extranet <extranet-name> instance-id <instance-id>` on IOS-XE, including missing table replies.
- Added support for `show lisp all instance-id <instance-id> ethernet server reverse-address-resolution {detail | <mac>}` on IOS-XE.
- Added support for `show lisp all instance-id <instance-id> ethernet server reverse-address-resolution` on IOS-XE for one or all instances.
- Added support for `show lisp all` on IOS-XE.
- Added support for `show lisp eid-table {default | vrf <vrf>} <address-family> away [<eid>]` on IOS-XE for IPv4 and IPv6 tables, addresses, and prefixes.
- Added support for `show lisp instance-id * ipv4 database config-propagation <prefix>` on IOS-XE.
- Added support for `show lisp instance-id <instance-id> ethernet statistics` on IOS-XE.
- Added support for `show lisp vrf <vrf> session` on IOS-XE.
- Added support for `show mka sessions interface <interface>` on IOS-XE.
- Added support for `show monitor event-trace crypto from-boot <lines>` on IOS-XE.
- Added support for `show mpls interfaces <interface>` on IOS-XR.
- Added support for `show mpls ldp neighbor vrf <vrf> <interface> detail` on IOS-XR.
- Added support for `show route protocol ospf`, `show route protocol ospf table <table>`, and `show route protocol static <prefix>` on Junos.
- Added support for `show route vrf <vrf> ipv4 local` on IOS-XR.
- Added support for `show storm-control <interface>` on IOS-XE.
- Added support for `show tacacs public` and `show tacacs private` on IOS-XE and the optional expected replies counter on IOS and IOS-XE.
- Added support for `show telemetry connection <index> brief` on IOS-XE.
- Added support for `show telemetry ietf subscription all detail` on IOS-XE.
- Added support for `show telemetry ietf subscription all` on IOS-XE.
- Added support for `show track <track-id>` on IOS-XE and included VRF and route map names in `show track` output when present.
- Added support for `show track ip route brief` and `show track ip sla brief` on NX-OS.
- Added support for `show track list boolean and brief` on NX-OS.
- Added support for directed broadcast `ping` replies without a success summary on IOS and IOS-XE.
- Added support for grouped protocol thresholds in `show l2protocol-tunnel summary` on IOS-XE.
- Added support for local radio endpoints, timers, and client uptime in `show dlep clients` on IOS-XE.
- Added support for named VRFs in `show ospfv3 database nssa-external` on IOS-XE.
- Added support for one or two file arguments to `show archive config differences` on IOS-XE.
- Added support for protocol filters on IOS and IOS-XE, such as `show ip route eigrp` and `show ip route vrf <vrf> static`.
- Added support for protocol filters on IOS and IOS-XE, such as `show ipv6 route static` and `show ipv6 route vrf <vrf> bgp`.
- Added support for untagged LLDP-MED data VLAN policies in `show lldp neighbors detail` on IOS and IOS-XE.
- Added the signature and signature version to `show platform integrity` on IOS-XE.
- Arista EOS `dir` now reads recursive listings and entries without dates or space information.
- Arista EOS `show inventory` now reads labeled system details, the hardware epoch, switched transceiver slots, and storage devices.
- Extended IOS-XE `show lisp` to support router and locator table `site` lookups, `eid-table vrf` and `locator-table` server filters by `detail`, `name`, or `etr-address`, and `multihoming site-id <site-id> server detail`.
- IOS-XE `show lisp` publisher details now include locator domain IDs, multihoming IDs, and metrics when printed.
- Junos `show ddos-protection statistics` now accepts output without default flow modes.
- Junos `show system processes brief` now reports resource usage by node on Junos Evolved.
- Linux `ifconfig` now reads legacy `Link encap` interface listings.
- More replies without data raise `EmptyOutputError` or `FeatureNotEnabledError` instead of a plain `ParseError`: EOS `show environment power` and `show port-channel summary`, IOS `show ip vrf interfaces`, IOS-XE `show flow monitor <name> cache`, `show ip cef`, `show ip mfib`, `show isis hostname` and `show switch`, and IOS-XR `show cdp` and `show controllers <interface>`.
- NX-OS `show access-lists` now recognizes port ranges, unequal ports, address groups, TCP flags, ICMP types, and MAC class of service.
- NX-OS `show interface brief` now includes management interfaces with no reported speed.
- NX-OS `show ip igmp snooping` now reports the source IP proxy setting for each VLAN.
- NX-OS `show license usage` now reads license authorization and per-package details.
- PAN-OS `show jobs all` now reads the Dequeued and PositionInQ columns.
- Replies saying that a command failed raise `CommandRejectedError`: IOS-XE `acm merge <file> validate` and `show meraki migration`, and Junos `show system configuration database usage`.
- The IOS-XR `admin show platform` parser now reads node tables with a PLIM column.
- The IOS-XR `dir` parser now reads file listings with byte totals and weekday timestamps.
- The IOS-XR `show diag details` parser now reads modular port adapters, empty CLEI fields, and alternate IDPROM headings.
- The IOS-XR `show evpn evi detail` parser now reads EVI tables without an encapsulation column and with optional table policies.
- The IOS-XR `show install active summary` parser now reads default profiles and counted boot image lists.
- The IOS-XR `show install active` parser now reads per-node boot information and active packages on 32-bit systems.
- The IOS-XR `show ip interface brief` parser now reads interface tables without a VRF column.
- The IOS-XR `show isis interface` parser now reads interfaces that report an invalid CLNS MTU.
- The IOS-XR `show isis statistics` parser now reads older cache, timing, route calculation, and interface counters.
- The IOS-XR `show mpls forwarding` parser now reads segment routing prefix and adjacency entries.
- The IOS-XR `show platform` parser now reads CRS node tables with a PLIM column.
- Updated `show bgp all detail` on IOS-XE to read IPv4 entries without a family heading and retain IPv6 link-local next hops and path flags.
- Updated `show bgp all neighbors <neighbor> routes` on IOS-XE to recognize VPLS VE blocks and internal path markers attached to VPNv4 prefixes.
- Viptela `show control connections` now reports vEdge connections by peer type, system IP, and local color.

### Fixed Parsers

- Fixed IOS-XE 17.15 output of `show crypto isakmp sa detail`, `show mpls traffic-eng autoroute`, `show mpls traffic-eng fast-reroute database`, `show ipv6 rip`, `show ipv6 mld interface`, `show ipv6 dhcp pool` and `show clns protocol`. `show ipv6 rip` returns `processes` when the CLI output names a RIP process instead of a VRF.
- Fixed IOS-XE 17.18 output of `show l2vpn evpn summary`, `show l2vpn evpn evi detail` and `show vlan dot1q tag native`, and replies without entries from `show l2vpn evpn ethernet-segment`, `show dot1x all summary` and `show access-session brief`, which now raise `EmptyOutputError`.
- Fixed IOS-XE `show authentication sessions interface` output with an Identifier column.
- Fixed IOS-XE `show crypto isakmp sa detail` failing while a deleted SA is still listed. The SA is marked `deleted` and left out of `established_peers`.
- Fixed IOS-XE `show ipv6 protocols` failing on BGP neighbors with a filter, weight or route map, which are now in `neighbor_policies`, and `show crypto ikev2 policy` failing on `Match application type`.
- Fixed IOS-XE `show ipv6 protocols` failing on OSPF routers with both roles and on EIGRP NSF settings, and `show ipv6 dhcp pool` failing on a prefix delegation pool.
- Fixed IOS-XE `show l2route evpn` tables that print only their headings, which now raise `EmptyOutputError`.
- Fixed IOS-XE `show l2vpn evpn summary` failing on `Global Subnet Slicing` and `DHCP Relay Flooding Suppression`.
- Fixed IOS-XE `show l2vpn evpn summary` failing on `NVE status`, and `show crypto isakmp` commands failing on `ISAKMP is turned off`, which now raises `FeatureNotEnabledError`.
- Fixed IOS-XE `show lisp instance-id <instance-id> <service>` parsing for multiple publishers, resolver prefix lists, map-server domains, SGT, and locator settings.
- Fixed IOS-XE `show lisp` publication detail parsing for locator domains, multihoming IDs, metrics, and merged extranet paths.
- Fixed IOS-XE `show mka sessions` tables with Probe Count and CA-Type columns.
- Fixed IOS-XE `show sdwan app-route sla-class` failing on a two-line heading, `show sdwan omp peers detail` failing on layer 2 counters, and `show sdwan` commands that reply `% No entries found.`, which now raise `EmptyOutputError`.
- Fixed IOS-XE `show sdwan policy from-vsmart` failing when the default action of an app-route policy names an SLA class.
- Fixed IOS-XE `show uac active-port` output with comma-separated pairs.
- Fixed IOS-XE `show uac active-vlan` output with comma-separated pairs.
- Fixed IOS-XE `show vlan dot1q tag native` when the global setting precedes the port table, and replies with only headings from `show device-tracking policies`, `show etherchannel protocol`, `show l2vpn evpn default-gateway`, `show l2vpn evpn ethernet-segment` and `show l2route evpn imet`, which now raise `EmptyOutputError`.
- Fixed IOS-XR 7.11 output of `show vrrp statistics` and `show evpn group`, and `show dhcp ipv4 server binding` without leases, which now raises `EmptyOutputError`.
- Fixed NX-OS 10.5 output of `show ipv6 pim interface` and `show monitor session <session>`, and replies without entries from `show monitor session <session>` and `show vpc orphan-ports`, which now raise `EmptyOutputError`.
- Fixed NX-OS `show vpc orphan-ports` without orphan ports, which now raises `EmptyOutputError`.
- Fixed `show bgp all neighbors` on IOS-XE for multisession peers with no parenthesized state.
- Fixed `show interfaces switchport` on IOS and IOS-XE when the access VLAN is unassigned.
- Fixed `show inventory` on IOS and IOS-XE to identify an unnamed chassis by its serial number.
- Fixed `show line` on IOS and IOS-XE to read terminal tables without the Line and Int columns.
- Fixed `show spanning-tree interface` on IOS and IOS-XE for VLAN instance names with a group prefix.
- The IOS-XR `show cdp` parser now reads the "not enabled" state for CDPv2 advertisements.

### Core Features

- Added Aruba AOS-CX platform support.
- Added Fortinet FortiOS platform support.
- Added HP Comware platform support.

### Breaking Changes

- Arista EOS `show vrf` returns its VRFs under `vrfs`, so that `maximum_number_of_vrfs_allowed` has a place beside them. It also reads the layout with one row per protocol.
- IOS-XE `show l2vpn evpn default-gateway` and `show l2vpn evpn default-gateway detail` now key entries by source below the MAC address, so an anycast gateway keeps every switch that advertises it. The `source` field is removed. In the detail command, the text printed before the source is in `label`.
- IOS-XE `show license all`, `show license status`, `show license udi`, and `show license authorization` now preserve both supervisors when they share a serial number. In `trust_code_installed`, `ha_udi`, and `authorizations`, the former `role` field is now a key below the serial number, even for a single role.
- IOS-XE `show macsec status interface` returns `receive_sc.receive_sa.an` as a list of integers, because the CLI can print several association numbers.
- IOS-XE `show vtemplate` reads the layout the CLI prints and returns `templates` keyed by interface name, `usage_summary` and the request statistics. The old result, keyed by template number with `type`, `in_use` and `protect`, came from a layout with no known source and is removed.
- In IOS-XR `show diag details`, each IDPROM's `info.eci_number` and `info.envmon_information` now hold lists of strings in CLI order. A single record is at index 0.
- Local parser directories now load independently. Switch imports that relied on the directory being added to `sys.path` to relative imports.
- Nokia SR OS `show router isis adjacency` returns `mt_id` as a list of integers, because the CLI can print several topology IDs. It also returns the printed `total_adjacencies`.
- IOS, IOS-XE, NX-OS, ACI and FTD parsers return VLAN interfaces printed as `Vl100` or `vlan100` as `Vlan100` instead of `VLAN100`.

### Internal

- Documented relative imports inside local parser packages.
- Speed checks in the tests no longer count parser loading or garbage collection pauses.


## 0.19.0 - 2026-12-28

### Upgrading from 0.18.0

This release adds about 1,150 commands and three platforms: Cisco ASA (`cisco_asa`), Huawei VRP (`huawei_vrp`) and MikroTik RouterOS (`mikrotik_routeros`). It changes the results of the commands below. Pin `muninn-parsers<0.19` if your scripts use them and aren't ready.

#### 50-gigabit interface names

IOS and IOS-XE interface names printed as `Fif1/0/41` are returned as `FiftyGigabitEthernet1/0/41`, in every command that expands interface names. `FiftyGigE1/0/41` was already returned that way. Update scripts and saved results that look for `Fif` names.

#### Fields that can now be missing

Read these with `.get()`, or call `parse_with_nulls()` to get `None` for them.

| Platform | Command | Fields |
|---|---|---|
| IOS-XE | `show sdwan bfd sessions` | `destination_public_port`, `detect_multiplier`, `tx_interval_msec`, `uptime`, `transitions` |
| Viptela | `show ip route` | `status` |

Viptela `show ip route` returned `["-"]` as the `status` of a route without flags, and now leaves `status` out. Results saved with 0.18.0 have the dash, so save them again before comparing.

### Added Parsers

- Added parser support for BGP instance neighbor details across all or selected VRFs and address families on IOS-XR.
- Added parser support for `acm configlet status` on IOS-XE.
- Added parser support for `acm log <index>` on IOS-XE.
- Added parser support for `acm log` on IOS-XE.
- Added parser support for `acm merge <configlet> validate` on IOS-XE.
- Added parser support for `acm merge <configlet>` on IOS-XE.
- Added parser support for `acm replace <source> diff` on IOS-XE.
- Added parser support for `acm replace <source> validate` on IOS-XE.
- Added parser support for `acm replace <source>` on IOS-XE.
- Added parser support for `acm rollback <id>` on IOS-XE.
- Added parser support for `admin show controller fabric health` on IOS-XR.
- Added parser support for `dchal module <module> "mroutepd l3 show"` on NX-OS.
- Added parser support for `dir` on Cisco ASA.
- Added parser support for `dir` on Huawei VRP.
- Added parser support for `display acl all` on Huawei VRP.
- Added parser support for `display ap all` on Huawei VRP.
- Added parser support for `display arp all` on Huawei VRP.
- Added parser support for `display arp brief` on Huawei VRP.
- Added parser support for `display bgp peer verbose` with address family and VPN instance options on Huawei VRP.
- Added parser support for `display bgp peer` with address family and VPN instance options on Huawei VRP.
- Added parser support for `display device`, `display device all`, and `display device card` on Huawei VRP.
- Added parser support for `display eth-trunk` on Huawei VRP.
- Added parser support for `display http server` on Huawei VRP.
- Added parser support for `display interface brief` on Huawei VRP.
- Added parser support for `display interface description` on Huawei VRP.
- Added parser support for `display interface`, `display interface <interface>`, and `display interface gigabitethernet` on Huawei VRP.
- Added parser support for `display ip routing-table verbose` on Huawei VRP.
- Added parser support for `display ip vpn-instance interface` on Huawei VRP.
- Added parser support for `display ip vpn-instance` on Huawei VRP.
- Added parser support for `display ipv6 neighbors` on Huawei VRP.
- Added parser support for `display isis peer` on Huawei VRP.
- Added parser support for `display license verbose` on Huawei VRP.
- Added parser support for `display lldp neighbor` on Huawei VRP.
- Added parser support for `display mac-address` on Huawei VRP.
- Added parser support for `display module-information verbose` on Huawei VRP.
- Added parser support for `display mpls te tunnel` on Huawei VRP.
- Added parser support for `display nat server` on Huawei VRP.
- Added parser support for `display ntp status` on Huawei VRP.
- Added parser support for `display patch-information` on Huawei VRP.
- Added parser support for `display port vlan` on Huawei VRP.
- Added parser support for `display service-set all` on Huawei VRP.
- Added parser support for `display service-set id <id>` on Huawei VRP.
- Added parser support for `display sn license` on Huawei VRP.
- Added parser support for `display snmp-agent community read` and `display snmp-agent community write` on Huawei VRP.
- Added parser support for `display startup` on Huawei VRP.
- Added parser support for `display telnet server status` on Huawei VRP.
- Added parser support for `display temperature` on Huawei VRP.
- Added parser support for `display traffic-filter applied-record` on Huawei VRP.
- Added parser support for `display version` on Huawei VRP.
- Added parser support for `display vlan brief` on Huawei VRP.
- Added parser support for `display vlan` on Huawei VRP.
- Added parser support for `file list <path> detail` on Juniper Junos.
- Added parser support for `file list` on Juniper Junos.
- Added parser support for `hw-module beacon RP <supervisor> status` on IOS-XE.
- Added parser support for `hw-module beacon fan-tray <tray> status` on IOS-XE.
- Added parser support for `hw-module beacon fan-tray status` on IOS-XE.
- Added parser support for `hw-module beacon slot <slot> port <port> status` on IOS-XE.
- Added parser support for `hw-module beacon slot <slot> status` on IOS-XE.
- Added parser support for `hw-module beacon switch <switch> slot <slot> port <port> status` on IOS-XE.
- Added parser support for `interface bonding print detail` on MikroTik RouterOS.
- Added parser support for `interface bridge host print terse` on MikroTik RouterOS.
- Added parser support for `interface ethernet monitor <name> once` on MikroTik RouterOS.
- Added parser support for `interface ethernet poe print` on MikroTik RouterOS.
- Added parser support for `interface ethernet print` on MikroTik RouterOS.
- Added parser support for `interface lte apn print terse` on MikroTik RouterOS.
- Added parser support for `interface print detail` on MikroTik RouterOS.
- Added parser support for `interface print terse` on MikroTik RouterOS.
- Added parser support for `interface vlan print detail` on MikroTik RouterOS.
- Added parser support for `interface wireguard print terse` on MikroTik RouterOS.
- Added parser support for `ip address print` on MikroTik RouterOS.
- Added parser support for `ip arp print terse` on MikroTik RouterOS.
- Added parser support for `ip arp print` on MikroTik RouterOS.
- Added parser support for `ip dhcp-server lease print terse` on MikroTik RouterOS.
- Added parser support for `ip dhcp-server lease print` on MikroTik RouterOS.
- Added parser support for `ip dns cache print terse` on MikroTik RouterOS.
- Added parser support for `ip firewall address-list print terse` on MikroTik RouterOS.
- Added parser support for `ip firewall connection print terse` on MikroTik RouterOS.
- Added parser support for `ip firewall filter print all` on MikroTik RouterOS.
- Added parser support for `ip firewall nat print all` on MikroTik RouterOS.
- Added parser support for `ip hotspot ip-binding print terse` on MikroTik RouterOS.
- Added parser support for `ip neighbor print detail` on MikroTik RouterOS.
- Added parser support for `ip route print detail` on MikroTik RouterOS.
- Added parser support for `ip route print terse` on MikroTik RouterOS.
- Added parser support for `ip route show table all` on Linux.
- Added parser support for `ipv6 neighbor print` on MikroTik RouterOS.
- Added parser support for `log print detail` on MikroTik RouterOS.
- Added parser support for `monitor interface traffic` on Juniper Junos.
- Added parser support for `monitor interface` on IOS-XR.
- Added parser support for `netstat -rn` on Linux.
- Added parser support for `nslookup` on IOS-XE.
- Added parser support for `oam mac-ping` on Nokia SR OS.
- Added parser support for `ping <address> [source <source> repeat <count>]` on IOS-XR.
- Added parser support for `ping <address> count <count>` on Juniper Junos.
- Added parser support for `ping <destination>` and `ping <destination> source <source> count <count>` on NX-OS.
- Added parser support for `ping ipv6` on IOS-XE.
- Added parser support for `ping mpls rsvp <lsp-name>` on Juniper Junos.
- Added parser support for `ping mpls` on IOS-XE.
- Added parser support for `ping` on Cisco ASA.
- Added parser support for `ping` on Cisco FTD.
- Added parser support for `ping` on MikroTik RouterOS.
- Added parser support for `ping` on Nokia SR OS.
- Added parser support for `ps -ef` on Linux.
- Added parser support for `routing bgp peer print status` on MikroTik RouterOS.
- Added parser support for `routing ospf interface print terse` on MikroTik RouterOS.
- Added parser support for `routing ospf neighbor print terse` on MikroTik RouterOS.
- Added parser support for `routing ospf neighbor print` on MikroTik RouterOS.
- Added parser support for `run bash sudo docker images` on NX-OS.
- Added parser support for `run bash sudo docker ps` on NX-OS.
- Added parser support for `service system hypershield connect session ./agwctl policies show` on NX-OS.
- Added parser support for `service system hypershield connect session ./agwctl show_dpu` on NX-OS.
- Added parser support for `show access-list brief` on Cisco ASA.
- Added parser support for `show access-list` on Cisco ASA.
- Added parser support for `show access-session event-logging mac <mac>` on IOS-XE.
- Added parser support for `show alert counters` on IOS and IOS-XE.
- Added parser support for `show alignment` on IOS and IOS-XE.
- Added parser support for `show archive config incremental-diffs <file>` on IOS-XE.
- Added parser support for `show arp` on Cisco ASA.
- Added parser support for `show arp` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show arp` on Juniper Junos.
- Added parser support for `show asp drop` on Cisco ASA.
- Added parser support for `show asp table vpn-context detail` on Cisco ASA.
- Added parser support for `show bfd session address <address> detail` on Juniper Junos.
- Added parser support for `show bfd session address <address> extensive` on Juniper Junos.
- Added parser support for `show bfd session` on Juniper Junos.
- Added parser support for `show bfd sessions` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show bfd summary` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show bgp group brief` on Juniper Junos.
- Added parser support for `show bgp group detail` on Juniper Junos.
- Added parser support for `show bgp group summary` on Juniper Junos.
- Added parser support for `show bgp ipv4 unicast summary` on IOS-XR.
- Added parser support for `show bgp summary instance <instance>` on Juniper Junos.
- Added parser support for `show bgp summary` on Cisco ASA.
- Added parser support for `show bgp vrf all neighbors advertised-routes` on IOS-XR.
- Added parser support for `show boot-partition` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show capability feature monitor <target>` on IOS-XE.
- Added parser support for `show capability feature routing` on IOS and IOS-XE.
- Added parser support for `show chassis alarms` on Juniper Junos.
- Added parser support for `show chassis environment <component>` on Juniper Junos.
- Added parser support for `show chassis environment fpc` on Juniper Junos.
- Added parser support for `show chassis environment routing-engine` on Juniper Junos.
- Added parser support for `show chassis environment` on Juniper Junos.
- Added parser support for `show chassis fabric plane` on Juniper Junos.
- Added parser support for `show chassis fabric summary` on Juniper Junos.
- Added parser support for `show chassis firmware no-forwarding` on Juniper Junos.
- Added parser support for `show chassis fpc detail` on Juniper Junos.
- Added parser support for `show chassis fpc pic-status` on Juniper Junos.
- Added parser support for `show chassis fpc` on Juniper Junos.
- Added parser support for `show chassis hardware detail no-forwarding` on Juniper Junos.
- Added parser support for `show chassis hardware detail` on Juniper Junos.
- Added parser support for `show chassis hardware extensive no-forwarding` on Juniper Junos.
- Added parser support for `show chassis hardware extensive` on Juniper Junos.
- Added parser support for `show chassis pic fpc-slot <fpc-slot> pic-slot <pic-slot>` on Juniper Junos.
- Added parser support for `show chassis power` on Juniper Junos.
- Added parser support for `show chassis routing-engine no-forwarding` on Juniper Junos.
- Added parser support for `show chassis routing-engine` on Juniper Junos.
- Added parser support for `show class-of-service interface <interface>` on Juniper Junos.
- Added parser support for `show cloudexpress applications` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show configuration session summary` on NX-OS.
- Added parser support for `show consistency-checker run-id <id> detail` on IOS-XE.
- Added parser support for `show consistency-checker run-id <id>` on IOS-XE.
- Added parser support for `show context detail` on Cisco ASA.
- Added parser support for `show context` on Cisco ASA.
- Added parser support for `show control connection-history` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show controller fia diagshell <unit> 'l2 show' location <location>` on IOS-XR.
- Added parser support for `show controllers HundredGigE all` on IOS-XR.
- Added parser support for `show controllers fia diagshell <unit> "diag cosq qpair egq map" location <location>` on IOS-XR.
- Added parser support for `show controllers fia diagshell <unit> "diag egr_calendars" location <location>` on IOS-XR.
- Added parser support for `show cpu usage detailed` on Cisco ASA.
- Added parser support for `show crypto gdoi feature ckm` on IOS-XE.
- Added parser support for `show crypto gdoi feature crl-check` on IOS-XE.
- Added parser support for `show crypto gdoi feature cts-sgt` on IOS-XE.
- Added parser support for `show crypto gdoi feature dp-recovery` on IOS-XE.
- Added parser support for `show crypto gdoi feature gdoi-interop-ack` on IOS-XE.
- Added parser support for `show crypto gdoi feature gdoi-mib` on IOS-XE.
- Added parser support for `show crypto gdoi feature gikev2` on IOS-XE.
- Added parser support for `show crypto gdoi feature gm-removal` on IOS-XE.
- Added parser support for `show crypto gdoi feature ip-d3p` on IOS-XE.
- Added parser support for `show crypto gdoi feature long-sa-lifetime` on IOS-XE.
- Added parser support for `show crypto gdoi feature pfs` on IOS-XE.
- Added parser support for `show crypto gdoi feature policy-replace` on IOS-XE.
- Added parser support for `show crypto gdoi feature suite-b` on IOS-XE.
- Added parser support for `show crypto gdoi feature` on IOS-XE.
- Added parser support for `show crypto gdoi gm identifier detail` on IOS-XE.
- Added parser support for `show crypto gdoi gm identifier` on IOS-XE.
- Added parser support for `show crypto gdoi ks coop identifier detail` on IOS-XE.
- Added parser support for `show crypto gdoi ks coop identifier` on IOS-XE.
- Added parser support for `show crypto gdoi ks identifier detail` on IOS-XE.
- Added parser support for `show crypto gdoi ks identifier` on IOS-XE.
- Added parser support for `show crypto ikev1 sa detail` on Cisco ASA.
- Added parser support for `show crypto ikev2 sa` on Cisco ASA.
- Added parser support for `show crypto ipsec sa` on Cisco ASA.
- Added parser support for `show crypto session` on Cisco IOS.
- Added parser support for `show ddos-protection protocols <protocol>` on Juniper Junos.
- Added parser support for `show debug` on IOS-XE.
- Added parser support for `show diagnostic content module <module>` on IOS-XE.
- Added parser support for `show diagnostic content module` on IOS-XE.
- Added parser support for `show eigrp neighbors` on IOS-XR.
- Added parser support for `show fabricpath route` on NX-OS.
- Added parser support for `show failover interface` on Cisco ASA.
- Added parser support for `show failover` on Cisco ASA.
- Added parser support for `show fips status` on NX-OS.
- Added parser support for `show firewall counter filter <filter-name> <counter-name>` on Juniper Junos.
- Added parser support for `show firewall log` on Juniper Junos.
- Added parser support for `show firewall` on Juniper Junos.
- Added parser support for `show forwarding internal trace mfib v4-route-history` on NX-OS.
- Added parser support for `show fqdn debug statistics` on IOS-XE.
- Added parser support for `show hardware internal bigsur all-ports detail` on NX-OS.
- Added parser support for `show hardware internal errors all` on NX-OS.
- Added parser support for `show hardware internal tctrl_usd dpll state` on NX-OS.
- Added parser support for `show hsrp internal event-history debugs` on NX-OS.
- Added parser support for `show hsrp internal event-history errors` on NX-OS.
- Added parser support for `show hsrp internal event-history msgs` on NX-OS.
- Added parser support for `show hw-programmable all` on IOS-XE.
- Added parser support for `show interface <interface> counters` on IOS-XE.
- Added parser support for `show interface detail` on Cisco ASA.
- Added parser support for `show interface ip brief` on Cisco ASA.
- Added parser support for `show interface summary` on Cisco ASA.
- Added parser support for `show interface transceiver` on IOS and IOS-XE.
- Added parser support for `show interface` on Cisco ASA.
- Added parser support for `show interface` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show interfaces <interface> detail` on Juniper Junos.
- Added parser support for `show interfaces descriptions` on Juniper Junos.
- Added parser support for `show interfaces diagnostics optics <interface>` and `show interfaces diagnostics optics` on Juniper Junos.
- Added parser support for `show interfaces extensive`, `show interfaces extensive <interface>`, and `show interfaces <interface> extensive` on Juniper Junos.
- Added parser support for `show interfaces policers <interface>` on Juniper Junos.
- Added parser support for `show interfaces queue <interface>` on Juniper Junos.
- Added parser support for `show interfaces statistics` on Juniper Junos.
- Added parser support for `show interfaces terse` and `show interfaces <interface> terse` on Juniper Junos.
- Added parser support for `show inventory` on Cisco ASA.
- Added parser support for `show ip bgp summary` on IOS-XR.
- Added parser support for `show ip device tracking all` on IOS and IOS-XE.
- Added parser support for `show ip flow toptalkers` on IOS and IOS-XE.
- Added parser support for `show ip igmp interface [vrf <vrf>]` on NX-OS.
- Added parser support for `show ip igmp internal host-proxy sg-cache` on NX-OS.
- Added parser support for `show ip local pool <pool>` on Cisco ASA.
- Added parser support for `show ip msdp peer [vrf <vrf>]` on NX-OS.
- Added parser support for `show ip ospf mpls ldp interface` on IOS-XE.
- Added parser support for `show ip pim rp vrf <vrf>` on NX-OS.
- Added parser support for `show ip pim vrf internal` on NX-OS.
- Added parser support for `show ip routes` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show ipv6 eigrp neighbors` on Cisco IOS.
- Added parser support for `show ipv6 mld snooping groups` on NX-OS.
- Added parser support for `show ipv6 pim interface [<interface>] [vrf <vrf>]` on NX-OS.
- Added parser support for `show ipv6 routers [vrf <vrf>]` on NX-OS.
- Added parser support for `show issu rollback-timer` on IOS-XE.
- Added parser support for `show issu state detail` on IOS-XE.
- Added parser support for `show key chain` on Cisco IOS.
- Added parser support for `show krt state` on Juniper Junos.
- Added parser support for `show l2rib internal permanently-frozen-list` on NX-OS.
- Added parser support for `show l2vpn mac-learning <mac-type> all location <location>` on IOS-XR.
- Added parser support for `show lacp interfaces <interface>` on Juniper Junos.
- Added parser support for `show lacp statistics interfaces <interface>` on Juniper Junos.
- Added parser support for `show ldp database <address>` on Juniper Junos.
- Added parser support for `show ldp database session <address>` on Juniper Junos.
- Added parser support for `show ldp interface <interface> detail` on Juniper Junos.
- Added parser support for `show ldp interface <interface>` on Juniper Junos.
- Added parser support for `show ldp overview` on Juniper Junos.
- Added parser support for `show ldp session <address> detail` on Juniper Junos.
- Added parser support for `show license all` on Cisco ASA.
- Added parser support for `show license tech support` on IOS-XE.
- Added parser support for `show lldp` on Juniper Junos.
- Added parser support for `show log <filename>` on Juniper Junos.
- Added parser support for `show logging process fed internal start last clear switch active` on IOS-XE.
- Added parser support for `show logging process ios module pki level notice` on IOS-XE.
- Added parser support for `show logging process smd <switch> <mode> reverse` on IOS-XE.
- Added parser support for `show logging process smd reverse` on IOS-XE.
- Added parser support for `show logging` on Cisco ASA.
- Added parser support for `show memory debug incremental leaks` on IOS-XE.
- Added parser support for `show memory debug leaks chunks` on IOS-XE.
- Added parser support for `show memory debug leaks` on IOS-XE.
- Added parser support for `show memory platform information` on IOS-XE.
- Added parser support for `show mfib platform evpn bucket location <location>` on IOS-XR.
- Added parser support for `show mld [vrf <vrf>] summary internal` on IOS-XR.
- Added parser support for `show module` on Cisco ASA.
- Added parser support for `show monitor event-trace crypto all detail` on IOS-XE.
- Added parser support for `show monitor event-trace crypto from-boot` on IOS-XE.
- Added parser support for `show monitor event-trace crypto ikev2 event all` on IOS-XE.
- Added parser support for `show monitor event-trace crypto ipsec event all` on IOS-XE.
- Added parser support for `show monitor event-trace crypto ipsec event back <line-range>` on IOS-XE.
- Added parser support for `show monitor event-trace crypto ipsec event latest` on IOS-XE.
- Added parser support for `show monitor event-trace crypto latest detail` on IOS-XE.
- Added parser support for `show monitor event-trace crypto merged <mode> <detail>` on IOS-XE.
- Added parser support for `show monitor event-trace crypto merged <mode> <lines> <detail>` on IOS-XE.
- Added parser support for `show monitor event-trace crypto pki error all` on IOS-XE.
- Added parser support for `show monitor event-trace crypto pki event all` on IOS-XE.
- Added parser support for `show mpls lsp name <lsp-name> extensive` on Juniper Junos.
- Added parser support for `show name` on Cisco ASA.
- Added parser support for `show nameif` on Cisco ASA.
- Added parser support for `show ntp config` on Cisco IOS.
- Added parser support for `show object-group network` on Cisco ASA.
- Added parser support for `show omp peers` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show omp routes` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show omp summary` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show omp tloc-paths` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show omp tlocs` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show orchestrator connections` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show orchestrator reverse-proxy-mapping` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show ospf database <lsa-type> extensive` on Juniper Junos.
- Added parser support for `show ospf database advertising-router <address> extensive` on Juniper Junos.
- Added parser support for `show ospf database advertising-router self detail` on Juniper Junos.
- Added parser support for `show ospf database extensive` on Juniper Junos.
- Added parser support for `show ospf database external extensive` on Juniper Junos.
- Added parser support for `show ospf database lsa-id <lsa-id> detail` on Juniper Junos.
- Added parser support for `show ospf database network lsa-id <lsa-id> detail` on Juniper Junos.
- Added parser support for `show ospf database opaque-area` on Juniper Junos.
- Added parser support for `show ospf database summary` on Juniper Junos.
- Added parser support for `show ospf database` on Juniper Junos.
- Added parser support for `show ospf interface <interface> brief` on Juniper Junos.
- Added parser support for `show ospf interface <interface> detail instance <instance>` on Juniper Junos.
- Added parser support for `show ospf interface <interface> detail` on Juniper Junos.
- Added parser support for `show ospf interface <interface>` on Juniper Junos.
- Added parser support for `show ospf interface brief instance <instance>` on Juniper Junos.
- Added parser support for `show ospf interface brief` on Cisco ASA.
- Added parser support for `show ospf interface brief` on Juniper Junos.
- Added parser support for `show ospf interface detail instance <instance>` on Juniper Junos.
- Added parser support for `show ospf interface detail` on Juniper Junos.
- Added parser support for `show ospf interface extensive` on Juniper Junos.
- Added parser support for `show ospf interface instance <instance>` on Juniper Junos.
- Added parser support for `show ospf interface` on Juniper Junos.
- Added parser support for `show ospf neighbor detail` on Juniper Junos.
- Added parser support for `show ospf neighbor extensive` on Juniper Junos.
- Added parser support for `show ospf neighbor instance all` on Juniper Junos.
- Added parser support for `show ospf neighbor` on Cisco ASA.
- Added parser support for `show ospf overview extensive` on Juniper Junos.
- Added parser support for `show ospf overview` on Juniper Junos.
- Added parser support for `show ospf route <prefix>` on Juniper Junos.
- Added parser support for `show ospf route brief` on Juniper Junos.
- Added parser support for `show ospf route detail` on Juniper Junos.
- Added parser support for `show ospf route network extensive` on Juniper Junos.
- Added parser support for `show ospf statistics` on Juniper Junos.
- Added parser support for `show ospf3 database <lsa-type> advertising-router <address> extensive` on Juniper Junos.
- Added parser support for `show ospf3 database advertising-router <address> extensive` on Juniper Junos.
- Added parser support for `show ospf3 database extensive` on Juniper Junos.
- Added parser support for `show ospf3 database external extensive` on Juniper Junos.
- Added parser support for `show ospf3 database link advertising-router <address> detail` on Juniper Junos.
- Added parser support for `show ospf3 database network detail` on Juniper Junos.
- Added parser support for `show ospf3 database` on Juniper Junos.
- Added parser support for `show ospf3 interface extensive` on Juniper Junos.
- Added parser support for `show ospf3 interface` on Juniper Junos.
- Added parser support for `show ospf3 neighbor detail` on Juniper Junos.
- Added parser support for `show ospf3 neighbor extensive` on Juniper Junos.
- Added parser support for `show ospf3 neighbor instance all` on Juniper Junos.
- Added parser support for `show ospf3 overview extensive` on Juniper Junos.
- Added parser support for `show ospf3 overview` on Juniper Junos.
- Added parser support for `show ospf3 route <prefix>` on Juniper Junos.
- Added parser support for `show ospf3 route network extensive` on Juniper Junos.
- Added parser support for `show parser statistics` on IOS-XE.
- Added parser support for `show pfe route summary` on Juniper Junos.
- Added parser support for `show pfe statistics ip icmp` on Juniper Junos.
- Added parser support for `show pim neighbor` on IOS-XR.
- Added parser support for `show platform hardware cpp active infrastructure exmem statistics user` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fnf record-count asic <asic-num>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> forward last summary` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic abstraction print-resource-handle <handle> <value>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic drops asic <asic-id> slice <slice-id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic drops exceptions` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic register read register-name <reg-name> asic <asic> core <core>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource feature-id-mapping` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource rewrite utilization` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource tcam utilization <asic> slice-id <slice-id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource tcam utilization <asic>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource tcam utilization` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource utilization feature <feature-id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic resource utilization` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic traps npu-traps asic <asic-id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> fwd-asic traps tm-traps asic <asic-id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> npu slot 1 port <port-num> eye_scan` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> npu slot 1 port <port-num> loopback <num>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> npu slot 1 port <port-num> prbs_cmd <num>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> npu slot 1 port <port-num> prbs_polynomial <num>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos dscp-cos counters interface <interface>` and `show platform hardware fed switch <switch> qos dscp-cos counters interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue config interface <interface>` and `show platform hardware fed switch <switch> qos queue config interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue config internal port_type recycle-port port_num all asic <asic_number>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue label2qmap qmap-egress-data interface <interface>` and `show platform hardware fed switch <switch> qos queue label2qmap qmap-egress-data interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats interface <interface> clear` and `show platform hardware fed switch <switch> qos queue stats interface <interface> clear` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats interface <interface>` and `show platform hardware fed switch <switch> qos queue stats interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats internal cpu policer` and `show platform hardware fed switch <switch> qos queue stats internal cpu policer` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats internal port_type punt queue <voq_id>` and `show platform hardware fed switch <switch> qos queue stats internal port_type punt queue <voq_id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats internal port_type recycle-port port_num <port_num> asic <asic>` and `show platform hardware fed switch <switch> qos queue stats internal port_type recycle-port port_num <port_num> asic <asic>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats oq multicast attach` and `show platform hardware fed switch <switch> qos queue stats oq multicast attach` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats oq multicast interface <interface> oq_id <oq_id> clear-on-read` and `show platform hardware fed switch <switch> qos queue stats oq multicast interface <interface> oq_id <oq_id> clear-on-read` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos queue stats oq multicast interface <interface> oq_id <oq_id>` and `show platform hardware fed switch <switch> qos queue stats oq multicast interface <interface> oq_id <oq_id>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos schedule interface <interface>` and `show platform hardware fed switch <switch> qos schedule interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> qos scheduler sdk interface <interface>` and `show platform hardware fed switch <switch> qos scheduler sdk interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> sgacl resource usage` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> sgacl table vlan-mapping <vlan>` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> sgacl table vlan-mapping` on IOS-XE.
- Added parser support for `show platform hardware fed <mode> vlan <num> ingress` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fnf record-count asic <asic-num>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> forward interface <interface> pcap <pcap-path> number <number> flowid <flowid>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> forward last summary` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic abstraction print-resource-handle <handle> <value>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic drops asic <asic-id> slice <slice-id>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic drops asic <asic>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic drops exceptions` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight accsec_client_classification_enablement()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_attachment_circuit` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_eth_port_dense` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_eth_port_special_lkup_order` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_group_details` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_l2_acl_attachment_circuits()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_svi_attachment_circuits` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_table_def()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_table_rules(<acl-oid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight acl_table_statistics()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_ingress_vlan_member_tbl(<files>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_lag_members(<lag-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_lag_status(<lag-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_port_an37_status(<system-port-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_port_anlt_status(<system-port-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_port_err_status(<system-port-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_port_serdes_status(<system-port-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ifm_port_status(<system-port-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ip_source_guard_acl` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ip_source_guard_def` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ipsec_security_association` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ipsec_security_engine` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ipsec_session_oid` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ipsec_tunnels` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ipv4_sgt_mapping(<devid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight ipv6_sgt_mapping(<devid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_attachment_circuit_l2(<port-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_attachment_circuit_l2_detail(<l2-ac-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_attachment_circuit_status()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_mirror_command_erspan(<mirror-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_mirror_command_l2` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_mirror_command_status` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_switch_attachment_circuits(<l2-ac-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2_switch_mac_table` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2m_group_members` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2m_groups` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l2m_routes` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l3m_group_members` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l3m_groups` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l3m_routes` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight l3u_nexthop(<nh-gid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight npl_summary_diff(<files-compare>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight npl_table(<table-name>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight s1_sec_groups_matrix_map_status(<devid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight s1_sgt_mapping_status_v4(<devid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight s1_sgt_mapping_status_v6(<devid>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight s1_trap_status()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sanet_accsec_client_table()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sanet_client_acl` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sanet_client_definition` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sdk_object(<otype>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sdk_objects(<otype>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sgacl_usage_aux(<device-id>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight sgmatrix(<max-asic>)` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_for_us_routes` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_host_routes` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_next_hops` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_ports_detail` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_ports` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_properties()` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic insight vrf_route_table` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic register read register-name <reg-name> asic <asic> core <core>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource asic all cpp-vbin all` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource feature-id-mapping` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource rewrite utilization` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource tcam table nfl_acl format 0` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource tcam table sghash all` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource tcam table sghash asic_no <asic-no>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource tcam utilization <asic>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource tcam utilization` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource utilization feature <feature-id>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic resource utilization` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic traps npu-traps asic <asic-id>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> fwd-asic traps tm-traps asic <asic-id>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> matm macTable` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> dsc_dump` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> eye_scan` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> link_status` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> loopback <num>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> port-info` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> prbs_cmd <num>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> npu slot 1 port <port-num> prbs_polynomial <num>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> sgacl resource usage` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> sgacl table vlan-mapping <vlan>` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> sgacl table vlan-mapping` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> vlan <num> egress` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> vlan <num> ingress` on IOS-XE.
- Added parser support for `show platform hardware fed switch <switch> xcvr <local-port> <phy> <mode-1> <device-num> <page-number> <register> <byte>` on IOS-XE.
- Added parser support for `show platform hardware iomd <iomd> ethernet_controllers phy <phy> histogram` on IOS-XE.
- Added parser support for `show platform hardware qfp <processor> feature firewall memory` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> statistics drop` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg memory` on IOS-XE.
- Added parser support for `show platform hardware qfp active infrastructure exmem statistics` on IOS-XE.
- Added parser support for `show platform hardware slot <slot> serdes statistics internal` on IOS-XE.
- Added parser support for `show platform hardware slot <slot> serdes statistics` on IOS-XE.
- Added parser support for `show platform hardware subslot <subslot> module device "debug macflt show_range <start> <end>"` on IOS-XE.
- Added parser support for `show platform security tam device-info location all` on IOS-XR.
- Added parser support for `show platform software bp crimson content config` on IOS-XE.
- Added parser support for `show platform software bp crimson content oper` on IOS-XE.
- Added parser support for `show platform software bp crimson statistics` on IOS-XE.
- Added parser support for `show platform software dbal smd R0 database all` on IOS-XE.
- Added parser support for `show platform software factory-reset secure log` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib <group> <source> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib <group> <source>` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib <group>` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib count` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib summary` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib vrf <vrf-name> <group> <source> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> mfib vrf <vrf-name> <group> <source>` on IOS-XE.
- Added parser support for `show platform software fed <mode> <ip-type> multicast interface <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> acl counters hardware` on IOS-XE.
- Added parser support for `show platform software fed <mode> acl info summary` on IOS-XE.
- Added parser support for `show platform software fed <mode> acl manager acl-group iif_id <if-id-num>` on IOS-XE.
- Added parser support for `show platform software fed <mode> acl policy` on IOS-XE.
- Added parser support for `show platform software fed <mode> acl usage` on IOS-XE.
- Added parser support for `show platform software fed <mode> etherchannel <port-channel> load-balance mac-addr <src-mac> <dst-mac>` on IOS-XE.
- Added parser support for `show platform software fed <mode> fnf et-analytics-flows` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm interface_name <interface> vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm interface_name <interface>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm interfaces detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm interfaces svi` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm interfaces tunnel` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm interfaces vlan` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm mappings etherchannel` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm mappings gpn` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm mappings l3if-le` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm mappings lpn` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm mappings port-le` on IOS-XE.
- Added parser support for `show platform software fed <mode> ifm mappings` on IOS-XE.
- Added parser support for `show platform software fed <mode> inject packet-capture detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip igmp snooping groups count` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip igmp snooping groups vlan <vlan> count` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip igmp snooping groups vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip igmp snooping summary` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip igmp snooping vlan <vlan> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip igmp snooping vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip mfib vrf <vrf-name> <group> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip mfib vrf <vrf-name> count` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip route vrf <vrf-name>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip route` on IOS-XE.
- Added parser support for `show platform software fed <mode> ip urpf` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipsec counters if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipsec counters if-id all` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 mld snooping groups count` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 mld snooping groups vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 mld snooping summary` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 mld snooping vlan <vlan> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 mld snooping vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 route vrf <vrf-name>` on IOS-XE.
- Added parser support for `show platform software fed <mode> ipv6 route` on IOS-XE.
- Added parser support for `show platform software fed <mode> learning stats` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm adjacencies adjkey <adj-key>` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm adjacencies vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm macTable vlan <vlan> mac <mac> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm macTable vlan <vlan> mac <mac>` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm macTable vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm macTable` on IOS-XE.
- Added parser support for `show platform software fed <mode> matm stats` on IOS-XE.
- Added parser support for `show platform software fed <mode> mpls forwarding label <label> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> mpls ipv4 vrf-name <vn-name> <ip-address>` on IOS-XE.
- Added parser support for `show platform software fed <mode> mpls lspa all` on IOS-XE.
- Added parser support for `show platform software fed <mode> nat acl` on IOS-XE.
- Added parser support for `show platform software fed <mode> nat flows` on IOS-XE.
- Added parser support for `show platform software fed <mode> nat interfaces` on IOS-XE.
- Added parser support for `show platform software fed <mode> nat pools` on IOS-XE.
- Added parser support for `show platform software fed <mode> nat rules` on IOS-XE.
- Added parser support for `show platform software fed <mode> oifset config` on IOS-XE.
- Added parser support for `show platform software fed <mode> oifset` on IOS-XE.
- Added parser support for `show platform software fed <mode> port if_id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> port summary` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> egress npd detailed` and `show platform software fed switch <switch> qos interface <interface> egress npd detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> egress sdk detailed` and `show platform software fed switch <switch> qos interface <interface> egress sdk detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> egress type-queue npd detailed` and `show platform software fed switch <switch> qos interface <interface> egress type-queue npd detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> egress type-queue npi detailed` and `show platform software fed switch <switch> qos interface <interface> egress type-queue npi detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> egress type-queue sdk detailed` and `show platform software fed switch <switch> qos interface <interface> egress type-queue sdk detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> ingress npd detailed` and `show platform software fed switch <switch> qos interface <interface> ingress npd detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> ingress npd` and `show platform software fed switch <switch> qos interface <interface> ingress npd` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> ingress npi detailed` and `show platform software fed switch <switch> qos interface <interface> ingress npi detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> ingress sdk detailed asic <asic>` and `show platform software fed switch <switch> qos interface <interface> ingress sdk detailed asic <asic>` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> ingress sdk detailed` and `show platform software fed switch <switch> qos interface <interface> ingress sdk detailed` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos interface <interface> ingress sdk` and `show platform software fed switch <switch> qos interface <interface> ingress sdk` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos policy target brief` and `show platform software fed switch <switch> qos policy target brief` on IOS-XE.
- Added parser support for `show platform software fed <mode> qos policy target status` and `show platform software fed switch <switch> qos policy target status` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed ipsg if-id <if-id> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed ipsg if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed ipv6sg if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed pm if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed sis-redirect acl all` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed sis-redirect firewall all` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed sis-redirect firewall service-id <service-id> detail` on IOS-XE.
- Added parser support for `show platform software fed <mode> security-fed storm-control if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> sgacl bd-mapping <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> sgacl bd-mapping` on IOS-XE.
- Added parser support for `show platform software fed <mode> sgacl port` on IOS-XE.
- Added parser support for `show platform software fed <mode> sgacl vlan-mapping <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> sgacl vlan-mapping` on IOS-XE.
- Added parser support for `show platform software fed <mode> stp-vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> vp summary interface if_id <interface-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> vp summary vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed <mode> vt all` on IOS-XE.
- Added parser support for `show platform software fed <mode> vt hardware if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> vt if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed <mode> xcvr lpn <lpn-value> link_status` on IOS-XE.
- Added parser support for `show platform software fed active qos policy summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> <snooping-type> snooping groups vlan <vlan> <group> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> ecr exact-route <sourceip> <destinationip> <sourceport> <destinationport> <protocol>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib <group> <source> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib <group> <source>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib <group>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib count` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib vrf <vrf-name> <group> <source> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib vrf <vrf-name> <group> <source>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib vrf <vrf-name> <group> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> mfib vrf <vrf-name> <group>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <ip-type> multicast interface <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> <mode> if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security auth-acl summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security dc-table interface if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security dc-table summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security mac-client-table interface if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security mac-client-table mac <client-mac>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security mac-client-table summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security sec-mac-lrn-table interface if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security sec-mac-lrn-table mac <client-mac>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security sec-mac-lrn-table summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security table interface if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security table mac <client-mac>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security table summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> access-security table usage` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind db detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind db if-id <if-id> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind db interface <interface> feature <feature> dir <dir> detail asic <asic>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind db summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind sdk detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind sdk feature <feature-name> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl bind sdk interface <interface> feature <feature> dir <dir> detail asic <asic>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl info db detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl info db feature <feature-name> summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl info db summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl info sdk detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl man key-profile egress all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl man key-profile ingress all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl man parallel-key-profile egress all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl man parallel-key-profile ingress all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl manager acl-group interface <interface>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl og-pcl` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl sgacl cell <sgt> <dgt>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl sgacl cell all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl statistics events` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> acl` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> cpu-interface` and `show platform software fed <mode> cpu-interface` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> drop packet-capture interfaces-stats` and `show platform software fed <mode> drop packet-capture interfaces-stats` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> drop packet-capture statistics` and `show platform software fed <mode> drop packet-capture statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance ip-fl-nh-port-v6 <source> <destination> <flow-label> <next-header> <src-port> <dst-port>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance ip-fl-nh-v6 <source> <destination> <flow-label> <next-header>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance ip-protocol-port-v4 <source> <destination> <protocol> <src-port> <dst-port>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance ip-protocol-v4 <source> <destination> <protocol>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-addr <src-mac> <dst-mac>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-addr <src-mac>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-ip-fl-nh-port-v6 <src-mac> <source> <destination> <flow-label> <next-header> <src-port> <dst-port>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-ip-fl-nh-v6 <src-mac> <source> <destination> <flow-label> <next-header>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-ip-protocol-port-v4 <src-mac> <source> <destination> <protocol> <src-port> <dst-port>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-ip-protocol-v4 <src-mac> <source> <destination> <protocol>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-vlan-ip-fl-nh-port-v6 <src-mac> <vlan> <source> <destination> <flow-label> <next-header> <src-port> <dst-port>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-vlan-ip-fl-nh-v6 <src-mac> <vlan> <source> <destination> <flow-label> <next-header>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-vlan-ip-protocol-port-v4 <src-mac> <vlan> <source> <destination> <protocol> <src-port> <dst-port>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-vlan-ip-protocol-v4 <src-mac> <vlan> <source> <destination> <protocol>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> etherchannel <port-channel> load-balance mac-vlanid <src-mac> <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf attach-points-dump` and `show platform software fed <mode> fnf attach-points-dump` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf flow-record asic <asic> start-index <index> num-flows <flow>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf flow-table mon-id <mon-id> asic <asic> start-index <start-index> num-flows <num-flows>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf monitor-rules asic 0` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf monitors-dump` and `show platform software fed <mode> fnf monitors-dump` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf profile-maps-dump` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf profiles-dump` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf record-count all-asic` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf record-count asic <asic-num>` and `show platform software fed <mode> fnf record-count asic <asic-num>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> fnf sw-stats-show` and `show platform software fed <mode> fnf sw-stats-show` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interface_name <interface> vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interface_name <interface>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interfaces detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interfaces internal <interface>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interfaces svi` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interfaces tunnel` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm interfaces vlan` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings <ifm-type>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings etherchannel` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings gid <gid-num>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings gpn` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings l3if-le` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings lpn` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings port-le` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ifm mappings` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> inject ios-cause brief` and `show platform software fed <mode> inject ios-cause brief` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip adj <ip-addr> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip adj <ip-addr>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip adj` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip ecr exact-route <sourceip> <destinationip>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping group vlan <vlan> <group> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping group vlan <vlan> <group>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping group` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping groups count` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping groups vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping vlan <vlan> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip igmp snooping vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip mfib vrf <vrf-name> count` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip route <ip-add> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip route <ip-add>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip route summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip route vrf <vrf-name> <ip-add> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip route vrf <vrf-name>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip route` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ip urpf` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipsec counters if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipsec counters if-id all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mfib <group> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mld snooping group` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mld snooping groups count` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mld snooping groups vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mld snooping summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mld snooping vlan <vlan> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 mld snooping vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 route <ip-add> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 route vrf <vrf-name> <ip-add> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 route vrf <vrf-name>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ipv6 route` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> learning stats` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm adjacencies adjkey <adj-key>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm adjacencies vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm adjacencies` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm macTable vlan <vlan> mac <mac> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm macTable vlan <vlan> mac <mac>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm macTable vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm macTable` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> matm stats` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> monitor <session>` and `show platform software fed <mode> monitor <session>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> mpls forwarding label <label> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> mpls ipv4 vrf-name <vn-name> <ip-address>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> mpls lspa all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> mpls rlist summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> nat acl` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> nat flows <flow-based-on> <flow-based-on-value>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> nat flows` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> nat interfaces` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> nat pools` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> nat rules` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset config` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset l2m hash <hash> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset l2m hash <hash>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset l2m` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset l3m hash <hash> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset l3m` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset urid <id> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset urid <id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> oifset` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> pbr info route-map <route-map>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> pbr usage route-map <route-map>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> port if_id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> port summary` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ptp domain` and `show platform software fed <mode> ptp domain` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> ptp interface <interface>` and `show platform software fed <mode> ptp interface <interface>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt acl statistics` and `show platform software fed <mode> punt acl statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt asic-cause brief` and `show platform software fed <mode> punt asic-cause brief` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt cpuq <cpu-q-id>` and `show platform software fed <mode> punt cpuq <cpu-q-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt cpuq brief` and `show platform software fed <mode> punt cpuq brief` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt entries` and `show platform software fed <mode> punt entries` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt ios-cause brief` and `show platform software fed <mode> punt ios-cause brief` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt packet-capture display-filter <key> brief` and `show platform software fed <mode> punt packet-capture display-filter <key> brief` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> punt packet-capture status` and `show platform software fed <mode> punt packet-capture status` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sdm feature` and `show platform software fed <mode> sdm feature` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security dhcp statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed arp if <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed arp statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed arp vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed arp-snoop if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed arp-snoop statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed arp-snoop vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed dhcp vlan <vlan> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed dhcp-snoop vlan <vlan> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed dhcp-snoop vlan vlan-id <vlan-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed ipsg if-id <if-id> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed ipsg if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed ipv6sg if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed pm if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed sis-redirect acl all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed sis-redirect firewall all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed sis-redirect firewall service-id <service-id> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed sisf if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed sisf statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed sisf vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed storm-control if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> security-fed wrclients if_id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl bd-mapping <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl bd-mapping` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl port` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl vlan-mapping <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl vlan-mapping` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> sgacl vlan` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> statistics init` and `show platform software fed <mode> statistics init` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> stp-vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> swc statistics` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vmap all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vp key <iif-id> <vlan-id> detail` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vp summary interface if_id <interface-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vp summary vlan <vlan>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vt all` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vt hardware if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> vt if-id <if-id>` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> wdavc flows` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> wdavc function wdavc_ft_show_all_flows_seg_ui` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> wdavc function wdavc_stile_cp_show_info_ui` on IOS-XE.
- Added parser support for `show platform software fed switch <switch> xcvr lpn <lpn-value> link_status` on IOS-XE.
- Added parser support for `show platform software mcu switch <switch> <processor> snapshot_detail display` on IOS-XE.
- Added parser support for `show platform software mcu switch <switch> <processor> subordinate 0` on IOS-XE.
- Added parser support for `show platform software mcu switch <switch> <processor> version 0` on IOS-XE.
- Added parser support for `show platform software mcu switch <switch> R0 manager 0` on IOS-XE.
- Added parser support for `show platform software memory <process> <hardware> <state> alloc callsite brief` on IOS-XE.
- Added parser support for `show platform software memory <process> <hardware> active <slot> alloc callsite brief` on IOS-XE.
- Added parser support for `show platform software memory <process> RP active alloc callsite` on IOS-XE.
- Added parser support for `show platform software memory <process> RP active alloc type <alloc-type> brief` on IOS-XE.
- Added parser support for `show platform software memory <process> RP active alloc type <alloc-type>` on IOS-XE.
- Added parser support for `show platform software memory <process> RP active brief` on IOS-XE.
- Added parser support for `show platform software memory <process> RP active` on IOS-XE.
- Added parser support for `show platform software memory <process> chassis active <slot> brief` on IOS-XE.
- Added parser support for `show platform software memory <process> chassis active <slot>` on IOS-XE.
- Added parser support for `show platform software memory <process> switch <state> alloc backtrace` on IOS-XE.
- Added parser support for `show platform software memory <process> switch active <slot> alloc backtrace` on IOS-XE.
- Added parser support for `show platform software memory <process> switch active <slot> alloc callsite` on IOS-XE.
- Added parser support for `show platform software memory <process> switch active <slot> alloc type <alloc-type> brief` on IOS-XE.
- Added parser support for `show platform software memory <process> switch active <slot> alloc type <alloc-type>` on IOS-XE.
- Added parser support for `show platform software memory <process> switch active <slot> brief` on IOS-XE.
- Added parser support for `show platform software memory <process> switch active <slot>` on IOS-XE.
- Added parser support for `show platform software memory database fed switch <switch> callsite` and `show platform software memory database fed <mode> callsite` on IOS-XE.
- Added parser support for `show platform software memory database fed switch <switch>` on IOS-XE.
- Added parser support for `show platform software object-manager <processor> <type> pending-ack-update` on IOS-XE.
- Added parser support for `show platform software object-manager <processor> statistics` on IOS-XE.
- Added parser support for `show platform software object-manager <scope> <state> F0 error-object` on IOS-XE.
- Added parser support for `show platform software object-manager <scope> <state> F0 pending-ack-update` on IOS-XE.
- Added parser support for `show platform software object-manager <scope> <state> F0 statistics` on IOS-XE.
- Added parser support for `show platform software object-manager F0 error-object` on IOS-XE.
- Added parser support for `show platform software object-manager F0 pending-ack-update` on IOS-XE.
- Added parser support for `show platform software object-manager FP <state> statistics` on IOS-XE.
- Added parser support for `show platform software object-manager f0 object <object> <identifier>` on IOS-XE.
- Added parser support for `show platform software object-manager switch <state> <processor> active statistics` on IOS-XE.
- Added parser support for `show platform software object-manager switch <state> <processor> statistics` on IOS-XE.
- Added parser support for `show platform software object-manager switch <switch> F0 object <object>` on IOS-XE.
- Added parser support for `show platform software object-manager switch <switch> fp active error` on IOS-XE.
- Added parser support for `show platform software selinux` on IOS-XE.
- Added parser support for `show platform software tdl-database content bp config <mode>` on IOS-XE.
- Added parser support for `show platform summary location all` on IOS-XR.
- Added parser support for `show platform vm` on IOS-XR.
- Added parser support for `show port-channel summary` on Cisco ASA.
- Added parser support for `show rcmd interface event` on IOS-XR.
- Added parser support for `show rcmd isis <instance> event ip-frr` on IOS-XR.
- Added parser support for `show rcmd isis <instance> event prefix <prefix> [last <count>] detail` on IOS-XR.
- Added parser support for `show rcmd isis <instance> event prefix [<prefix>]` on IOS-XR.
- Added parser support for `show rcmd isis <instance> event spf [<run>]` on IOS-XR.
- Added parser support for `show rcmd isis <instance> event spf {last <count>|<run>} detail` on IOS-XR.
- Added parser support for `show rcmd isis <instance> event statistics prefix` on IOS-XR.
- Added parser support for `show rcmd ldp event remote-lfa` on IOS-XR.
- Added parser support for `show rcmd ldp event session` on IOS-XR.
- Added parser support for `show rcmd memory` on IOS-XR.
- Added parser support for `show rcmd node` on IOS-XR.
- Added parser support for `show rcmd process` on IOS-XR.
- Added parser support for `show rcmd server` on IOS-XR.
- Added parser support for `show reboot history` on Cisco SD-WAN (Viptela OS).
- Added parser support for `show resource usage` on Cisco ASA.
- Added parser support for `show route <route> extensive` on Juniper Junos.
- Added parser support for `show route advertising-protocol <protocol> <neighbor> <route> detail` on Juniper Junos.
- Added parser support for `show route advertising-protocol <protocol> <neighbor> [<route>]` on Juniper Junos.
- Added parser support for `show route extensive` on Juniper Junos.
- Added parser support for `show route forwarding-table label <label>` on Juniper Junos.
- Added parser support for `show route forwarding-table summary` on Juniper Junos.
- Added parser support for `show route instance <name>` on Juniper Junos.
- Added parser support for `show route instance detail` on Juniper Junos.
- Added parser support for `show route protocol <protocol> [table <table>] extensive [<destination>]` on Juniper Junos.
- Added parser support for `show route receive-protocol <protocol> <peer> [<target>] extensive` on Juniper Junos.
- Added parser support for `show route receive-protocol <protocol> <peer> [<target>]` on Juniper Junos.
- Added parser support for `show route table <table> [<prefix> [<destination>]]` on Juniper Junos.
- Added parser support for `show route table <table> label-switched-path <name>` on Juniper Junos.
- Added parser support for `show route` on Cisco ASA.
- Added parser support for `show router isis adjacency detail` on Nokia SR OS.
- Added parser support for `show routing [<address>] vrf <vrf>` on NX-OS.
- Added parser support for `show rsvp neighbor detail` on Juniper Junos.
- Added parser support for `show rsvp neighbor` on IOS-XR.
- Added parser support for `show rsvp neighbor` on Juniper Junos.
- Added parser support for `show rsvp session transit` on Juniper Junos.
- Added parser support for `show rsvp session` on Juniper Junos.
- Added parser support for `show sdwan bfd sessions table` on IOS-XE.
- Added parser support for `show service-policy` on Cisco ASA.
- Added parser support for `show services accounting aggregation template template-name <name> extensive` on Juniper Junos.
- Added parser support for `show services accounting errors` on Juniper Junos.
- Added parser support for `show services accounting flow` on Juniper Junos.
- Added parser support for `show services accounting memory` on Juniper Junos.
- Added parser support for `show services accounting status` on Juniper Junos.
- Added parser support for `show services accounting usage` on Juniper Junos.
- Added parser support for `show snmp mib walk system` on Juniper Junos.
- Added parser support for `show snmp statistics` on Juniper Junos.
- Added parser support for `show software authenticity running` on NX-OS.
- Added parser support for `show subsys name <name>` on IOS-XE.
- Added parser support for `show system buffers no-forwarding` on Juniper Junos.
- Added parser support for `show system buffers` on Juniper Junos.
- Added parser support for `show system commit` on Juniper Junos.
- Added parser support for `show system connections` on Juniper Junos.
- Added parser support for `show system core-dumps no-forwarding` on Juniper Junos.
- Added parser support for `show system core-dumps` on Juniper Junos.
- Added parser support for `show system information` on Juniper Junos.
- Added parser support for `show system internal dme candidate-list` on NX-OS.
- Added parser support for `show system internal flash` on NX-OS.
- Added parser support for `show system internal nbm info shm table context` on NX-OS.
- Added parser support for `show system internal processes memory` on NX-OS.
- Added parser support for `show system internal service-acceleration agent status` on NX-OS.
- Added parser support for `show system internal sysmgr service name <process>` on NX-OS.
- Added parser support for `show system internal system internal kernel meminfo` on NX-OS.
- Added parser support for `show system queues no-forwarding` on Juniper Junos.
- Added parser support for `show system queues` on Juniper Junos.
- Added parser support for `show system statistics no-forwarding` on Juniper Junos.
- Added parser support for `show system statistics` on Juniper Junos.
- Added parser support for `show system storage no-forwarding` on Juniper Junos.
- Added parser support for `show system storage` on Juniper Junos.
- Added parser support for `show system uptime no-forwarding` on Juniper Junos.
- Added parser support for `show system users` on Juniper Junos.
- Added parser support for `show ted database <address>` on Juniper Junos.
- Added parser support for `show terminal` on NX-OS.
- Added parser support for `show traffic` on Cisco ASA.
- Added parser support for `show usb0:` on IOS-XE.
- Added parser support for `show version detail no-forwarding` on Juniper Junos.
- Added parser support for `show version detail` on Juniper Junos.
- Added parser support for `show version invoke-on all-routing-engines` on Juniper Junos.
- Added parser support for `show version` on Cisco ASA.
- Added parser support for `show vlan group` on IOS and IOS-XE.
- Added parser support for `show vlan internal info` on NX-OS.
- Added parser support for `show vpn load-balancing` on Cisco ASA.
- Added parser support for `show vpn-sessiondb anyconnect sort inactivity` on Cisco ASA.
- Added parser support for `show vpn-sessiondb anyconnect` on Cisco ASA.
- Added parser support for `show vpn-sessiondb anyconnect` on Cisco FTD.
- Added parser support for `show vpn-sessiondb detail l2l` on Cisco ASA.
- Added parser support for `show vpn-sessiondb summary` on Cisco ASA.
- Added parser support for `show vpn-sessiondb webvpn` on Cisco ASA.
- Added parser support for `show vpn-sessiondb` on Cisco ASA.
- Added parser support for `show wireless tag policy summary` on IOS-XE.
- Added parser support for `show x25 vc` on IOS-XE.
- Added parser support for `show xlate` on Cisco ASA.
- Added parser support for `slot <slot> dpu <dpu> dpctl hs ha peers show` on NX-OS.
- Added parser support for `slot <slot> dpu <dpu> dpctl show flow --summary` on NX-OS.
- Added parser support for `slot <slot> dpu <dpu> quoted "dpctl show flow"` on NX-OS.
- Added parser support for `slot <slot> dpu <dpu> quoted "dpctl show pipeline statistics datapath-assist"` on NX-OS.
- Added parser support for `slot <slot> dpu <dpu> quoted "pdsctl show port statistics"` on NX-OS.
- Added parser support for `snmp community print` on MikroTik RouterOS.
- Added parser support for `snmp get-bulk` on IOS-XE.
- Added parser support for `snmp get` on IOS-XE.
- Added parser support for `system clock print` on MikroTik RouterOS.
- Added parser support for `system identity print` on MikroTik RouterOS.
- Added parser support for `system resource print` on MikroTik RouterOS.
- Added parser support for `system routerboard print` on MikroTik RouterOS.
- Added parser support for `test crypto master-key present` on IOS-XE.
- Added parser support for `test platform hardware fep switch <switch> <slot> dump-statistics` on IOS-XE.
- Added parser support for `test platform software database get-n all ios_oper/<component>` on IOS-XE.
- Added parser support for `test vdsl option <option1> <option2>` on IOS-XE.
- Added parser support for `test vdsl rawcli "basic show summary <number>"` on IOS-XE.
- Added parser support for `tool profile` on MikroTik RouterOS.
- Added parser support for `tool speed-test <address>` on MikroTik RouterOS.
- Added parser support for `top -n 1` on NX-OS.
- Added parser support for `traceroute <address> no-resolve` on Juniper Junos.
- Added parser support for `traceroute ipv6` on IOS-XE.
- Added parser support for `traceroute mpls ipv4` on IOS-XE.
- Added parser support for `traceroute mpls traffic-eng tunnel` on IOS-XE.
- Added parser support for `traceroute` and `traceroute vrf <vrf> <address>` on IOS-XR.
- Added parser support for `user active print` on MikroTik RouterOS.
- Added parser support for `user print` on MikroTik RouterOS.
- Added parser support for `virtual-cable-test` on Huawei VRP.
- Added support for parsing PAN-OS output under the base command name `test security-policy-match`.

### Updated Parsers

- Added controller statistics and topology fields to `show sdwan omp summary` on IOS-XE.
- Added prefix and path totals to `show bgp vrf all neighbors <neighbor> advertised-routes` on IOS-XR.
- Added the destination, echo count, packet size, and timeout to `ping` on IOS-XR.
- Added the last statistics clearing time to IOS-XR `show lpts pifib hardware police location <location>` output.
- Expanded `show system internal kernel meminfo` on NX-OS to include memory usage, allocation, and huge page statistics.

### Core Features

- Added Cisco ASA as a supported operating system.
- Added Huawei VRP platform support.
- Added support for MikroTik RouterOS with the aliases `mikrotik_routeros`, `mikrotik`, and `routeros`.
- MikroTik RouterOS commands can be written with slashes, as in `/ip address print` and `/ip/address/print`.

### Breaking Changes

- On IOS and IOS-XE, abbreviated 50-gigabit interface names are now expanded, so `Fif1/0/41` becomes `FiftyGigabitEthernet1/0/41`.
- On IOS-XE, `show sdwan bfd sessions` now omits unavailable destination ports, timers, multipliers, uptimes, and transition counts.
- On Viptela OS, `show ip route` now omits `status` for paths without status flags.


## 0.18.0 - 2026-12-26

### Upgrading from 0.17.0

This release adds about 2,500 commands, most of them for IOS-XE, and changes the results of the commands below. Pin `muninn-parsers<0.18` if your scripts use them and aren't ready. The entries under Breaking Changes and Fixed Parsers have the details.

#### AS numbers are strings

AS numbers are returned as printed, so a dotted AS number such as `1.100` is kept. Compare them as strings: `"65000"` instead of `65000`.

| Platform | Command | Fields |
|---|---|---|
| IOS, IOS-XE | `show ip bgp neighbors` | `remote_as`, `local_as` |
| IOS | `show ip bgp vpnv4 all neighbors` | `remote_as`, `local_as` |
| IOS-XE | `show bgp neighbors`, `show bgp all neighbors`, `show ip bgp all neighbors`, `show bgp ipv6 unicast neighbors` | `remote_as`, `local_as` |
| IOS-XE | `show bgp summary` | `local_as`, `remote_as` |
| IOS-XE | `show bgp all detail`, `show ip bgp all detail` | `aggregator_as` |

NX-OS `show bgp vrf all all neighbors` returns a string only for a dotted AS number.

#### Moved values

| Platform | Command | Change |
|---|---|---|
| IOS, IOS-XE | `show ip eigrp neighbors` | `autonomous_systems[as].neighbors` instead of `neighbors`, under `vrfs[vrf]` when a VRF is printed |
| IOS-XE | `show ip eigrp neighbors detail`, `show ipv6 eigrp neighbors` | Same as `show ip eigrp neighbors` |
| IOS | `show ip bgp vpnv4 all neighbors` | `vrfs[vrf].neighbors` instead of `neighbors` |
| IOS-XE | `show bgp all neighbors`, `show ip bgp all neighbors` | `vrfs[vrf].neighbors` instead of `neighbors` |
| IOS-XE | `show module` | `switches[switch].modules` instead of `modules` when the CLI prints a table for each switch |
| IOS, IOS-XE | `show lldp neighbors detail` | Neighbors without a chassis ID are keyed by source MAC address |

EIGRP neighbors printed without an AS heading stay under `neighbors`. BGP neighbors printed without a VRF are under `vrfs["default"]`.

#### Fields that can now be missing

Read these with `.get()`, or call `parse_with_nulls()` to get `None` for them.

| Platform | Command | Fields |
|---|---|---|
| IOS, IOS-XE | `show call-home` | Alert group state and description |
| IOS, IOS-XE | `show environment power all` | `status` |
| IOS, IOS-XE | `show lldp neighbors detail` | `chassis_id` |
| IOS-XE | `show device-tracking database` | `age` |
| IOS-XE | `show env fan` | `switches` |
| IOS-XE | `show environment all` | Fan speed and state, sensor readings and units, temperature values |
| IOS-XE | `show ip protocols` | `key_chain` |
| IOS-XE | `show license all`, `show license usage` | `license`, and `license_usage` in `show license all` |
| IOS-XE | `show module` | `modules`, `ports`, `model` |
| IOS-XE | `show power` | `model_no`, `type` |
| IOS-XE | `show redundancy` | `configured_redundancy_mode`, `operating_redundancy_mode` |
| IOS-XE | `show sdwan control local-properties` | vBond peer `port` |
| IOS-XE | `show sdwan omp peers` | `domain_id`, `overlay_id`, `site_id`, `uptime`, `routes` |
| IOS-XE | `show stackwise-virtual link` | `link_status`, `protocol_status` |
| IOS-XR | `show bgp nexthops`, `show bgp all all nexthops` | `status`, `metric`, `notifications`, `last_rib_event`, `event_type` |
| IOS-XR | `show lpts pifib hardware police location <location>` | `burst_ms`, `policer_type`, `default_rate` |
| IOS-XR | `show ospf interface` | `processes` |
| NX-OS | `show bfd neighbors` | Discriminators, hold multiplier, RH/RS, state, VRF and session type |
| NX-OS | `show bgp vrf all all neighbors` | `remote_as`, `peer_index` |
| NX-OS | `show ip bgp`, `show bgp vrf all all` | `table_version`, `router_id`, `weight` |
| NX-OS | `show ip bgp summary`, `show bgp l2vpn evpn summary` | Neighbor fields, `table_version`, `config_peers`, `capable_peers` |
| NX-OS | `show ip eigrp neighbors` | Timers, uptime, queue count and sequence number |
| Nokia SR OS | `show service sap-using` | `ingress_qos`, `egress_qos` |
| Viptela | `show system status` | `filesystem` |

#### Replies without entries

More replies that list nothing raise `EmptyOutputError` or `FeatureNotEnabledError` instead of a plain `ParseError`. IOS-XR `show rip database` raises `EmptyOutputError` instead of returning empty `routes`.

IOS and IOS-XE `show endpoint-tracker` raises `ParseError` for output it doesn't recognize, instead of returning no trackers.

### Added Parsers

- Add support for `show connection name` and its name filter on IOS-XE.
- Add support for `show sdwan app-fwd cflowd statistics` on IOS-XE.
- Add support for `show sdwan app-route sla-class` on IOS-XE.
- Add support for `show sdwan app-route stats` on IOS-XE.
- Add support for `show sdwan appqoe ad-statistics` on IOS-XE.
- Add support for `show sdwan appqoe aoim-statistics` on IOS-XE.
- Add support for `show sdwan appqoe dreopt statistics` on IOS-XE.
- Add support for `show sdwan appqoe dreopt status` on IOS-XE.
- Add support for `show sdwan appqoe flow all` on IOS-XE.
- Add support for `show sdwan appqoe nat-statistics` on IOS-XE.
- Add support for `show sdwan appqoe rm-resources` on IOS-XE.
- Add support for `show sdwan appqoe rm-statistics` on IOS-XE.
- Add support for `show sdwan appqoe service-chain status` on IOS-XE.
- Add support for `show sdwan appqoe service-controllers` on IOS-XE.
- Add support for `show sdwan appqoe status` on IOS-XE.
- Add support for `show sdwan appqoe tcpopt status` on IOS-XE.
- Add support for `show sdwan bfd history` on IOS-XE.
- Add support for `show sdwan control connection-history` on IOS-XE.
- Add support for `show sdwan control summary` on IOS-XE.
- Add support for `show sdwan ipsec inbound-connections` on IOS-XE.
- Add support for `show sdwan ipsec local-sa <tloc-address>` on IOS-XE.
- Add support for `show sdwan ipsec outbound-connections` on IOS-XE.
- Add support for `show sdwan omp peers detail` on IOS-XE.
- Add support for `show sdwan omp tloc-paths` on IOS-XE.
- Add support for `show sdwan omp tlocs` on IOS-XE.
- Add support for `show sdwan policy from-vsmart` on IOS-XE.
- Add support for `show sdwan reboot history` on IOS-XE.
- Add support for `show sdwan system status` on IOS-XE.
- Add support for `show sdwan tunnel sla` on IOS-XE.
- Add support for `show sdwan tunnel statistics` on IOS-XE.
- Add support for `show service-group state` on IOS-XE.
- Add support for `show service-group stats` on IOS-XE.
- Add support for `show service-group traffic-stats` and its group filter on IOS-XE.
- Add support for `show service-insertion type appqoe cluster-summary` on IOS-XE.
- Add support for `show service-insertion type appqoe service-node-group` and its service node group filter on IOS-XE.
- Add support for `show sslproxy statistics` on IOS-XE.
- Add support for `show sslproxy status` on IOS-XE.
- Add support for `show tcpproxy statistics` on IOS-XE.
- Add support for `show tcpproxy status` on IOS-XE.
- Add support for `show tenant <tenant> omp peers` on IOS-XE.
- Add support for `show tenant <tenant> omp routes advertised` on IOS-XE.
- Add support for `show tenant <tenant> omp routes vpn <vpn> advertised` on IOS-XE.
- Added IOS-XE support for `show ipv6 mfib`, including group and source filters, named tables, and verbose output.
- Added `show ip ospf neighbors [vrf <vrf>]` as an alias for `show ip ospf neighbor` on NX-OS.
- Added fixture coverage for named OSPF processes in `show protocols ospf` on IOS-XR.
- Added parser support for `admin show diag chassis` on IOS-XR.
- Added parser support for `authentication display config-mode` on IOS-XE.
- Added parser support for `bash df -h` on Arista EOS.
- Added parser support for `monitor capture <name> stop` on IOS-XE.
- Added parser support for `show <af> rpf <mroute>` on IOS-XE.
- Added parser support for `show <af> rpf vrf <vrf> <mroute>` on IOS-XE.
- Added parser support for `show <filesystem> filesys` on IOS-XE.
- Added parser support for `show aaa cache group <group> all` and `show aaa cache group <group> profile <profile>` on IOS-XE.
- Added parser support for `show aaa common-criteria policy name <policy-name>` on IOS-XE.
- Added parser support for `show aaa dead-criteria radius <address> auth-port <auth-port> acct-port <acct-port>` on IOS-XE.
- Added parser support for `show aaa fqdn all` on IOS-XE.
- Added parser support for `show aaa memory` on IOS-XE.
- Added parser support for `show aaa method-lists` with `accounting`, `authentication`, `authorization`, and `all` on IOS-XE.
- Added parser support for `show aaa sessions` on IOS-XE.
- Added parser support for `show aaa user all` on IOS-XE.
- Added parser support for `show access-list fqdn client` on IOS-XE.
- Added parser support for `show access-lists summary` on NX-OS.
- Added parser support for `show access-lists` on NX-OS.
- Added parser support for `show access-session brief` on IOS-XE.
- Added parser support for `show access-session database interface <interface> details` on IOS-XE.
- Added parser support for `show access-session database interface <interface> policy switch <switch> R0` on IOS-XE.
- Added parser support for `show access-session database interface <interface> policy` on IOS-XE.
- Added parser support for `show access-session database interface <interface> switch <switch> R0` on IOS-XE.
- Added parser support for `show access-session info` and `show access-session info switch <switch> r0` on IOS-XE.
- Added parser support for `show access-session interface <interface> details switch <switch> <rp-slot>` on IOS-XE.
- Added parser support for `show access-session interface <interface> policy switch <switch> R0` on IOS-XE.
- Added parser support for `show access-session interface <interface> policy` on IOS-XE.
- Added parser support for `show access-session interface <interface>` on IOS-XE.
- Added parser support for `show access-session mac <mac> details <rp-slot>` on IOS-XE.
- Added parser support for `show access-session mac <mac> details switch <switch> <rp-slot>` on IOS-XE.
- Added parser support for `show access-session mac <mac> details` on IOS-XE.
- Added parser support for `show access-session mac <mac> interface <interface> details` on IOS-XE.
- Added parser support for `show access-session mac <mac> method <method> details switch <switch> <rp-slot>` on IOS-XE.
- Added parser support for `show access-session mac <mac> method <method> details` on IOS-XE.
- Added parser support for `show access-session mac <mac> policy` on IOS-XE.
- Added parser support for `show access-session mac <mac> switch <switch> R0` on IOS-XE.
- Added parser support for `show access-session method dot1x details` on IOS-XE.
- Added parser support for `show access-session method dot1x interface <interface> details` on IOS-XE.
- Added parser support for `show access-session method dot1x policy` on IOS-XE.
- Added parser support for `show access-session session-id <session-id> details` on IOS-XE.
- Added parser support for `show access-session session-id <session-id> policy` on IOS-XE.
- Added parser support for `show access-session session-id <session-id> switch <switch> <rp-slot>` on IOS-XE.
- Added parser support for `show access-tunnel summary` on IOS-XE.
- Added parser support for `show acm rules` on IOS-XE.
- Added parser support for `show adjacency summary` on IOS-XE.
- Added parser support for `show adjacency tunnel <number> internal` on IOS-XE.
- Added parser support for `show adjacency vlan <vlan> <prefix> link <protocol> detail` on IOS-XE.
- Added parser support for `show alarm profile` on IOS-XE.
- Added parser support for `show alarm settings` on IOS-XE.
- Added parser support for `show ap cdp neighbor` on IOS-XE.
- Added parser support for `show ap cdp neighbors` on IOS.
- Added parser support for `show ap config general` on IOS-XE.
- Added parser support for `show ap dot11 5ghz channel` on IOS-XE.
- Added parser support for `show ap dot11 5ghz summary` on IOS-XE.
- Added parser support for `show ap dot11 dual-band summary` on IOS-XE.
- Added parser support for `show ap image` on IOS-XE.
- Added parser support for `show ap led-brightness-level summary` on IOS-XE.
- Added parser support for `show ap name <name> config general` on IOS-XE.
- Added parser support for `show ap rf-profile summary` on IOS-XE.
- Added parser support for `show ap status` on IOS-XE.
- Added parser support for `show ap summary` on IOS-XE.
- Added parser support for `show ap summary` on IOS.
- Added parser support for `show ap tag summary` on IOS-XE.
- Added parser support for `show app-hosting detail appid <appid>` on IOS-XE.
- Added parser support for `show app-hosting detail` on IOS-XE.
- Added parser support for `show app-hosting infra` on IOS-XE.
- Added parser support for `show app-hosting list` on IOS-XE.
- Added parser support for `show app-hosting resource` on IOS-XE.
- Added parser support for `show archive log config all` on IOS-XE.
- Added parser support for `show archive log config statistics` on IOS-XE.
- Added parser support for `show arp application` on IOS-XE.
- Added parser support for `show authentication sessions database interface <interface> details` on IOS-XE.
- Added parser support for `show authentication sessions database interface <interface> policy switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions database interface <interface> policy` on IOS-XE.
- Added parser support for `show authentication sessions database interface <interface> switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions interface <interface> details switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions interface <interface> policy switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions interface <interface> policy` on IOS-XE.
- Added parser support for `show authentication sessions interface <interface> switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions interface <interface>` on IOS-XE.
- Added parser support for `show authentication sessions mac <mac> details switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions mac <mac> details` on IOS-XE.
- Added parser support for `show authentication sessions mac <mac> interface <interface> details` on IOS-XE.
- Added parser support for `show authentication sessions mac <mac> method <method> details switch <switch> R0` on IOS-XE.
- Added parser support for `show authentication sessions mac <mac> method <method> details` on IOS-XE.
- Added parser support for `show authentication sessions mac <mac> policy` on IOS-XE.
- Added parser support for `show authentication sessions method <method> details` on IOS and IOS-XE.
- Added parser support for `show authentication sessions method <method> interface <interface> details` on IOS-XE.
- Added parser support for `show authentication sessions method <method> policy` on IOS-XE.
- Added parser support for `show authentication sessions session-id <session-id> details` on IOS-XE.
- Added parser support for `show authentication sessions session-id <session-id> policy` on IOS-XE.
- Added parser support for `show authentication sessions session-id <session-id> switch active R0` on IOS-XE.
- Added parser support for `show authentication sessions switch <switch> R0` on IOS-XE.
- Added parser support for `show auto configuration template builtin` and `show auto configuration template builtin <template-name>` on IOS-XE.
- Added parser support for `show auto inst trace` on IOS-XE.
- Added parser support for `show auto install stat` on IOS-XE.
- Added parser support for `show avc sd-service info summary` on IOS-XE.
- Added parser support for `show awips status <mac>` on IOS-XE.
- Added parser support for `show banner motd` on IOS-XE.
- Added parser support for `show beacon all` on IOS-XE.
- Added parser support for `show bfd internal` on IOS-XE.
- Added parser support for `show bfd ipv4 neighbors` on NX-OS.
- Added parser support for `show bfd ipv6 neighbors` on NX-OS.
- Added parser support for `show bfd neighbor detail` on NX-OS.
- Added parser support for `show bfd neighbor` on NX-OS.
- Added parser support for `show bfd summary host` on IOS-XE.
- Added parser support for `show bgp * all summary` on IOS-XE.
- Added parser support for `show bgp <address-family> <prefix> bestpath-compare` on IOS-XR.
- Added parser support for `show bgp <address-family> <prefix> brief` on IOS-XR.
- Added parser support for `show bgp <address-family> labels` with an optional VRF on NX-OS.
- Added parser support for `show bgp <address-family> neighbors <neighbor> advertised-count` on IOS-XR.
- Added parser support for `show bgp <address-family> rd <rd> detail` on IOS-XE.
- Added parser support for `show bgp [<address-family> [vrf <vrf>]] neighbors <neighbor> advertised-routes` on IOS-XE.
- Added parser support for `show bgp [<address-family>] all neighbors <neighbor> advertised-routes` on IOS-XE.
- Added parser support for `show bgp [<address-family>] all neighbors <neighbor> routes` on IOS-XE.
- Added parser support for `show bgp all cluster-ids` on IOS-XE.
- Added parser support for `show bgp all neighbors <neighbor> policy` on IOS-XE.
- Added parser support for `show bgp all neighbors <neighbor> received-routes` on IOS-XE.
- Added parser support for `show bgp egress-engineering` on IOS-XR.
- Added parser support for `show bgp evpn summary` on Arista EOS.
- Added parser support for `show bgp instance <instance> all all neighbors <neighbor> advertised-routes` on IOS-XR.
- Added parser support for `show bgp instance <instance> all all process detail` on IOS-XR.
- Added parser support for `show bgp instance <instance> all all` on IOS-XR.
- Added parser support for `show bgp instance <instance> vrf <vrf> <address-family> neighbors <neighbor> received routes` on IOS-XR.
- Added parser support for `show bgp instance all all all summary` and named instances on IOS-XR.
- Added parser support for `show bgp ipv4 unicast <prefix>` on NX-OS.
- Added parser support for `show bgp ipv4 unicast path-attribute unknown` on NX-OS.
- Added parser support for `show bgp ipv6 unicast <prefix>` on NX-OS.
- Added parser support for `show bgp l2vpn evpn evi <evi> route-type <route-type>` on IOS-XE.
- Added parser support for `show bgp l2vpn evpn evi <evi>` on IOS-XE.
- Added parser support for `show bgp l2vpn evpn route-type <route-type>` on NX-OS.
- Added parser support for `show bgp l2vpn evpn summary` on IOS-XR.
- Added parser support for `show bgp vpnv4 unicast vrf <vrf> neighbors <neighbor> received-routes` on IOS-XE.
- Added parser support for `show bgp vrf <vrf> <address-family> <prefix> detail` on IOS-XR.
- Added parser support for `show bgp vrf <vrf> <address-family> dampening parameters` on NX-OS.
- Added parser support for `show bgp vrf <vrf> <address-family> neighbors <neighbor> advertised-routes` on NX-OS.
- Added parser support for `show bgp vrf <vrf> <address-family> neighbors <neighbor> routes` on NX-OS.
- Added parser support for `show bgp vrf <vrf> <address-family> neighbors` with an optional neighbor address on NX-OS.
- Added parser support for `show bgp vrf <vrf> <address-family> summary` on NX-OS.
- Added parser support for `show bgp vrf <vrf> <address-family>` on NX-OS.
- Added parser support for `show bgp` and `show bgp <address-family>` unicast tables on IOS-XR.
- Added parser support for `show boot-config` on Arista EOS.
- Added parser support for `show boot` on NX-OS.
- Added parser support for `show bootflash:` on IOS-XE.
- Added parser support for `show bridge-domain` and `show bridge-domain <id>` on IOS-XE.
- Added parser support for `show cable modem <address>` on IOS-XE.
- Added parser support for `show cable modem cable <interface>` on IOS-XE.
- Added parser support for `show cable modem rpd <address>` on IOS-XE.
- Added parser support for `show cable modem rpd id <mac>` on IOS-XE.
- Added parser support for `show cable modem rpd name <name>` on IOS-XE.
- Added parser support for `show cable modem` on IOS-XE.
- Added parser support for `show cable rpd <address>` on IOS-XE.
- Added parser support for `show cable rpd <rpd> spectrum-capture-capabilities` on IOS-XE.
- Added parser support for `show cable rpd ipv6`, `show cable rpd <rpd> ipv6`, and `show cable rpd slot <slot> ipv6` on IOS-XE.
- Added parser support for `show cable rpd` on IOS-XE.
- Added parser support for `show cable tdr interface <interface>` on IOS-XE.
- Added parser support for `show cable-diagnostics tdr interface <interface>` on IOS-XE.
- Added parser support for `show call admission statistics detailed` on IOS-XE.
- Added parser support for `show call admission statistics` on IOS-XE.
- Added parser support for `show call-home alert-group` on IOS-XE.
- Added parser support for `show call-home detail` on IOS-XE.
- Added parser support for `show call-home diagnostic-signature` on IOS-XE.
- Added parser support for `show call-home events` on IOS-XE.
- Added parser support for `show call-home mail-server status` on IOS-XE.
- Added parser support for `show call-home profile all` on IOS-XE.
- Added parser support for `show call-home smart-licensing` on IOS-XE.
- Added parser support for `show call-home statistics` on IOS-XE.
- Added parser support for `show call-home version` on IOS-XE.
- Added parser support for `show candidate summary [committed|pending]` on NX-OS.
- Added parser support for `show cce cpdp bindings` on IOS-XE.
- Added parser support for `show cdp entry *` on IOS-XE.
- Added parser support for `show cdp entry <entry>` on IOS-XE.
- Added parser support for `show cdp traffic` on IOS-XE.
- Added parser support for `show cef interface <interface> internal` on IOS-XE.
- Added parser support for `show cef interface <interface>` on IOS-XE.
- Added parser support for `show cef interface [<interface>] policy-statistics [<direction>]` on IOS-XE.
- Added parser support for `show cef interface vlan 1 policy-statistics input` on IOS-XE.
- Added parser support for `show cef path sets summary` on IOS-XE.
- Added parser support for `show cef state capabilities` on IOS-XE.
- Added parser support for `show cef table consistency-check` on IOS-XE.
- Added parser support for `show cef uid` on IOS-XE.
- Added parser support for `show chassis rmi` on IOS-XE.
- Added parser support for `show chassis` on IOS-XE.
- Added parser support for `show checkpoint summary` on NX-OS.
- Added parser support for `show cisp clients` on IOS-XE.
- Added parser support for `show cisp interface <interface>` on IOS-XE.
- Added parser support for `show cisp registrations` on IOS-XE.
- Added parser support for `show class-map type inspect <name>` on IOS-XE.
- Added parser support for `show clns interface` on IOS-XE.
- Added parser support for `show clns is-neighbors detail` on IOS-XE.
- Added parser support for `show clns neighbors detail` on IOS-XE.
- Added parser support for `show clns protocol` on IOS-XE.
- Added parser support for `show clns traffic` on IOS-XE.
- Added parser support for `show cloud-mgmt compatibility` on IOS-XE.
- Added parser support for `show cloud-mgmt config updater` on IOS-XE.
- Added parser support for `show cloud-mgmt migration` on IOS-XE.
- Added parser support for `show consistency-checker service-acceleration vrf <vrf>` and `show consistency-checker service-acceleration vlan <vlan>` on NX-OS.
- Added parser support for `show controller <controller>` on IOS and IOS-XE.
- Added parser support for `show controller VDSL <interface> local` on IOS-XE.
- Added parser support for `show controller VDSL <interface>` on IOS-XE.
- Added parser support for `show controller optics <port> prbs-capability-info` on IOS-XR.
- Added parser support for `show controllers coherentDSP <port>` on IOS-XR.
- Added parser support for `show controllers ethernet-controller <interface> link-status` on IOS-XE.
- Added parser support for `show controllers ethernet-controller <interface> mac` on IOS-XE.
- Added parser support for `show controllers ethernet-controller <interface> phy detail` on IOS-XE.
- Added parser support for `show controllers ethernet-controller <interface> port-info` on IOS-XE.
- Added parser support for `show controllers ethernet-controller <interface> preemption drops` on IOS-XE.
- Added parser support for `show controllers ethernet-controller <interface> preemption handshake` on IOS-XE.
- Added parser support for `show controllers ethernet-controller <interface> preemption stats` on IOS-XE.
- Added parser support for `show controllers npu voq-usage interface <interface> instance <instance> location <location>` on IOS-XR.
- Added parser support for `show controllers optics *` on IOS-XR.
- Added parser support for `show controllers optics <port> appsel active` on IOS-XR.
- Added parser support for `show controllers optics <port> appsel advertised` on IOS-XR.
- Added parser support for `show controllers optics <port> appsel detailed` on IOS-XR.
- Added parser support for `show controllers optics <port> breakout-details` on IOS-XR.
- Added parser support for `show controllers optics <port> db` on IOS-XR.
- Added parser support for `show controllers optics <port> dwdm-carrier-map` on IOS-XR.
- Added parser support for `show controllers optics <port> fec-thresholds` on IOS-XR.
- Added parser support for `show controllers optics <port> observable-info` and `show controllers optics * observable-info` on IOS-XR.
- Added parser support for `show controllers optics <port> prbs-info` on IOS-XR.
- Added parser support for `show controllers power inline module <module>` on IOS-XE.
- Added parser support for `show controllers power inline` on IOS-XE.
- Added parser support for `show controllers` on IOS-XE.
- Added parser support for `show cores` on NX-OS.
- Added parser support for `show crypto autovpn session peerno <peer-number>` on IOS-XE.
- Added parser support for `show crypto autovpn session` on IOS-XE.
- Added parser support for `show crypto call admission statistics` on IOS-XE.
- Added parser support for `show crypto datapath ipv4 snapshot non-zero` on IOS-XE.
- Added parser support for `show crypto eli statistic` on IOS-XE.
- Added parser support for `show crypto eli` on IOS-XE.
- Added parser support for `show crypto entropy status` on IOS-XE.
- Added parser support for `show crypto gdoi detail` on IOS-XE.
- Added parser support for `show crypto gdoi gm dataplan counter` on IOS-XE.
- Added parser support for `show crypto gdoi gm dataplane counters` on IOS-XE.
- Added parser support for `show crypto gdoi gm rekey detail` on IOS-XE.
- Added parser support for `show crypto gdoi gm` on IOS-XE.
- Added parser support for `show crypto gdoi group <group>` on IOS-XE.
- Added parser support for `show crypto gdoi ks acl` on IOS-XE.
- Added parser support for `show crypto gdoi ks coop detail` on IOS-XE.
- Added parser support for `show crypto gdoi ks coop version` on IOS-XE.
- Added parser support for `show crypto gdoi ks detail` on IOS-XE.
- Added parser support for `show crypto gdoi ks members <member>` on IOS-XE.
- Added parser support for `show crypto gdoi ks members summary` on IOS-XE.
- Added parser support for `show crypto gdoi ks members` on IOS-XE.
- Added parser support for `show crypto gdoi ks policy` on IOS-XE.
- Added parser support for `show crypto gdoi ks` on IOS-XE.
- Added parser support for `show crypto gdoi rekey sa detail` on IOS-XE.
- Added parser support for `show crypto gdoi` on IOS-XE.
- Added parser support for `show crypto gkm gm replay` on IOS-XE.
- Added parser support for `show crypto gkm` on IOS-XE.
- Added parser support for `show crypto ikev2 count` on IOS-XE.
- Added parser support for `show crypto ikev2 diagnose error` on IOS-XE.
- Added parser support for `show crypto ikev2 performance` on IOS-XE.
- Added parser support for `show crypto ikev2 policy` on IOS-XE.
- Added parser support for `show crypto ikev2 profile <profile-name>` on IOS-XE.
- Added parser support for `show crypto ikev2 proposal` on IOS-XE.
- Added parser support for `show crypto ikev2 sa local <local> detail` on IOS-XE.
- Added parser support for `show crypto ikev2 sa remote <remote> detail` on IOS-XE.
- Added parser support for `show crypto ikev2 stats exchange` on IOS-XE.
- Added parser support for `show crypto ikev2 stats ext-service` on IOS-XE.
- Added parser support for `show crypto ikev2 stats psh` on IOS-XE.
- Added parser support for `show crypto ikev2 stats reconnect` on IOS-XE.
- Added parser support for `show crypto ikev2 stats timeout` on IOS-XE.
- Added parser support for `show crypto ipsec internal dual` on IOS-XE.
- Added parser support for `show crypto ipsec sa ipv6 detailed` on IOS-XE.
- Added parser support for `show crypto ipsec sa peer <peer> detail` on IOS-XE.
- Added parser support for `show crypto isakmp default policy` on IOS-XE.
- Added parser support for `show crypto isakmp peer <peer>` on IOS-XE.
- Added parser support for `show crypto isakmp performance` on IOS-XE.
- Added parser support for `show crypto isakmp sa <status>` on IOS-XE.
- Added parser support for `show crypto isakmp sa detail` on IOS-XE.
- Added parser support for `show crypto key mypubkey ec <key-name>` on IOS-XE.
- Added parser support for `show crypto key mypubkey ec` on IOS-XE.
- Added parser support for `show crypto mib ipsec flowmib endpoint` on IOS-XE.
- Added parser support for `show crypto mib ipsec flowmib global` on IOS-XE.
- Added parser support for `show crypto mib ipsec flowmib tunnel` on IOS-XE.
- Added parser support for `show crypto pki certificates pem server` on IOS-XE.
- Added parser support for `show crypto pki crls download` on IOS-XE.
- Added parser support for `show crypto pki crls` on IOS-XE.
- Added parser support for `show crypto pki server <server> crl` on IOS-XE.
- Added parser support for `show crypto pki server <server> requests` on IOS-XE.
- Added parser support for `show crypto pki server` on IOS-XE.
- Added parser support for `show crypto pki timer detail` on IOS-XE.
- Added parser support for `show crypto pki trustpoints status` on IOS-XE.
- Added parser support for `show crypto pki trustpool` on IOS-XE.
- Added parser support for `show crypto session local <local> detail` on IOS-XE.
- Added parser support for `show crypto session local <local>` on IOS-XE.
- Added parser support for `show crypto session remote <remote>` on IOS-XE.
- Added parser support for `show crypto sockets internal` on IOS-XE.
- Added parser support for `show crypto sockets` on IOS-XE.
- Added parser support for `show cts ap sgt info <ap-name>` on IOS-XE.
- Added parser support for `show cts credentials` on IOS and IOS-XE.
- Added parser support for `show cts ha sync-status` on IOS-XE.
- Added parser support for `show cts interface all` on NX-OS.
- Added parser support for `show cts interface brief` on NX-OS.
- Added parser support for `show cts interface summary` on IOS-XE.
- Added parser support for `show cts interface` and `show cts interface <interface>` on IOS-XE.
- Added parser support for `show cts keystore` on IOS-XE.
- Added parser support for `show cts policy sgt <sgt>` on IOS-XE.
- Added parser support for `show cts policy-server details all`, `show cts policy-server details active`, and `show cts policy-server details name <server-name>` on IOS-XE.
- Added parser support for `show cts policy-server statistics all`, `show cts policy-server statistics active`, and `show cts policy-server statistics name <server-name>` on IOS-XE.
- Added parser support for `show cts provisioning queue` on IOS-XE.
- Added parser support for `show cts rbacl` on IOS-XE.
- Added parser support for `show cts role-based counters` on IOS-XE.
- Added parser support for `show cts role-based sgt-map <ip>` and `show cts role-based sgt-map vrf <vrf> <ip>` on IOS-XE.
- Added parser support for `show cts server-list` on IOS-XE.
- Added parser support for `show cts sxp export-import-group <role> detailed` on IOS-XE.
- Added parser support for `show cts sxp sgt-map brief` and `show cts sxp sgt-map vrf <vrf> brief` on IOS-XE.
- Added parser support for `show cts sxp sgt-map` and `show cts sxp sgt-map vrf <vrf>` on IOS-XE.
- Added parser support for `show cts wireless profile policy <policy>` on IOS-XE.
- Added parser support for `show cts` on IOS-XE.
- Added parser support for `show dampening interface` on NX-OS.
- Added parser support for `show device classifier attached detail` on IOS-XE.
- Added parser support for `show device classifier attached interface <interface> detail` on IOS-XE.
- Added parser support for `show device classifier attached interface <interface>` on IOS-XE.
- Added parser support for `show device classifier attached mac-address <mac-address>` on IOS-XE.
- Added parser support for `show device classifier profile type custom` on IOS-XE.
- Added parser support for `show device-sensor cache all`, `show device-sensor cache interface <interface>`, and `show device-sensor cache mac <mac-address>` on IOS-XE.
- Added parser support for `show device-sensor details` on IOS-XE.
- Added parser support for `show device-tracking anchors vlan <vlan>` on IOS-XE.
- Added parser support for `show device-tracking anchors` on IOS-XE.
- Added parser support for `show device-tracking capture-policy interface <interface>` on IOS-XE.
- Added parser support for `show device-tracking capture-policy vlan <vlan>` on IOS-XE.
- Added parser support for `show device-tracking capture-policy` on IOS-XE.
- Added parser support for `show device-tracking counters interface <interface>` on IOS-XE.
- Added parser support for `show device-tracking counters vlan <vlan>` on IOS-XE.
- Added parser support for `show device-tracking database details` on IOS-XE.
- Added parser support for `show device-tracking database interface <interface> details` on IOS-XE.
- Added parser support for `show device-tracking database mac <mac> details` on IOS-XE.
- Added parser support for `show device-tracking database mac <mac>` on IOS-XE.
- Added parser support for `show device-tracking database mac details` on IOS-XE.
- Added parser support for `show device-tracking database mac` on IOS-XE.
- Added parser support for `show device-tracking database vlan <vlan> details` on IOS-XE.
- Added parser support for `show device-tracking events` on IOS-XE.
- Added parser support for `show device-tracking features` on IOS-XE.
- Added parser support for `show device-tracking messages detailed <number>` on IOS-XE.
- Added parser support for `show device-tracking messages` on IOS-XE.
- Added parser support for `show device-tracking policies` on IOS-XE.
- Added parser support for `show device-tracking policy <policy-name>` on IOS-XE.
- Added parser support for `show dhcp <ip-type> <mode> interface <interface>` on IOS-XR.
- Added parser support for `show dhcp vrf <vrf> <ip-type> <mode> statistics` on IOS-XR.
- Added parser support for `show dhcp-server-tracking database detail` on IOS-XE.
- Added parser support for `show dhcp-server-tracking database` on IOS-XE.
- Added parser support for `show diag details` on IOS-XR.
- Added parser support for `show diag subslot <subslot> eeprom detail` on IOS-XE.
- Added parser support for `show diag subslot <subslot> eeprom` on IOS-XE.
- Added parser support for `show diagnostic content module <module>` on NX-OS.
- Added parser support for `show diagnostic description module <module> test all` on IOS-XE.
- Added parser support for `show diagnostic events` on IOS-XE.
- Added parser support for `show diagnostic post` on IOS-XE.
- Added parser support for `show diagnostic result module <module> test <test> detail` on NX-OS.
- Added parser support for `show diagnostic result switch <switch> module <module> test <test> detail` on IOS-XE.
- Added parser support for `show diagnostic result switch <switch> test <test> detail` on IOS-XE.
- Added parser support for `show dlep config <interface>` on IOS-XE.
- Added parser support for `show dlep neighbors <interface>` on IOS-XE.
- Added parser support for `show dlep neighbors` on IOS-XE.
- Added parser support for `show dmvpn ipv6 [interface <interface>]` on IOS-XE.
- Added parser support for `show dockerbox status` on NX-OS.
- Added parser support for `show dot1x all count` on IOS-XE.
- Added parser support for `show dot1x all details` on NX-OS.
- Added parser support for `show dot1x all statistics` on IOS-XE.
- Added parser support for `show dot1x all statistics` on NX-OS.
- Added parser support for `show dot1x all summary` on IOS-XE.
- Added parser support for `show dot1x all summary` on NX-OS.
- Added parser support for `show dot1x interface <interface> statistics` on IOS-XE.
- Added parser support for `show drops history qfp clear` on IOS-XE.
- Added parser support for `show drops history qfp` on IOS-XE.
- Added parser support for `show eee capabilities interface <interface>` on IOS-XE.
- Added parser support for `show eee status interface <interface>` on IOS-XE.
- Added parser support for `show eigrp address-family ipv6 vrf <vrf> <asn> neighbors <interface>` on IOS-XE.
- Added parser support for `show env all` on IOS-XE.
- Added parser support for `show env rps` on IOS-XE.
- Added parser support for `show env temperature status` on IOS-XE.
- Added parser support for `show environment alarm-contact` on IOS-XE.
- Added parser support for `show environment power detail` on NX-OS.
- Added parser support for `show environment stack` and `show env stack` on IOS-XE.
- Added parser support for `show errdisable recovery` on NX-OS.
- Added parser support for `show esmc interface <interface> detail` on IOS-XE.
- Added parser support for `show esmc interface <interface>` on IOS-XE.
- Added parser support for `show etherchannel <group> detail` on IOS-XE.
- Added parser support for `show etherchannel <group> port-channel` on IOS-XE.
- Added parser support for `show etherchannel protocol` on IOS-XE.
- Added parser support for `show etherchannel swport load-balance` on IOS-XE.
- Added parser support for `show ethernet cfm efd meps` on IOS-XE.
- Added parser support for `show ethernet cfm maintenance-points remote detail` on IOS-XE.
- Added parser support for `show ethernet cfm peer meps` on IOS-XR.
- Added parser support for `show ethernet cfm statistics` on IOS-XE.
- Added parser support for `show ethernet ring <ring> brief` on IOS-XE.
- Added parser support for `show ethernet ring g8032 port status interface <interface>` on IOS-XE.
- Added parser support for `show ethernet ring g8032 port status` on IOS-XE.
- Added parser support for `show ethernet service instance detail` and its interface and instance ID filters on IOS-XE.
- Added parser support for `show ethernet service instance stats` and its interface filter on IOS-XE.
- Added parser support for `show ethernet service instance summary` on IOS-XE.
- Added parser support for `show ethernet service instance` on IOS-XE.
- Added parser support for `show ethernet-switching interfaces` on Juniper Junos.
- Added parser support for `show ethernet-switching table` on Juniper Junos.
- Added parser support for `show event manager environment` on IOS-XR.
- Added parser support for `show event manager policy available [<policy-type>]` on IOS-XR.
- Added parser support for `show event manager policy registered [<policy-type>]` on IOS-XR.
- Added parser support for `show evpn ethernet-segment private` on IOS-XR.
- Added parser support for `show evpn group` on IOS-XR.
- Added parser support for `show evpn internal-id detail` on IOS-XR.
- Added parser support for `show evpn internal-id` on IOS-XR.
- Added parser support for `show evpn internal-label detail [location <location>]` on IOS-XR.
- Added parser support for `show fabric ap summary` on IOS-XE.
- Added parser support for `show fabric multicast ipv4 mroute vrf <vrf>` and `show fabric multicast ipv4 mroute` on NX-OS.
- Added parser support for `show fabric multicast ipv4 sa-ad-route vrf <vrf>` and `show fabric multicast ipv4 sa-ad-route` on NX-OS.
- Added parser support for `show fabricpath isis adjacency` on NX-OS.
- Added parser support for `show facility-alarm relay major` on IOS-XE.
- Added parser support for `show facility-alarm status` on IOS-XE.
- Added parser support for `show fcs-threshold` on IOS-XE.
- Added parser support for `show fex <id>` on NX-OS.
- Added parser support for `show fex` on NX-OS.
- Added parser support for `show file descriptors detail` on IOS-XE.
- Added parser support for `show file information <file>` on IOS-XE.
- Added parser support for `show fips authorization-key` on IOS-XE.
- Added parser support for `show fips status` on IOS-XE.
- Added parser support for `show firmware version all` on IOS-XE.
- Added parser support for `show firmware version fantray` on IOS-XE.
- Added parser support for `show flow exporter statistics` and `show flow exporter <name> statistics` on IOS-XE.
- Added parser support for `show flow interface` on IOS-XE.
- Added parser support for `show flow monitor <name> cache filter <field> <direction> <interface> sort highest <sort-field> <sort-direction> [top] <top>` on IOS-XE.
- Added parser support for `show flow monitor <name> cache filter <source-family> source address <source> <destination-family> destination address <destination> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache filter interface <direction> <interface> ipv4 <endpoint> address <address>` on IOS-XE.
- Added parser support for `show flow monitor <name> cache format record` on IOS-XE.
- Added parser support for `show flow monitor <name> cache format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort <order> datalink <protocol> [<endpoint> address] <direction> top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] counter <counter> [<layer>] long top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] datalink <protocol> [priority | vlan <direction>] top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] flow direction top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] ipv4 <feature> [address] top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] ipv6 <feature> [address] top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] timestamp absolute <time> top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort [<order>] transport (tcp flags | <port>) top <top> format table` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort application name top <top>` on IOS-XE.
- Added parser support for `show flow monitor <name> cache sort connection <side> counter bytes network long top <top>` on IOS-XE.
- Added parser support for `show flow monitor <name> statistics` on IOS-XE.
- Added parser support for `show flow monitor all` on IOS-XE.
- Added parser support for `show flow record <name>` on IOS-XE.
- Added parser support for `show flow record` on IOS-XE.
- Added parser support for `show flow rtp errors active ipv4` on NX-OS.
- Added parser support for `show flowcontrol interface <interface>` on IOS-XE.
- Added parser support for `show forwarding adjacency` on NX-OS.
- Added parser support for `show forwarding distribution ipv6 multicast route` on NX-OS.
- Added parser support for `show forwarding distribution multicast route` with an optional VRF on NX-OS.
- Added parser support for `show forwarding ipv4 recursive` on NX-OS.
- Added parser support for `show forwarding ipv4 route` on NX-OS.
- Added parser support for `show forwarding ipv4` with an optional VRF on NX-OS.
- Added parser support for `show forwarding route <prefix> detail module <module>` on NX-OS.
- Added parser support for `show forwarding route ipsg [max-display-count <count>] [module <module>] vrf <vrf>` on NX-OS.
- Added parser support for `show forwarding route summary` on NX-OS.
- Added parser support for `show fqdn database fqdn <fqdn>` on IOS-XE.
- Added parser support for `show fqdn database statistics` on IOS-XE.
- Added parser support for `show fqdn database` on IOS-XE.
- Added parser support for `show fqdn packet statistics` on IOS-XE.
- Added parser support for `show fqdn summary` on IOS-XE.
- Added parser support for `show frequency synchronization interfaces brief` on IOS-XR.
- Added parser support for `show glbp brief` on IOS-XE.
- Added parser support for `show gnxi state detail` on IOS-XE.
- Added parser support for `show group-policy traffic-steering counters` on IOS-XE.
- Added parser support for `show group-policy traffic-steering entries` on IOS-XE.
- Added parser support for `show group-policy traffic-steering permissions` on IOS-XE.
- Added parser support for `show group-policy traffic-steering policy sgt` on IOS-XE.
- Added parser support for `show grpc gnmi service statistics` on NX-OS.
- Added parser support for `show hardware hardware-led-state` on IOS-XE.
- Added parser support for `show hardware led port <port> <mode>` on IOS-XE.
- Added parser support for `show hardware led port <port>` on IOS-XE.
- Added parser support for `show hardware led` and `show hardware led <stack> <switch-num>` on IOS-XE.
- Added parser support for `show hardware profile forwarding-mode` on NX-OS.
- Added parser support for `show hostname` on NX-OS.
- Added parser support for `show hsr ring allowed-vlan` on IOS-XE.
- Added parser support for `show hsr ring detail` on IOS-XE.
- Added parser support for `show hsr ring multicast-filter-drop` on IOS-XE.
- Added parser support for `show hsr ring multicast-filter` on IOS-XE.
- Added parser support for `show hsr ring vlan-filter-drop-count` on IOS-XE.
- Added parser support for `show hsrp bfd` on IOS-XR.
- Added parser support for `show hsrp statistics` on IOS-XR.
- Added parser support for `show hw-module <filesystem> security-lock status` on IOS-XE.
- Added parser support for `show hw-module slot <slot> port-group mode` on IOS-XE.
- Added parser support for `show hw-module subslot <subslot> attribute` on IOS-XE.
- Added parser support for `show hw-module subslot <subslot> entity` on IOS-XE.
- Added parser support for `show hw-module subslot <subslot> oir` on IOS-XE.
- Added parser support for `show hw-module subslot <subslot> transceiver <transceiver> status` on IOS-XE.
- Added parser support for `show hw-module usbflash1 security status` and `show hw-module usbflash1 switch <switch> security status` on IOS-XE.
- Added parser support for `show hw_module subslot <subslot> transceiver <transceiver> status` on IOS-XE.
- Added parser support for `show icam scale multicast-routing` on NX-OS.
- Added parser support for `show idb` on IOS-XE.
- Added parser support for `show idprom all eeprom` on IOS-XE.
- Added parser support for `show idprom all` on IOS-XE.
- Added parser support for `show idprom fan-tray <tray> eeprom detail` on IOS-XE.
- Added parser support for `show idprom interface <interface>` on IOS-XE.
- Added parser support for `show idprom supervisor eeprom detail` on IOS-XE.
- Added parser support for `show idprom switch <switch> fan-tray <tray> eeprom detail` on IOS-XE.
- Added parser support for `show idprom tan switch <switch>` on IOS-XE.
- Added parser support for `show idprom tan switch all` on IOS-XE.
- Added parser support for `show im dampening interface <interface>` on IOS-XR.
- Added parser support for `show im dampening` on IOS-XR.
- Added parser support for `show im database brief location <location>` on IOS-XR.
- Added parser support for `show incompatibility nxos <image>` on NX-OS.
- Added parser support for `show install active` on IOS-XE.
- Added parser support for `show install active` on NX-OS.
- Added parser support for `show install all status` on NX-OS.
- Added parser support for `show install committed` on IOS-XE.
- Added parser support for `show install inactive` on IOS-XE.
- Added parser support for `show install package <file-path>` on IOS-XE.
- Added parser support for `show install rollback id <rollback-id>` on IOS-XE.
- Added parser support for `show install uncommitted` on IOS-XE.
- Added parser support for `show install version all` on IOS-XE.
- Added parser support for `show install version summary` on IOS-XE.
- Added parser support for `show install version value <value>` on IOS-XE.
- Added parser support for `show interface <interface> counters brief` on NX-OS.
- Added parser support for `show interface <interface> counters` on NX-OS.
- Added parser support for `show interface <interface> etherchannel` on IOS-XE.
- Added parser support for `show interface <interface> human-readable` on IOS-XE.
- Added parser support for `show interface <interface> platform` on IOS-XE.
- Added parser support for `show interface <interface> vlan mapping` on IOS-XE.
- Added parser support for `show interface [<interface>] detail` on IOS-XR.
- Added parser support for `show interface all` on Palo Alto PAN-OS.
- Added parser support for `show interface breakout` on NX-OS.
- Added parser support for `show interface counters errors` on NX-OS.
- Added parser support for `show interface counters table` on NX-OS.
- Added parser support for `show interface sparse` on IOS-XR.
- Added parser support for `show interface status err-disabled` on NX-OS.
- Added parser support for `show interface summary vlan` on IOS-XE.
- Added parser support for `show interface summary` on IOS-XR.
- Added parser support for `show interfaces <interface> counter etherchannel` on IOS-XE.
- Added parser support for `show interfaces <interface> counters` on IOS-XE.
- Added parser support for `show interfaces <interface> flowcontrol` on IOS-XE.
- Added parser support for `show interfaces <interface> mac-accounting` on IOS-XE.
- Added parser support for `show interfaces <interface> stat` on IOS-XE.
- Added parser support for `show interfaces <tunnel> counters protocol status` on IOS-XE.
- Added parser support for `show interfaces accounting` and `show interfaces <interface> accounting` on IOS-XE.
- Added parser support for `show interfaces capabilities` and `show interfaces <interface> capabilities` on IOS-XE.
- Added parser support for `show interfaces mtu` and `show interfaces <interface> mtu` on IOS-XE.
- Added parser support for `show interfaces private-vlan mapping` on IOS-XE.
- Added parser support for `show interfaces transceiver hardware` on Arista EOS.
- Added parser support for `show interfaces transceiver module <module>` on IOS-XE.
- Added parser support for `show interfaces transceiver properties` on IOS-XE.
- Added parser support for `show interfaces transceiver supported-list` on IOS-XE.
- Added parser support for `show inventory "<name>"` on IOS-XE.
- Added parser support for `show inventory OID` on IOS-XE.
- Added parser support for `show inventory vendor-type` on IOS-XR.
- Added parser support for `show iox-service` on IOS-XE.
- Added parser support for `show ip access-list <acl>` on IOS-XE.
- Added parser support for `show ip access-lists <acl> dump-reflexive` on IOS-XE.
- Added parser support for `show ip adjacency` on NX-OS.
- Added parser support for `show ip admission cache` on IOS-XE.
- Added parser support for `show ip aliases default-vrf` on IOS-XE.
- Added parser support for `show ip aliases` on IOS-XE.
- Added parser support for `show ip arp detail` on NX-OS.
- Added parser support for `show ip arp inspection interfaces <interface>` on IOS-XE.
- Added parser support for `show ip arp inspection log` on IOS-XE.
- Added parser support for `show ip arp inspection statistics vlan <vlan>` on IOS-XE.
- Added parser support for `show ip arp statistics` on NX-OS.
- Added parser support for `show ip arp summary` on IOS-XE.
- Added parser support for `show ip bgp <address-family> all detail`, `show ip bgp <address-family> vrf <vrf> detail`, `show ip bgp <address-family> rd <rd> detail`, and `show ip bgp <address-family> rd <rd> <route>` on IOS-XE.
- Added parser support for `show ip bgp <address-family> all label` on IOS-XE.
- Added parser support for `show ip bgp <address-family> mdt vrf <vrf>` on IOS-XE.
- Added parser support for `show ip bgp <prefix>` on IOS-XR.
- Added parser support for `show ip bgp [<address-family>] all neighbors <neighbor> routes` on IOS-XE.
- Added parser support for `show ip bgp all dampening parameters` on IOS-XE.
- Added parser support for `show ip bgp l2vpn evpn [evi <evi>] detail`, route-type listings, and individual EVPN routes on IOS-XE.
- Added parser support for `show ip bgp neighbors <neighbor> received prefix-filter` on IOS-XE.
- Added parser support for `show ip bgp template peer-policy [<template>]` on IOS-XE.
- Added parser support for `show ip bgp template peer-session [<template>]` on IOS-XE.
- Added parser support for `show ip cef detail` on IOS and IOS-XE and `show ip cef [vrf <vrf>] <prefix> detail` on IOS-XE.
- Added parser support for `show ip cef exact-route <source> <destination>` on IOS-XE.
- Added parser support for `show ip cef internal` and `show ip cef [vrf <vrf>] <ip> internal` on IOS-XE.
- Added parser support for `show ip community-list` on NX-OS.
- Added parser support for `show ip dhcp conflict` on IOS-XE.
- Added parser support for `show ip dhcp database` on IOS-XE.
- Added parser support for `show ip dhcp excluded-addresses all`, `show ip dhcp excluded-addresses vrf <vrf>`, and `show ip dhcp excluded-addresses pool <pool>` on IOS-XE.
- Added parser support for `show ip dhcp import` on IOS-XE.
- Added parser support for `show ip dhcp relay address` on NX-OS.
- Added parser support for `show ip dhcp relay statistics interface vlan <vlan>` on NX-OS.
- Added parser support for `show ip dhcp sip session detail` on IOS-XE.
- Added parser support for `show ip dhcp snooping binding [interface <interface>] [vlan <vlan>] dynamic evpn` on NX-OS.
- Added parser support for `show ip dhcp snooping binding [interface <interface>] [vlan <vlan>] dynamic` on NX-OS.
- Added parser support for `show ip dhcp snooping binding [interface <interface>] [vlan <vlan>] static evpn` on NX-OS.
- Added parser support for `show ip dhcp snooping binding [interface <interface>] [vlan <vlan>] static` on NX-OS.
- Added parser support for `show ip dhcp snooping database detail` on IOS-XE.
- Added parser support for `show ip dhcp snooping statistics detail` on IOS-XE.
- Added parser support for `show ip dhcp snooping statistics` on NX-OS.
- Added parser support for `show ip dhcp snooping track server` on IOS-XE.
- Added parser support for `show ip dns view` on IOS-XE.
- Added parser support for `show ip eigrp neighbors detail vrf <vrf>` on NX-OS.
- Added parser support for `show ip eigrp neighbors vrf <vrf>` on NX-OS.
- Added parser support for `show ip eigrp topology` on NX-OS.
- Added parser support for `show ip http server all` on IOS-XE.
- Added parser support for `show ip http server secure status` on IOS-XE.
- Added parser support for `show ip igmp groups detail` and `show ip igmp vrf <vrf> groups detail` on IOS and IOS-XE.
- Added parser support for `show ip igmp groups` on NX-OS.
- Added parser support for `show ip igmp interface vrf all` on NX-OS.
- Added parser support for `show ip igmp local-groups vrf <vrf>` on NX-OS.
- Added parser support for `show ip igmp membership` on IOS-XE.
- Added parser support for `show ip igmp snooping detail` on IOS-XE.
- Added parser support for `show ip igmp snooping groups vlan <vlan> <group> hosts` on IOS-XE.
- Added parser support for `show ip igmp snooping groups vlan <vlan> <group> sources` on IOS-XE.
- Added parser support for `show ip igmp snooping groups vlan <vlan> <group>` on IOS-XE.
- Added parser support for `show ip igmp snooping groups vlan <vlan> count` on IOS-XE.
- Added parser support for `show ip igmp snooping groups` on NX-OS.
- Added parser support for `show ip igmp snooping mrouter vlan <vlan>` on IOS-XE.
- Added parser support for `show ip igmp snooping mrouter` on IOS-XE.
- Added parser support for `show ip igmp snooping querier vlan <vlan> detail` on IOS-XE.
- Added parser support for `show ip igmp snooping querier` on IOS-XE.
- Added parser support for `show ip igmp snooping vlan <vlan>` on IOS-XE.
- Added parser support for `show ip igmp snooping` on NX-OS.
- Added parser support for `show ip igmp ssm-mapping <group>` on IOS-XE.
- Added parser support for `show ip igmp ssm-mapping` on IOS-XE.
- Added parser support for `show ip igmp vrf <vrf> ssm-mapping <group>` on IOS-XE.
- Added parser support for `show ip interface [<interface>] vrf <vrf>` on NX-OS for named VRFs and `all`.
- Added parser support for `show ip interface brief vrf all` on NX-OS.
- Added parser support for `show ip interface` on NX-OS.
- Added parser support for `show ip lisp instance-id <instance-id> forwarding state` on IOS-XE.
- Added parser support for `show ip mfib active` on IOS-XE.
- Added parser support for `show ip mfib count` on IOS-XE.
- Added parser support for `show ip mfib status` on IOS-XE.
- Added parser support for `show ip mfib summary` on IOS-XE.
- Added parser support for `show ip mfib vrf <vrf> active` on IOS-XE.
- Added parser support for `show ip mfib vrf <vrf> summary` on IOS-XE.
- Added parser support for `show ip mrib route summary` on IOS-XE.
- Added parser support for `show ip mrib route` on IOS-XE.
- Added parser support for `show ip mrm int` on IOS-XE.
- Added parser support for `show ip mrm status` on IOS-XE.
- Added parser support for `show ip mroute <group> <source> source-tree vrf all` on NX-OS.
- Added parser support for `show ip mroute detail` on NX-OS.
- Added parser support for `show ip mroute shared-tree vrf all` on NX-OS.
- Added parser support for `show ip mroute sr <group>` on NX-OS.
- Added parser support for `show ip mroute sr umnat` on NX-OS.
- Added parser support for `show ip mroute static` on IOS-XE.
- Added parser support for `show ip mroute summary` on NX-OS.
- Added parser support for `show ip mroute vrf <vrf> static` on IOS-XE.
- Added parser support for `show ip mroute vrf all` and `show ip mroutes vrf all` on NX-OS.
- Added parser support for `show ip msdp peer vrf all` on NX-OS.
- Added parser support for `show ip msdp sa-cache detail vrf <vrf>` on NX-OS.
- Added parser support for `show ip msdp summary` on NX-OS.
- Added parser support for `show ip multicast mpls vif` on IOS-XE.
- Added parser support for `show ip multicast` on IOS-XE.
- Added parser support for `show ip name-servers [vrf <vrf>]` on IOS-XE.
- Added parser support for `show ip nat bpa` on IOS-XE.
- Added parser support for `show ip nat limits all-host` on IOS-XE.
- Added parser support for `show ip nat max` on NX-OS.
- Added parser support for `show ip nat pool name <pool-name>` on IOS-XE.
- Added parser support for `show ip nat redundancy` on IOS-XE.
- Added parser support for `show ip nat timeout` on NX-OS.
- Added parser support for `show ip nat translation filter range inside global <start> <end> total` on IOS-XE.
- Added parser support for `show ip nat translations <protocol> total` on IOS-XE.
- Added parser support for `show ip nat translations total` on IOS-XE.
- Added parser support for `show ip nbar classification socket-cache <count>` on IOS-XE.
- Added parser support for `show ip nbar protocol-discovery protocol` on IOS-XE.
- Added parser support for `show ip nbar protocol-pack active` on IOS-XE.
- Added parser support for `show ip nbar version` on IOS-XE.
- Added parser support for `show ip nhrp nhs [<tunnel>] detail` on IOS-XE.
- Added parser support for `show ip nhrp nhs [<tunnel>]` on IOS-XE.
- Added parser support for `show ip nhrp self` on IOS-XE.
- Added parser support for `show ip nhrp stats [<tunnel>] detail` on IOS-XE.
- Added parser support for `show ip nhrp stats [<tunnel>]` on IOS-XE.
- Added parser support for `show ip nhrp summary` on IOS-XE.
- Added parser support for `show ip nhrp traffic [interface <interface>] detail` on IOS-XE.
- Added parser support for `show ip nhrp traffic [interface <interface>]` on IOS-XE.
- Added parser support for `show ip ospf <process-id> segment-routing adjacency-sid` on IOS-XE.
- Added parser support for `show ip ospf database external detail` on NX-OS.
- Added parser support for `show ip ospf database network detail` on NX-OS.
- Added parser support for `show ip ospf database nssa` on IOS-XE.
- Added parser support for `show ip ospf database opaque-area adv-router <address>` on IOS-XE.
- Added parser support for `show ip ospf database opaque-area detail vrf <vrf>` on NX-OS.
- Added parser support for `show ip ospf database opaque-area self-originate` on IOS-XE.
- Added parser support for `show ip ospf database opaque-area type traffic-engineering self-originate` on IOS-XE.
- Added parser support for `show ip ospf database router detail` on NX-OS.
- Added parser support for `show ip ospf database router self-originate` on IOS-XE.
- Added parser support for `show ip ospf database summary detail vrf <vrf>` on NX-OS.
- Added parser support for `show ip ospf fast-reroute ti-lfa` on IOS-XE.
- Added parser support for `show ip ospf mpls ldp interface` on NX-OS.
- Added parser support for `show ip ospf neighbor summary` on IOS-XE.
- Added parser support for `show ip ospf neighbors detail` on NX-OS.
- Added parser support for `show ip ospf rib <route>` and `show ip ospf <process-id> rib <route>` on IOS-XE.
- Added parser support for `show ip ospf rib redistribution` on IOS-XE.
- Added parser support for `show ip ospf segment-routing global-block` and `show ip ospf <process-id> segment-routing global-block` on IOS-XE.
- Added parser support for `show ip ospf segment-routing local-block` and `show ip ospf <process-id> segment-routing local-block` on IOS-XE.
- Added parser support for `show ip ospf segment-routing protected-adjacencies` on IOS-XE.
- Added parser support for `show ip ospf segment-routing sid-database` on IOS-XE.
- Added parser support for `show ip ospf segment-routing` on IOS-XE.
- Added parser support for `show ip ospf sham-links` on NX-OS.
- Added parser support for `show ip ospf virtual-links` on NX-OS.
- Added parser support for `show ip ospf` on NX-OS.
- Added parser support for `show ip pim bsr-router` and `show ip pim vrf <vrf> bsr-router` on IOS-XE.
- Added parser support for `show ip pim group-range vrf all` on NX-OS.
- Added parser support for `show ip pim host-proxy` on NX-OS.
- Added parser support for `show ip pim interface brief vrf all` on NX-OS.
- Added parser support for `show ip pim interface count` on IOS-XE.
- Added parser support for `show ip pim interface detail` and `show ip pim vrf <vrf> interface detail` on IOS-XE.
- Added parser support for `show ip pim interface df` on IOS-XE.
- Added parser support for `show ip pim mdt receive` on IOS-XE.
- Added parser support for `show ip pim neighbor vrf all` on NX-OS.
- Added parser support for `show ip pim rp` on NX-OS.
- Added parser support for `show ip pim tunnel` and `show ipv6 pim tunnel` on IOS-XE.
- Added parser support for `show ip pim vrf <vrf> mdt bgp` on IOS-XE.
- Added parser support for `show ip pim vrf <vrf> mdt send` on IOS-XE.
- Added parser support for `show ip policy` on IOS-XE.
- Added parser support for `show ip ports all` on IOS-XE.
- Added parser support for `show ip prefix-list detail` on IOS-XE.
- Added parser support for `show ip prefix-list` on NX-OS.
- Added parser support for `show ip rib vrf <vrf> database detail` on IOS-XE.
- Added parser support for `show ip rip database` on IOS-XE.
- Added parser support for `show ip rip interface` on NX-OS.
- Added parser support for `show ip rip route` on NX-OS.
- Added parser support for `show ip rip` on NX-OS.
- Added parser support for `show ip route <prefix>` and `show ip route vrf <vrf> <prefix>` on IOS and IOS-XE.
- Added parser support for `show ip route multicast` on IOS-XE.
- Added parser support for `show ip route summary` on NX-OS.
- Added parser support for `show ip rsvp fast-reroute` on IOS-XE.
- Added parser support for `show ip rsvp neighbor` on IOS-XE.
- Added parser support for `show ip rsvp sender detail filter dst-port 30` on IOS-XE.
- Added parser support for `show ip sla application` on IOS-XE.
- Added parser support for `show ip sla configuration` and `show ip sla configuration <entry-number>` on IOS-XE.
- Added parser support for `show ip sla statistics aggregated` and `show ip sla statistics aggregated <probe-id>` on IOS-XE.
- Added parser support for `show ip sla statistics details` and `show ip sla statistics <probe-id> details` on IOS-XE.
- Added parser support for `show ip sockets` on IOS-XE.
- Added parser support for `show ip ssh pubkey server all` on IOS-XE.
- Added parser support for `show ip static route` on IOS-XE.
- Added parser support for `show ip static-route multicast vrf all` on NX-OS.
- Added parser support for `show ip static-route` on NX-OS.
- Added parser support for `show ip virtual-reassembly <interface>` on IOS-XE.
- Added parser support for `show ip wccp web-cache detail` on IOS-XE.
- Added parser support for `show ipv mld vrf <vrf> groups <group>` on IOS-XE.
- Added parser support for `show ipv4 virtual address status` on IOS-XR.
- Added parser support for `show ipv6 cef exact-route <source> <destination>` on IOS-XE.
- Added parser support for `show ipv6 cef internal` and `show ipv6 cef [vrf <vrf>] <ip> internal` on IOS-XE.
- Added parser support for `show ipv6 cef summary` on IOS-XE.
- Added parser support for `show ipv6 cef` on IOS-XE.
- Added parser support for `show ipv6 destination-guard policy <policy>` on IOS-XE.
- Added parser support for `show ipv6 dhcp binding` on IOS-XE.
- Added parser support for `show ipv6 dhcp guard policy <policy-name>` on IOS-XE.
- Added parser support for `show ipv6 dhcp pool` on IOS-XE.
- Added parser support for `show ipv6 dhcp relay binding` on IOS-XE.
- Added parser support for `show ipv6 dhcp relay statistics interface vlan <vlan>` on NX-OS.
- Added parser support for `show ipv6 dhcp statistics` on IOS-XE.
- Added parser support for `show ipv6 dhcp-ldra statistics` on IOS-XE.
- Added parser support for `show ipv6 dhcp-ldra` on IOS-XE.
- Added parser support for `show ipv6 dhcp` on IOS-XE.
- Added parser support for `show ipv6 eigrp neighbors detail vrf all` on NX-OS.
- Added parser support for `show ipv6 eigrp topology <address>` on IOS-XE.
- Added parser support for `show ipv6 eigrp topology [vrf <vrf>]` on NX-OS.
- Added parser support for `show ipv6 general-prefix` on IOS-XE.
- Added parser support for `show ipv6 interface [<interface>] vrf <vrf>` on NX-OS for named VRFs and `all`.
- Added parser support for `show ipv6 mfib <group> <source> count` on IOS-XE.
- Added parser support for `show ipv6 mfib <group> active` on IOS-XE.
- Added parser support for `show ipv6 mfib active` on IOS-XE.
- Added parser support for `show ipv6 mfib count` on IOS-XE.
- Added parser support for `show ipv6 mfib interface` on IOS-XE.
- Added parser support for `show ipv6 mfib status` on IOS-XE.
- Added parser support for `show ipv6 mfib summary` on IOS-XE.
- Added parser support for `show ipv6 mfib vrf <vrf> summary` on IOS-XE.
- Added parser support for `show ipv6 mld [vrf <vrf>] ssm-map <group>` on IOS-XE.
- Added parser support for `show ipv6 mld groups detail` on IOS-XE.
- Added parser support for `show ipv6 mld groups summary` on IOS-XE.
- Added parser support for `show ipv6 mld groups` on IOS-XE.
- Added parser support for `show ipv6 mld groups` on NX-OS.
- Added parser support for `show ipv6 mld interface` on IOS-XE.
- Added parser support for `show ipv6 mld interface` on NX-OS.
- Added parser support for `show ipv6 mld snooping address vlan <vlan-id> <group> summary` on IOS-XE.
- Added parser support for `show ipv6 mld snooping address vlan <vlan-id> <group>` on IOS-XE.
- Added parser support for `show ipv6 mld snooping address vlan <vlan-id>` on IOS-XE.
- Added parser support for `show ipv6 mld snooping mrouter vlan <vlan-id>` on IOS-XE.
- Added parser support for `show ipv6 mld snooping mrouter` on IOS-XE.
- Added parser support for `show ipv6 mld snooping querier` on IOS-XE.
- Added parser support for `show ipv6 mld snooping vlan <vlan-id>` on IOS-XE.
- Added parser support for `show ipv6 mld snooping` on IOS-XE.
- Added parser support for `show ipv6 mld ssm-map` on IOS-XE.
- Added parser support for `show ipv6 mrib [vrf <vrf>] route [<group> [<source>]]` on IOS-XE.
- Added parser support for `show ipv6 mroute summary`, `show ipv6 mroute summary count`, and `show ipv6 mroute summary vrf <vrf>` on NX-OS.
- Added parser support for `show ipv6 mroute vrf <vrf> summary` on IOS-XE.
- Added parser support for `show ipv6 mroute` and `show ipv6 mroute vrf all` on NX-OS.
- Added parser support for `show ipv6 mroute` on IOS-XE.
- Added parser support for `show ipv6 nd ra nat64-prefix` on IOS-XE.
- Added parser support for `show ipv6 nd raguard policy <policy-name>` on IOS-XE.
- Added parser support for `show ipv6 nd routing-proxy` on IOS-XE.
- Added parser support for `show ipv6 neighbor` on NX-OS.
- Added parser support for `show ipv6 neighbors detail` on IOS-XE.
- Added parser support for `show ipv6 nhrp summary` on IOS-XE.
- Added parser support for `show ipv6 ospf interface <interface>` on IOS-XE.
- Added parser support for `show ipv6 ospf neighbor summary` on IOS-XE.
- Added parser support for `show ipv6 ospfv3 neighbors detail` on NX-OS.
- Added parser support for `show ipv6 pim [vrf <vrf>] mdt receive` on IOS-XE.
- Added parser support for `show ipv6 pim [vrf <vrf>] mdt send` on IOS-XE.
- Added parser support for `show ipv6 pim [vrf <vrf>] neighbor detail` on IOS-XE.
- Added parser support for `show ipv6 pim bsr candidate-rp` on IOS-XE.
- Added parser support for `show ipv6 pim bsr election` on IOS-XE.
- Added parser support for `show ipv6 pim interface vrf all` on NX-OS.
- Added parser support for `show ipv6 pim interface` on IOS-XE.
- Added parser support for `show ipv6 pim neighbor` and `show ipv6 pim vrf <vrf> neighbor` on IOS and IOS-XE, and `show ipv6 pim neighbor <interface>` on IOS-XE.
- Added parser support for `show ipv6 pim statistics` on NX-OS.
- Added parser support for `show ipv6 prefix-list detail` on IOS-XE.
- Added parser support for `show ipv6 protocols` on IOS-XE.
- Added parser support for `show ipv6 rip database` on IOS-XE.
- Added parser support for `show ipv6 rip route` and `show ipv6 rip route vrf <vrf>` on NX-OS.
- Added parser support for `show ipv6 rip` and `show ipv6 rip vrf <vrf>` on NX-OS.
- Added parser support for `show ipv6 rip` on IOS-XE.
- Added parser support for `show ipv6 route multicast` on IOS-XE.
- Added parser support for `show ipv6 route summary vrf <vrf>` and `show ipv6 route summary` on NX-OS.
- Added parser support for `show ipv6 route updated` on IOS-XE.
- Added parser support for `show ipv6 route vrf <vrf> summary internal` on IOS-XE.
- Added parser support for `show ipv6 route vrf <vrf> updated` on IOS-XE.
- Added parser support for `show ipv6 routers` on IOS-XE.
- Added parser support for `show ipv6 source-guard policy <policy-name>` on IOS-XE.
- Added parser support for `show ipv6 static detail` on IOS-XE.
- Added parser support for `show ipv6 static recursive` on IOS-XE.
- Added parser support for `show ipv6 static-route` on NX-OS.
- Added parser support for `show ipv6 traffic` on IOS-XE.
- Added parser support for `show ipv6 virtual-reassembly features` on IOS-XE.
- Added parser support for `show ipv6 virtual-reassembly` on IOS-XE.
- Added parser support for `show isdn status serial <interface>` on IOS-XE.
- Added parser support for `show isdn status` on IOS.
- Added parser support for `show isis adjacency stagger all` on IOS-XE.
- Added parser support for `show isis adjacency stagger detail` on IOS-XE.
- Added parser support for `show isis adjacency stagger` on IOS-XE.
- Added parser support for `show isis adjacency` on NX-OS.
- Added parser support for `show isis database detail` on NX-OS.
- Added parser support for `show isis database verbose` on IOS-XE.
- Added parser support for `show isis hostname detail vrf <vrf>` on NX-OS.
- Added parser support for `show isis hostname detail vrf all` on NX-OS.
- Added parser support for `show isis interface` on NX-OS.
- Added parser support for `show isis ipv4 topology` on IOS-XR.
- Added parser support for `show isis ipv6 fast-reroute ti-lfa fwd-ids <fwd-id>` on IOS-XE.
- Added parser support for `show isis ipv6 fast-reroute ti-lfa fwd-ids` on IOS-XE.
- Added parser support for `show isis ipv6 microloop-avoidance` on IOS-XE.
- Added parser support for `show isis ipv6 rib` including prefix and Flex-algo filters on IOS-XE.
- Added parser support for `show isis lsp-log` on IOS-XE.
- Added parser support for `show isis microloop-avoidance flex-algo <flex-id>` on IOS-XE.
- Added parser support for `show isis node <level>` on IOS-XE.
- Added parser support for `show isis node locators` on IOS-XE.
- Added parser support for `show isis node` on IOS-XE.
- Added parser support for `show isis rib redistribution` on IOS-XE.
- Added parser support for `show isis rib` including Flex-algo and address filters on IOS-XE.
- Added parser support for `show isis spf-log detail` on IOS-XR.
- Added parser support for `show isis teapp policy` with an optional endpoint on IOS-XE.
- Added parser support for `show isis teapp` on IOS-XE.
- Added parser support for `show isis topology <level>` on IOS-XE.
- Added parser support for `show isis` on NX-OS.
- Added parser support for `show issu clients` on IOS-XE.
- Added parser support for `show key chain` on NX-OS.
- Added parser support for `show l2 mroute` on NX-OS.
- Added parser support for `show l2fib bridge-domain <bridge-domain> address multicast [<source>] <group>` on IOS-XE.
- Added parser support for `show l2fib bridge-domain <bridge-domain> address unicast <mac-address>` on IOS-XE.
- Added parser support for `show l2fib bridge-domain <bridge-domain> detail` on IOS-XE.
- Added parser support for `show l2fib bridge-domain <bridge-domain> port` on IOS-XE.
- Added parser support for `show l2fib bridge-domain <bridge-domain> table multicast` on IOS-XE.
- Added parser support for `show l2fib bridge-domain <bridge-domain> table unicast` on IOS-XE.
- Added parser support for `show l2fib output-list <output-id>` on IOS-XE.
- Added parser support for `show l2fib output-list` on IOS-XE.
- Added parser support for `show l2fib path-list <path-list-id>` on IOS-XE.
- Added parser support for `show l2fib path-list detail` on IOS-XE.
- Added parser support for `show l2protocol-tunnel interface <interface>` on IOS-XE.
- Added parser support for `show l2protocol-tunnel summary` on IOS-XE.
- Added parser support for `show l2route evpn default-gateway detail` on IOS-XE.
- Added parser support for `show l2route evpn default-gateway` on IOS-XE.
- Added parser support for `show l2route evpn es` on IOS-XE.
- Added parser support for `show l2route evpn imet detail` on IOS-XE.
- Added parser support for `show l2route evpn imet` on IOS-XE.
- Added parser support for `show l2route evpn mac all` on NX-OS.
- Added parser support for `show l2route evpn mac detail` on IOS-XE.
- Added parser support for `show l2route evpn mac evi <evi> mac <mac>` on NX-OS.
- Added parser support for `show l2route evpn mac ip detail` on IOS-XE.
- Added parser support for `show l2route evpn mac ip` on IOS-XE.
- Added parser support for `show l2route evpn mac` on IOS-XE.
- Added parser support for `show l2route evpn multicast route` on IOS-XE.
- Added parser support for `show l2route evpn multicast smet` on IOS-XE.
- Added parser support for `show l2route evpn peers detail` on IOS-XE.
- Added parser support for `show l2route evpn peers` on IOS-XE.
- Added parser support for `show l2route fhs all` and `show l2route fhs topology <vlan>` on NX-OS.
- Added parser support for `show l2route mac-ip all detail` on NX-OS.
- Added parser support for `show l2tp session packets vcid <vcid>` on IOS-XE.
- Added parser support for `show l2tp session packets` on IOS-XE.
- Added parser support for `show l2tp tunnel` on IOS-XE.
- Added parser support for `show l2tp` on IOS-XE.
- Added parser support for `show l2vpn atom preferred-path` on IOS-XE.
- Added parser support for `show l2vpn atom vc` on IOS-XE.
- Added parser support for `show l2vpn evpn all-active-mh mac ip` on IOS-XE.
- Added parser support for `show l2vpn evpn all-active-mh summary` on IOS-XE.
- Added parser support for `show l2vpn evpn all-active-mh vlan brief` on IOS-XE.
- Added parser support for `show l2vpn evpn capabilities` on IOS-XE.
- Added parser support for `show l2vpn evpn default-gateway detail` on IOS-XE.
- Added parser support for `show l2vpn evpn default-gateway summary` on IOS-XE.
- Added parser support for `show l2vpn evpn default-gateway` on IOS-XE.
- Added parser support for `show l2vpn evpn esi-mlag mac ip` on IOS-XE.
- Added parser support for `show l2vpn evpn esi-mlag summary` on IOS-XE.
- Added parser support for `show l2vpn evpn esi-mlag vlan brief` on IOS-XE.
- Added parser support for `show l2vpn evpn ethernet-segment detail` on IOS-XE.
- Added parser support for `show l2vpn evpn ethernet-segment` on IOS-XE.
- Added parser support for `show l2vpn evpn evi detail` on IOS-XE.
- Added parser support for `show l2vpn evpn mac detail` on IOS-XE.
- Added parser support for `show l2vpn evpn mac ip detail` on IOS-XE.
- Added parser support for `show l2vpn evpn mac ip summary` on IOS-XE.
- Added parser support for `show l2vpn evpn mac summary` on IOS-XE.
- Added parser support for `show l2vpn evpn multicast local` on IOS-XE.
- Added parser support for `show l2vpn evpn multicast remote` on IOS-XE.
- Added parser support for `show l2vpn evpn multihoming vlan` on IOS-XE.
- Added parser support for `show l2vpn evpn peers vxlan detail` on IOS-XE.
- Added parser support for `show l2vpn evpn summary` on IOS-XE.
- Added parser support for `show l2vpn evpn vpws vc id <vc-id> detail` on IOS-XE.
- Added parser support for `show l2vpn evpn vpws vc preferred-path` on IOS-XE.
- Added parser support for `show l2vpn forwarding protection main-interface location <location>` on IOS-XR.
- Added parser support for `show l2vpn forwarding xconnect <xconnect> detail location <location>` on IOS-XR.
- Added parser support for `show l2vpn mac-learning mac all location <location>` on IOS-XR.
- Added parser support for `show l2vpn sdwan all` on IOS-XE.
- Added parser support for `show l2vpn service all` on IOS-XE.
- Added parser support for `show l2vpn vfi name <name> detail` on IOS-XE.
- Added parser support for `show l2vpn vfi` on IOS-XE.
- Added parser support for `show l2vpn xconnect mp2mp detail` on IOS-XR.
- Added parser support for `show lacp aggregate-ethernet all` on Palo Alto PAN-OS.
- Added parser support for `show lacp counters` on NX-OS.
- Added parser support for `show lacp internal` on IOS-XE.
- Added parser support for `show lacp multi-chassis load-balance group <group>` on IOS-XE.
- Added parser support for `show lacp multi-chassis load-balance port-channel <port-channel>` on IOS-XE.
- Added parser support for `show lacp neighbor detail` on IOS-XE.
- Added parser support for `show lacp neighbor` on NX-OS.
- Added parser support for `show lacp sys-id` on IOS-XE.
- Added parser support for `show lag port` on Nokia SR OS.
- Added parser support for `show ldap server <name> connections` on IOS-XE.
- Added parser support for `show ldap server <name> summary` on IOS-XE.
- Added parser support for `show ldap server <server-name> statistics` on IOS-XE.
- Added parser support for `show ldap server all` on IOS-XE.
- Added parser support for `show license authorization` on IOS-XE.
- Added parser support for `show license eventlog 2` on IOS-XE.
- Added parser support for `show license history message` on IOS-XE.
- Added parser support for `show license rum id <report> detail` on IOS-XE.
- Added parser support for `show license rum id all` on IOS-XE.
- Added parser support for `show lisp <lisp-id> instance-id <instance-id> ethernet server address-resolution detail` on IOS-XE.
- Added parser support for `show lisp <lisp-id> prefix-list <prefix-list-name>` on IOS-XE.
- Added parser support for `show lisp <lisp-id> prefix-list` on IOS-XE.
- Added parser support for `show lisp all instance-id <instance-id> <service> map-cache` on IOS-XE, including VLANs, negative entries and locator history.
- Added parser support for `show lisp all instance-id <instance-id> <service> server detail internal` on IOS-XE, including registration flags and merged locators.
- Added parser support for `show lisp all instance-id <instance-id> <service> server rloc members` on IOS-XE.
- Added parser support for `show lisp all instance-id <instance-id> <service> server summary` on IOS-XE, including service and registration history limits.
- Added parser support for `show lisp all instance-id <instance-id> <service> smr` on IOS-XE.
- Added parser support for `show lisp all instance-id <instance-id> dynamic-eid detail` on IOS-XE, including per-interface discovery details.
- Added parser support for `show lisp eid-table vrf <vrf> <service> database` on IOS-XE.
- Added parser support for `show lisp extranet <extranet-name> instance-id <instance-id>` on IOS-XE.
- Added parser support for `show lisp extranet summary` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> <address-family> server subscription detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> <address-family> server summary` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> <address-family> subscription detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> <service> database <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> <service> database` on IOS-XE, including per-family mappings and locator states.
- Added parser support for `show lisp instance-id <instance-id> <service> statistics` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> <service>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> decapsulation filter` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> dn statistics` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> dynamic-eid detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> dynamic-eid summary` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> dynamic-eid` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet map-cache <eid-prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet map-cache address-resolution <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet map-cache reverse-address-resolution <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet map-cache reverse-address-resolution` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet map-cache` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet publication <eid-prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet publication` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet publisher` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server address-resolution` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server reverse-address-resolution detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server reverse-address-resolution` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server subscription address-resolution detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server subscription address-resolution` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet server` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet subscriber address-resolution` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet subscriber` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet subscription address-resolution detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet subscription address-resolution` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ethernet subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 away` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 database config-propagation` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 forwarding eid remote` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 map-cache <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 map-cache` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 publication <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 publication config-propagation {detail | <prefix>}` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 publication detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 publication` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 publisher <publisher>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 publisher` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 route-import map-cache [<eid>]` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server config-propagation` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server extranet-policy <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server extranet-policy` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server silent-host-detection` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server {detail | name <site-name> | etr-address <etr-address> | <eid>}` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 server` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 smr` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 subscriber` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv4 subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 away` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 database config-propagation` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 forwarding eid remote` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 map-cache <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 map-cache` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 publication config-propagation <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 publication detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 publication` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 publisher <publisher>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 publisher` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 route-import map-cache` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server <eid>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server config-propagation` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server etr-address <etr-address>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server extranet-policy <prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server extranet-policy` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server name <site-name>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server silent-host-detection` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 server` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 smr` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 subscriber` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> ipv6 subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services map-cache <eid-prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services map-cache` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services publication <eid-prefix>` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services publication` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services publisher` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services server detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services server subscription detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services server subscription` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services server` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services subscriber` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services subscription detail` on IOS-XE.
- Added parser support for `show lisp instance-id <instance-id> named-services subscription` on IOS-XE.
- Added parser support for `show lisp multihoming site-id * database` on IOS-XE.
- Added parser support for `show lisp multihoming site-id * detail` on IOS-XE.
- Added parser support for `show lisp multihoming site-id * server detail` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> database <prefix>` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> database` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> detail` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> instance-id *` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> instance-id <instance-id> database` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> instance-id <instance-id> server detail` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> instance-id <instance-id> server` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> instance-id <instance-id>` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> server <prefix>` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> server` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id> statistics` on IOS-XE.
- Added parser support for `show lisp multihoming site-id <site-id>` on IOS-XE.
- Added parser support for `show lisp platform smr known-locators` on IOS-XE.
- Added parser support for `show lisp platform statistics` on IOS-XE.
- Added parser support for `show lisp platform` on IOS-XE.
- Added parser support for `show lisp prefix-list <prefix-list-name>` on IOS-XE.
- Added parser support for `show lisp prefix-list` on IOS-XE.
- Added parser support for `show lisp redundancy` on IOS-XE.
- Added parser support for `show lisp remote-locator-set <remote-locator-type>` on IOS-XE.
- Added parser support for `show lisp server registration-history` on IOS-XE.
- Added parser support for `show lisp service <service> statistics` on IOS-XE.
- Added parser support for `show lisp service <service> summary` on IOS-XE.
- Added parser support for `show lisp service <service>` on IOS-XE.
- Added parser support for `show lisp session <rloc>` on IOS-XE.
- Added parser support for `show lisp session all` on IOS-XE.
- Added parser support for `show lisp session established` on IOS-XE.
- Added parser support for `show lisp session redundancy` on IOS-XE.
- Added parser support for `show lisp site detail` on IOS-XE.
- Added parser support for `show lisp site summary` on IOS-XE.
- Added parser support for `show lisp site` on IOS-XE.
- Added parser support for `show lisp vrf <vrf> session capability <rloc>` on IOS-XE.
- Added parser support for `show lisp vrf <vrf> session capability` on IOS-XE.
- Added parser support for `show lisp vrf <vrf>` on IOS-XE.
- Added parser support for `show lisp` on IOS-XE.
- Added parser support for `show lldp all` on NX-OS.
- Added parser support for `show lldp custom-information` on IOS-XE.
- Added parser support for `show lldp entry *` on IOS-XE.
- Added parser support for `show lldp entry <entry>` on IOS-XE.
- Added parser support for `show lldp errors` on IOS-XE.
- Added parser support for `show lldp neighbors all` on Palo Alto PAN-OS.
- Added parser support for `show lldp traffic` on IOS-XE.
- Added parser support for `show lldp traffic` on NX-OS.
- Added parser support for `show locate switch` on IOS-XE.
- Added parser support for `show logging count` on IOS-XE.
- Added parser support for `show logging onboard [switch <switch-num>] rp <rp> uptime detail` on IOS-XE.
- Added parser support for `show logging onboard [switch <switch>] slot <slot> temperature` on IOS-XE.
- Added parser support for `show logging onboard [switch <switch>] slot <slot> voltage` on IOS-XE.
- Added parser support for `show logging onboard rp <rp> clilog` on IOS-XE.
- Added parser support for `show logging onboard rp <rp> status` on IOS-XE.
- Added parser support for `show logging onboard rp <rp> temperature [detail]` on IOS-XE.
- Added parser support for `show logging onboard rp <rp> voltage [detail]` on IOS-XE.
- Added parser support for `show logging onboard slot <slot> status` on IOS-XE.
- Added parser support for `show logging onboard slot <slot> uptime latest` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> <feature> detail` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> [rp <mode>] uptime` and `show logging onboard rp <mode> uptime` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> clilog` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> environment continuous` and `show logging onboard rp <mode> environment continuous` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> rp <mode> voltage detail` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> rp active <feature> continuous` and `show logging onboard rp <mode> <feature> continuous` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> status` on IOS-XE.
- Added parser support for `show logging onboard switch <switch> uptime detail` on IOS-XE.
- Added parser support for `show loopdetect` on IOS-XE.
- Added parser support for `show lpts pfib hardware police` on IOS-XR.
- Added parser support for `show lslib cache ospf <process-id> links attributes` on IOS-XR.
- Added parser support for `show lslib producer all lscache links detail` on IOS-XE.
- Added parser support for `show lslib server producer detail` on IOS-XR.
- Added parser support for `show lslib server topology-db protocol ospf instance-id <instance-id> nlri-type link detail` on IOS-XR.
- Added parser support for `show lslib server topology-db protocol ospfv3 instance-id <instance> nlri-type ipv6-prefix detail` on IOS-XR.
- Added parser support for `show lslib server topology-db protocol ospfv3 instance-id <instance> nlri-type link detail` on IOS-XR.
- Added parser support for `show lslib server topology-db protocol ospfv3 instance-id <instance> nlri-type node detail` on IOS-XR.
- Added parser support for `show mab all details` on IOS-XE.
- Added parser support for `show mab all summary` on IOS-XE.
- Added parser support for `show mac address-table address <mac> vlan <vlan>` on IOS-XE.
- Added parser support for `show mac address-table aging-time` on IOS-XE.
- Added parser support for `show mac address-table count summary` on IOS-XE.
- Added parser support for `show mac address-table count vlan <vlan>` on IOS-XE.
- Added parser support for `show mac address-table learning` on IOS-XE.
- Added parser support for `show mac address-table limit` on NX-OS.
- Added parser support for `show mac address-table local vni <vni>` on NX-OS.
- Added parser support for `show mac address-table notification change interface <interface>` on IOS-XE.
- Added parser support for `show mac address-table notification change` on IOS-XE.
- Added parser support for `show macro auto address-group <group-name>` on IOS-XE.
- Added parser support for `show macro auto device` and `show macro auto device <device-name>` on IOS-XE.
- Added parser support for `show macro auto interface <interface>` on IOS-XE.
- Added parser support for `show macro auto interface` on IOS-XE.
- Added parser support for `show macsec hw` on IOS-XE.
- Added parser support for `show macsec interface <interface>` on IOS-XE.
- Added parser support for `show macsec mka session details` and `show macsec mka session interface <interface> details` on NX-OS.
- Added parser support for `show macsec mka session` and `show macsec mka session interface <interface>` on NX-OS.
- Added parser support for `show macsec mka statistics interface <interface>` on NX-OS.
- Added parser support for `show macsec mka statistics` on NX-OS.
- Added parser support for `show macsec mka summary` on NX-OS.
- Added parser support for `show macsec policy` and `show macsec policy <policy-name>` on NX-OS.
- Added parser support for `show macsec post` on IOS-XE.
- Added parser support for `show macsec secy statistics` and `show macsec secy statistics interface <interface>` on NX-OS.
- Added parser support for `show mdns-sd cache invalid` on IOS-XE.
- Added parser support for `show mdns-sd cache remote` on IOS-XE.
- Added parser support for `show mdns-sd cache` on IOS-XE.
- Added parser support for `show mdns-sd controller detail` on IOS-XE.
- Added parser support for `show mdns-sd controller statistics` on IOS-XE.
- Added parser support for `show mdns-sd controller summary` on IOS-XE.
- Added parser support for `show mdns-sd location-group detail` on IOS-XE.
- Added parser support for `show mdns-sd query-db` on IOS-XE.
- Added parser support for `show mdns-sd sdg service-peer summary` on IOS-XE.
- Added parser support for `show mdns-sd service-list` on IOS-XE.
- Added parser support for `show mdns-sd service-peer statistics` on IOS-XE.
- Added parser support for `show mdns-sd service-policy association role` on IOS-XE.
- Added parser support for `show mdns-sd service-policy association vlan` on IOS-XE.
- Added parser support for `show mdns-sd sp-sdg statistics` on IOS-XE.
- Added parser support for `show mdns-sd statistics cache all` on IOS-XE.
- Added parser support for `show mdns-sd statistics cache vlan <vlan>` on IOS-XE.
- Added parser support for `show mdns-sd statistics interface vlan <vlan>` on IOS-XE.
- Added parser support for `show mdns-sd statistics vlan <vlan>` on IOS-XE.
- Added parser support for `show mdns-sd summary interface vlan <vlan>` on IOS-XE.
- Added parser support for `show mdns-sd summary vlan <vlan>` on IOS-XE.
- Added parser support for `show mdns-sd summary` on IOS-XE.
- Added parser support for `show memory dead total` on IOS-XE.
- Added parser support for `show memory fragment` on IOS-XE.
- Added parser support for `show memory statistics` on IOS-XE.
- Added parser support for `show meraki config monitor` on IOS-XE.
- Added parser support for `show meraki config updater` on IOS-XE.
- Added parser support for `show mgmt-traffic control ipv4` on IOS-XE.
- Added parser support for `show mka summary` on IOS-XE.
- Added parser support for `show module` on Arista EOS.
- Added parser support for `show monitor capture <name> buffer brief` on IOS-XE.
- Added parser support for `show monitor capture <name> buffer detailed` on IOS-XE.
- Added parser support for `show monitor capture <name> buffer display-filter "<criteria>" detailed` on IOS-XE.
- Added parser support for `show monitor capture <name> buffer` on IOS-XE.
- Added parser support for `show monitor capture <name> capture-statistics` on IOS-XE.
- Added parser support for `show monitor capture file <path> packet-number <number> detailed` on IOS-XE.
- Added parser support for `show monitor capture file <path>` on IOS-XE.
- Added parser support for `show monitor session <session-number>` on NX-OS.
- Added parser support for `show monitor session <session>` on IOS-XE.
- Added parser support for `show monitor` on IOS-XE.
- Added parser support for `show mpls forwarding prefix ipv4 unicast <prefix>` on IOS-XR.
- Added parser support for `show mpls forwarding-table detail` and its VRF and label filters on IOS-XE.
- Added parser support for `show mpls l2transport summary` on IOS-XE.
- Added parser support for `show mpls l2transport vc detail` and `show mpls l2transport vc <vc-id> detail` on IOS-XE.
- Added parser support for `show mpls label table private` on IOS-XR.
- Added parser support for `show mpls ldp nsr statistics` on IOS-XE.
- Added parser support for `show mpls mldp count` on IOS-XE.
- Added parser support for `show mpls mldp root` on IOS-XE.
- Added parser support for `show mpls tp summary` on IOS-XE.
- Added parser support for `show mpls tp tunnel-tp <tunnel> lsps detail` on IOS-XE.
- Added parser support for `show mpls traffic-eng fast-reroute database detail` on IOS-XE.
- Added parser support for `show mpls traffic-eng link-management advertisements` on IOS-XE.
- Added parser support for `show mrib evpn bucket-db` on IOS-XR.
- Added parser support for `show mrp ports` on IOS-XE.
- Added parser support for `show mrp ring <ring> statistics all` on IOS-XE.
- Added parser support for `show mrp ring <ring>` on IOS-XE.
- Added parser support for `show mrp ring` on IOS-XE.
- Added parser support for `show mvr groups` on NX-OS.
- Added parser support for `show mvr interface` on NX-OS.
- Added parser support for `show mvr members` on NX-OS.
- Added parser support for `show nat64 map-t domain <domain-id>` on IOS-XE.
- Added parser support for `show nat64 map-t` on IOS-XE.
- Added parser support for `show nat64 mappings dynamic` on IOS-XE.
- Added parser support for `show nat64 mappings static addresses [<address>]` on IOS-XE.
- Added parser support for `show nat64 mappings static` on IOS-XE.
- Added parser support for `show nat64 pools` on IOS-XE.
- Added parser support for `show nat64 prefix stateful global` on IOS-XE.
- Added parser support for `show nat64 prefix stateful interfaces` on IOS-XE.
- Added parser support for `show nat64 prefix stateful static-routes` on IOS-XE.
- Added parser support for `show nat64 routes` on IOS-XE.
- Added parser support for `show nat64 statistics prefix stateful <prefix>` on IOS-XE.
- Added parser support for `show nat64 statistics` on IOS-XE.
- Added parser support for `show nat64 timeouts` on IOS-XE.
- Added parser support for `show nat64 translations` on IOS-XE.
- Added parser support for `show nat66 nd` on IOS-XE.
- Added parser support for `show nat66 prefix` on IOS-XE.
- Added parser support for `show nat66 statistics` on IOS-XE.
- Added parser support for `show netconf-yang sessions detail` on IOS-XE.
- Added parser support for `show network-clocks synchronization detail` on IOS-XE.
- Added parser support for `show network-clocks synchronization global detail` on IOS-XE.
- Added parser support for `show network-clocks synchronization global` on IOS-XE.
- Added parser support for `show network-clocks synchronization interface <interface>` on IOS-XE.
- Added parser support for `show network-clocks synchronization t0 detail` on IOS-XE.
- Added parser support for `show network-clocks synchronization t0` on IOS-XE.
- Added parser support for `show ngoam loop-detection summary` on NX-OS.
- Added parser support for `show nhrp stats [<tunnel>] detail` on IOS-XE.
- Added parser support for `show nhrp stats [<tunnel>]` on IOS-XE.
- Added parser support for `show nmsp status` on IOS-XE.
- Added parser support for `show ntp associations detail` on IOS-XE.
- Added parser support for `show ntp config` on IOS-XE.
- Added parser support for `show ntp peer-status` on NX-OS.
- Added parser support for `show ntp peers` on NX-OS.
- Added parser support for `show nve ethernet-segment summary` and `show nve ethernet-segment summary esi <esi>` on NX-OS.
- Added parser support for `show nve ethernet-segment` on NX-OS.
- Added parser support for `show nve interface <interface> detail` on IOS-XE.
- Added parser support for `show nve interface <interface> detail` on NX-OS.
- Added parser support for `show nve peers` on NX-OS.
- Added parser support for `show nve vni <vni> detail` on IOS-XE.
- Added parser support for `show nve vni interface <interface> detail` on NX-OS.
- Added parser support for `show nve vni` and `show nve vni <vni>` on NX-OS.
- Added parser support for `show nxsecure log <policy-id>` on NX-OS.
- Added parser support for `show nxsecure logfiles` on NX-OS.
- Added parser support for `show nxsecure packages` on NX-OS.
- Added parser support for `show nxsecure policy status` on NX-OS.
- Added parser support for `show nxsecure status` on NX-OS.
- Added parser support for `show object-group name <group-name>` on IOS-XE.
- Added parser support for `show ospf <process-id> vrf <vrf> interface <interface>` on IOS-XR.
- Added parser support for `show ospf mpls traffic-eng link` on IOS-XR.
- Added parser support for `show ospf segment-routing prefix-sid-map <policy>` on IOS-XR.
- Added parser support for `show ospfv3 <process-id> events` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> flood-list` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> graceful-restart` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> interface` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> neighbor` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> request-list` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> retransmission-list` on IOS-XE.
- Added parser support for `show ospfv3 <process-id> statistic detail` on IOS-XE.
- Added parser support for `show ospfv3 database database-summary detail` on IOS-XE.
- Added parser support for `show ospfv3 database external` and `show ospfv3 vrf <vrf> database external` on IOS-XE.
- Added parser support for `show ospfv3 database nssa-external` on IOS-XE.
- Added parser support for `show ospfv3 database prefix adv-router <router-id>` on IOS-XR.
- Added parser support for `show ospfv3 neighbor <interface>` on IOS-XE.
- Added parser support for `show ospfv3 rib redistribution` and `show ospfv3 vrf <vrf> rib redistribution` on IOS-XE.
- Added parser support for `show ospfv3 summary-prefix` on IOS-XE.
- Added parser support for `show ospfv3 topology detail` on IOS-XR.
- Added parser support for `show ospfv3 topology prefixes` on IOS-XR.
- Added parser support for `show ospfv3 vrf <vrf> database database-summary detail` on IOS-XE.
- Added parser support for `show ospfv3 vrf <vrf> neighbor <interface>` on IOS-XE.
- Added parser support for `show ospfv3 vrf <vrf> neighbor` on IOS-XE.
- Added parser support for `show ospfv3 vrf all-inclusive database ext-router` on IOS-XR.
- Added parser support for `show ospfv3 vrf all-inclusive database prefix` on IOS-XR.
- Added parser support for `show ospfv3 vrf all-inclusive database router` on IOS-XR.
- Added parser support for `show ospfv3` and `show ospfv3 vrf <vrf>` on IOS-XE.
- Added parser support for `show otv isis neighbors` on IOS-XE.
- Added parser support for `show otv route` on IOS-XE.
- Added parser support for `show otv summary` on IOS-XE.
- Added parser support for `show pagp counters` on IOS-XE.
- Added parser support for `show pagp internal` on IOS-XE.
- Added parser support for `show pagp neighbor` on IOS-XE.
- Added parser support for `show parameter-map type inspect <name>` on IOS-XE.
- Added parser support for `show parameter-map type inspect-global` on IOS-XE.
- Added parser support for `show parameter-map type inspect-vrf <vrf>` on IOS-XE.
- Added parser support for `show parameter-map type inspect-zone` and `show parameter-map type inspect-zone <zone>` on IOS-XE.
- Added parser support for `show parameter-map type subscriber attribute-to-service name <name>` on IOS-XE.
- Added parser support for `show parser encrypt file status` on IOS-XE.
- Added parser support for `show pce ipv4 peer detail` on IOS-XR.
- Added parser support for `show pce ipv4 prefix` on IOS-XR.
- Added parser support for `show pce ipv4 topology summary` on IOS-XR.
- Added parser support for `show pce lsp detail` on IOS-XR.
- Added parser support for `show pdm steering policy <policy> detail` on IOS-XE.
- Added parser support for `show pdm steering policy` on IOS-XE.
- Added parser support for `show pdm steering service <service> detail` on IOS-XE.
- Added parser support for `show pdm steering service` on IOS-XE.
- Added parser support for `show performance-measurement interfaces` on IOS-XE.
- Added parser support for `show performance-measurement paths` on IOS-XE.
- Added parser support for `show performance-measurement responder counters interface` on IOS-XE.
- Added parser support for `show performance-measurement responder counters interfaces name <name>` on IOS-XE.
- Added parser support for `show performance-measurement responder interfaces name <name>` on IOS-XE.
- Added parser support for `show performance-measurement responder interfaces` on IOS-XE.
- Added parser support for `show performance-measurement responder summary` on IOS-XE.
- Added parser support for `show performance-measurement sr-policy` on IOS-XE.
- Added parser support for `show performance-measurement summary` on IOS-XE.
- Added parser support for `show placement program all` on IOS-XR.
- Added parser support for `show plat hard slot <slot> sen consumer all` on IOS-XE.
- Added parser support for `show platform authentication sbinfo interface <interface>` on IOS-XE.
- Added parser support for `show platform conditions` on IOS-XE.
- Added parser support for `show platform dhcpsnooping client stats <mac-address>` on IOS-XE.
- Added parser support for `show platform fpga-profile active` on IOS-XE.
- Added parser support for `show platform frontend-controller version 0 <switch>` on IOS-XE.
- Added parser support for `show platform hardware chassis fantray detail [<slot> | all] [switch <mode>]` on IOS-XE.
- Added parser support for `show platform hardware chassis power-supply detail [switch <mode>] all` on IOS-XE.
- Added parser support for `show platform hardware chassis rp <state> fan-speed-control-data` on IOS-XE.
- Added parser support for `show platform hardware cpp active feature firewall session create <context> <count>` on IOS-XE.
- Added parser support for `show platform hardware cpp active feature nat datapath bind` on IOS-XE.
- Added parser support for `show platform hardware cpp active feature nat datapath map` on IOS-XE.
- Added parser support for `show platform hardware cpp active feature nat datapath pool` on IOS-XE.
- Added parser support for `show platform hardware cpp active feature nat datapath stats` on IOS-XE.
- Added parser support for `show platform hardware cpp active feature nat datapath time` on IOS-XE.
- Added parser support for `show platform hardware cpp active statistics drop` on IOS-XE.
- Added parser support for `show platform hardware cpp active system state` on IOS-XE.
- Added parser support for `show platform hardware crypto-device utilization` on IOS-XE.
- Added parser support for `show platform hardware fpga switch <switch>` on IOS-XE.
- Added parser support for `show platform hardware iomd <slot> portgroups` on IOS-XE.
- Added parser support for `show platform hardware iomd <slot> qos port <port> ingress queue stats` on IOS-XE.
- Added parser support for `show platform hardware iomd switch <switch> <slot> portgroups` on IOS-XE.
- Added parser support for `show platform hardware iomd switch <switch> <slot> qos port <port> ingress queue stats` on IOS-XE.
- Added parser support for `show platform hardware port <port> plim statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp <instance> feature firewall ucode scb a a a a a a a detail` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> bqs <slot> <io-type> statistics channel all` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> bqs <slot> ipm mapping` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> bqs <slot> opm mapping` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> interface if-name <interface> path` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> interface if-name <interface> statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> statistics drop clear` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> statistics drop history clear` on IOS-XE.
- Added parser support for `show platform hardware qfp <status> statistics drop history` on IOS-XE.
- Added parser support for `show platform hardware qfp active classification class-group-manager class-group all` on IOS-XE.
- Added parser support for `show platform hardware qfp active classification class-group-manager class-group client cce all` on IOS-XE.
- Added parser support for `show platform hardware qfp active classification feature class-group ce_data cce <cce-id> interface <interface> input brief` on IOS-XE.
- Added parser support for `show platform hardware qfp active classification feature tcam-usage` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath infra sw-cio` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath infra sw-distrib` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath infra sw-nic` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath infrastructure sw-hqf` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath infrastructure sw-pktmem` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath infrastructure time basic` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath pmd ifdev` on IOS-XE.
- Added parser support for `show platform hardware qfp active datapath utilization` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature acl tree` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature aic <protocol> engine all` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature aic <protocol> engine status` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature aic <protocol> policy all` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature aic <protocol> policy last` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature aic smtp sig-table current` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics dns clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics dns` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics imap` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics msrpc clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics msrpc` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics pop3 clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics pop3` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics sip clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics sip l7data callid <call-id>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics sip l7data` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics sip` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics smtp clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics smtp` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics sunrpc clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics sunrpc` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature alg statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature appqoe stats all` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature appqoe stats sng <sng> all` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature appqoe stats` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature bfd datapath session` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature bridge-domain datapath <bd-id>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature cef-mpls urpf <interface> <address-family>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature cts client interface` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature ess session` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature evc client l2cp-actions interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall client statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall datapath scb any any any any any all any detail` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall datapath scb any any any any any all any` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall drop <action>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall drop clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall drop` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall runtime` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall ucode zonepair <source-zone> <destination-zone>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature firewall zonepair` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature ipsec data drop` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature ipsec datapath drops all` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature ipsec spd all` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature ipsec state` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature l2bd datapath system` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat data stats` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath <direction>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath edm` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath esp` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath map` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath pool` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath port` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath sess-dump` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath stats` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat datapath time` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat64 datapath statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat66 datapath prefix` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature nat66 datapath statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature sdwan client interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature sdwan datapath fec global` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature sdwan datapath fec session summary` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature sdwan datapath service-chain stats` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature td datapath statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature tunnel interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware qfp active feature uni-sr` on IOS-XE.
- Added parser support for `show platform hardware qfp active infrastructure bqs queue output default all` on IOS-XE.
- Added parser support for `show platform hardware qfp active infrastructure bqs queue output default interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware qfp active infrastructure bqs schedule output default interface <interface>` on IOS-XE.
- Added parser support for `show platform hardware qfp active infrastructure punt statistics type per-cause clear` on IOS-XE.
- Added parser support for `show platform hardware qfp active interface all statistics drop_summary subinterface clear_drop` on IOS-XE.
- Added parser support for `show platform hardware qfp active interface all statistics drop_summary` on IOS-XE.
- Added parser support for `show platform hardware qfp active interface all statistics` on IOS-XE.
- Added parser support for `show platform hardware qfp active interface if-name <interface>` on IOS-XE.
- Added parser support for `show platform hardware qfp active system state` on IOS-XE.
- Added parser support for `show platform hardware qfp active tcam resource-manager usage` on IOS-XE.
- Added parser support for `show platform hardware slot <slot> plim statistics internal` on IOS-XE.
- Added parser support for `show platform hardware slot <slot> plim statistics` on IOS-XE.
- Added parser support for `show platform hardware slot <slot> sensor consumer all` on IOS-XE.
- Added parser support for `show platform hardware slot <slot> sensor producer all` on IOS-XE.
- Added parser support for `show platform hardware subslot <subslot> module host-if statistics` on IOS-XE.
- Added parser support for `show platform hardware subslot <subslot> module host-if status` on IOS-XE.
- Added parser support for `show platform hardware subslot <subslot> module interface <interface> statistics` on IOS-XE.
- Added parser support for `show platform hardware subslot <subslot> module interface <interface> status` on IOS-XE.
- Added parser support for `show platform hardware subslot <subslot> plim statistics` on IOS-XE.
- Added parser support for `show platform hardware voltage margin rp active` on IOS-XE.
- Added parser support for `show platform hardware voltage margin switch <switch> rp active` on IOS-XE.
- Added parser support for `show platform host-access-table <interface>` on IOS-XE.
- Added parser support for `show platform integrity` and `show platform integrity sign nonce <nonce>` on IOS-XE.
- Added parser support for `show platform management-interface` on IOS-XE.
- Added parser support for `show platform mrp mappings` on IOS-XE.
- Added parser support for `show platform nat translations active statistics` on IOS-XE.
- Added parser support for `show platform nat translations standby statistics` on IOS-XE.
- Added parser support for `show platform nat translations standby` on IOS-XE.
- Added parser support for `show platform oir states` on IOS-XE.
- Added parser support for `show platform packet-trace packet all` and `show platform packet-trace packet <packet-id>` on IOS-XE.
- Added parser support for `show platform pm etherchannel <group> group-mask` on IOS-XE.
- Added parser support for `show platform pm interface-numbers` on IOS-XE.
- Added parser support for `show platform pm port-data <interface>` on IOS-XE.
- Added parser support for `show platform power` on IOS-XE.
- Added parser support for `show platform software <nat-type> rp <rp-location> prefix-translation` on IOS-XE.
- Added parser support for `show platform software access-list <location> <switch> fp <role> og-lkup-ids` on IOS-XE.
- Added parser support for `show platform software access-list <processor> <role> summary` on IOS-XE.
- Added parser support for `show platform software access-list F0 summary` and `show platform software access-list <switch> <mode> F0 summary` on IOS-XE.
- Added parser support for `show platform software access-list fp active statistics` on IOS-XE.
- Added parser support for `show platform software access-list rp active statistics` on IOS-XE.
- Added parser support for `show platform software adj fp active` on IOS-XE.
- Added parser support for `show platform software adjacency nexthop-ipfrr` on IOS-XE.
- Added parser support for `show platform software adjacency rp active` on IOS-XE.
- Added parser support for `show platform software audit monitor status` on IOS-XE.
- Added parser support for `show platform software bridge-domain fp active <bd-id> mac-table` on IOS-XE.
- Added parser support for `show platform software cef <protocol> vrf <vrf> <prefix> feature-all` on IOS-XE.
- Added parser support for `show platform software control-processor` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 control-info` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 counters drop` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 counters interface isis` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 counters interface lacp` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 ipc brief` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 ipc detail` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> b0 resource` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> bp <bp> counters punt-inject` and `show platform software cpm switch <switch> b0 counters punt-inject` on IOS-XE.
- Added parser support for `show platform software cpm switch <switch> bp <bp> packets <traffic-type> <direction>` and `show platform software cpm switch <switch> b0 packets <traffic-type> <direction>` on IOS-XE.
- Added parser support for `show platform software cpu alloc` on IOS-XE.
- Added parser support for `show platform software distributed-ipsec tunnel-info` on IOS-XE.
- Added parser support for `show platform software ess fp active drl` on IOS-XE.
- Added parser support for `show platform software ess fp active l4r` on IOS-XE.
- Added parser support for `show platform software evpn fp active encap-oce index <oce-index> detail` on IOS-XE.
- Added parser support for `show platform software fed active ifm interfaces` with the `lisp`, `sw-subif`, `virtualportgroup`, and `ethernet` filters on IOS-XE.
- Added parser support for `show platform software firewall <processor> active vrf-pmap-binding` on IOS-XE.
- Added parser support for `show platform software firewall <processor> active zones` on IOS-XE.
- Added parser support for `show platform software firewall fp active pairs` on IOS-XE.
- Added parser support for `show platform software firewall fp active parameter-maps` on IOS-XE.
- Added parser support for `show platform software firewall qfp active runtime` on IOS-XE.
- Added parser support for `show platform software firewall rp active parameter-maps` on IOS-XE.
- Added parser support for `show platform software ilpower port <interface>` on IOS-XE.
- Added parser support for `show platform software infrastructure inject` on IOS-XE.
- Added parser support for `show platform software infrastructure punt` on IOS-XE.
- Added parser support for `show platform software infrastructure thread fastpath.` on IOS-XE.
- Added parser support for `show platform software install-manager RP active operation history summary` on IOS-XE.
- Added parser support for `show platform software install-manager chassis active r0 operation history summary` on IOS-XE.
- Added parser support for `show platform software install-manager switch active r0 operation history summary` on IOS-XE.
- Added parser support for `show platform software interface f0 name <interface>` on IOS-XE.
- Added parser support for `show platform software interface fp active name <interface>` on IOS-XE.
- Added parser support for `show platform software interface switch <mode> F0 brief` on IOS-XE.
- Added parser support for `show platform software iomd 1/0 macsec interface <interface> brief` on IOS-XE.
- Added parser support for `show platform software iomd 1/0 macsec interface <interface> detail` on IOS-XE.
- Added parser support for `show platform software iomd <line-card> macsec interface <port> detail` on IOS-XE.
- Added parser support for `show platform software ip <slot> active cef summary` on IOS-XE.
- Added parser support for `show platform software ip FP active cef summary` on IOS-XE.
- Added parser support for `show platform software ipsec <location> <switch> f0 flow all` on IOS-XE.
- Added parser support for `show platform software ipsec <location> <switch> f0 sadb all` on IOS-XE.
- Added parser support for `show platform software ipsec fp active inventory` on IOS-XE.
- Added parser support for `show platform software ipsec policy statistics` on IOS-XE.
- Added parser support for `show platform software ipv6 <slot> active cef summary` on IOS-XE.
- Added parser support for `show platform software l2vpn fp active atom` on IOS-XE.
- Added parser support for `show platform software matm switch <switch> <slot> table` on IOS-XE.
- Added parser support for `show platform software monitor session <session>` on IOS-XE.
- Added parser support for `show platform software mpls fp active eos` on IOS-XE.
- Added parser support for `show platform software nat fp active cpp-stats` on IOS-XE.
- Added parser support for `show platform software nat fp active interface` on IOS-XE.
- Added parser support for `show platform software nat fp active mapping dynamic` on IOS-XE.
- Added parser support for `show platform software nat fp active mapping static` on IOS-XE.
- Added parser support for `show platform software nat fp active pool` on IOS-XE.
- Added parser support for `show platform software nat fp active qfp-stats` on IOS-XE.
- Added parser support for `show platform software nat fp active translation` on IOS-XE.
- Added parser support for `show platform software node cluster-manager switch <mode> B0 local` on IOS-XE.
- Added parser support for `show platform software node cluster-manager switch <mode> B0 node <node>` on IOS-XE.
- Added parser support for `show platform software process database resource-manager switch <switch> r0 summary` on IOS-XE.
- Added parser support for `show platform software process list F0 name <process>` on IOS-XE.
- Added parser support for `show platform software process list FP active name <process>` on IOS-XE.
- Added parser support for `show platform software process list RP active name <process>` on IOS-XE.
- Added parser support for `show platform software process list fp active` on IOS-XE.
- Added parser support for `show platform software punt-policer` on IOS-XE.
- Added parser support for `show platform software route-map R0 map` on IOS-XE.
- Added parser support for `show platform software sdwan multicast remote-nodes vrf <vrf>` on IOS-XE.
- Added parser support for `show platform software sdwan multicast replicators vrf <vrf>` on IOS-XE.
- Added parser support for `show platform software sdwan service-chain database summary` on IOS-XE.
- Added parser support for `show platform software sdwan service-chain database` on IOS-XE.
- Added parser support for `show platform software sdwan service-chain stats detail` on IOS-XE.
- Added parser support for `show platform software status control-processor brief` on IOS-XE.
- Added parser support for `show platform software steering-policy forwarding-manager switch <switch> F0 cell-info` and `show platform software steering-policy forwarding-manager F0 cell-info` on IOS-XE.
- Added parser support for `show platform software steering-policy forwarding-manager switch <switch> F0 policy-aom-info` on IOS-XE.
- Added parser support for `show platform software steering-policy forwarding-manager switch <switch> F0 policy-summary` and `show platform software steering-policy forwarding-manager F0 policy-summary` on IOS-XE.
- Added parser support for `show platform software steering-policy forwarding-manager switch <switch> F0 service-all` and `show platform software steering-policy forwarding-manager F0 service-all` on IOS-XE.
- Added parser support for `show platform software steering-policy forwarding-manager switch <switch> R0 permissions ipv4 <sgt> <dgt>` and `show platform software steering-policy forwarding-manager R0 permissions ipv4 <sgt> <dgt>` on IOS-XE.
- Added parser support for `show platform software steering-policy forwarding-manager switch <switch> r0 service-id <service-id>` and `show platform software steering-policy forwarding-manager r0 service-id <service-id>` on IOS-XE.
- Added parser support for `show platform software subslot <subslot> module firmware` on IOS-XE.
- Added parser support for `show platform software subslot <subslot> module status` on IOS-XE.
- Added parser support for `show platform software urpf fp active configuration <address-family> interface <interface>` on IOS-XE.
- Added parser support for `show platform software wccp web-cache counters` on IOS-XE.
- Added parser support for `show platform software wired-client <client-id>` on IOS-XE.
- Added parser support for `show platform software wired-client <process> active` on IOS-XE.
- Added parser support for `show platform software wired-client <switch> <state> r0 id <iif-id>` on IOS-XE.
- Added parser support for `show platform software wired-client switch <switch> f0` on IOS-XE.
- Added parser support for `show platform software wired-client switch <switch> r0` on IOS-XE.
- Added parser support for `show platform software yang-management process monitor` on IOS-XE.
- Added parser support for `show platform software yang-management process state` on IOS-XE.
- Added parser support for `show platform status` on IOS-XE.
- Added parser support for `show platform storm-control mode` on IOS-XE.
- Added parser support for `show platform sudi certificate sign nonce <nonce>` on IOS-XE.
- Added parser support for `show platform uplink` on IOS-XE.
- Added parser support for `show pm port interface <interface>` on IOS-XE.
- Added parser support for `show pm vp interface <interface> <vlan>` on IOS-XE.
- Added parser support for `show policy-firewall config zone-pair <zone-pair>` on IOS-XE.
- Added parser support for `show policy-firewall config` on IOS-XE.
- Added parser support for `show policy-firewall sessions platform destination-port <port>` on IOS-XE.
- Added parser support for `show policy-firewall sessions platform v6-source-address <address>` on IOS-XE.
- Added parser support for `show policy-firewall stats global` on IOS-XE.
- Added parser support for `show policy-firewall stats vrf <vrf>` on IOS-XE.
- Added parser support for `show policy-firewall stats vrf global` on IOS-XE.
- Added parser support for `show policy-firewall stats zone <zone>` on IOS-XE.
- Added parser support for `show policy-map <policy-name> class <class-name>` on IOS-XE.
- Added parser support for `show policy-map control-plane all` on IOS-XE.
- Added parser support for `show policy-map interface control-plane` on NX-OS.
- Added parser support for `show policy-map session out` on IOS-XE.
- Added parser support for `show policy-map target service-group <number>` on IOS-XE.
- Added parser support for `show policy-map type access-control interface <interface> input` on IOS-XE.
- Added parser support for `show policy-map type access-control parent <access-control>` on IOS-XE.
- Added parser support for `show policy-map type control subscriber binding <policy-name>` on IOS-XE.
- Added parser support for `show policy-map type inspect zone-pair <zone-pair> session` and `show policy-map type inspect zone-pair session` on IOS-XE.
- Added parser support for `show policy-map type inspect zone-pair sessions` and `show policy-map type inspect zone-pair <zone-pair> sessions` on IOS-XE.
- Added parser support for `show policy-map type inspect zone-pair` and `show policy-map type inspect zone-pair <zone-pair>` on IOS-XE.
- Added parser support for `show policy-map type inspect` and `show policy-map type inspect pmap` on IOS-XE.
- Added parser support for `show policy-map type packet-service` on IOS-XE.
- Added parser support for `show policy-map type queueing <policy-name>` on IOS-XE.
- Added parser support for `show policy-map type queueing interface <interface> output class <class-name>` and `show policy-map type queueing interface <interface> output` on IOS-XE.
- Added parser support for `show pool ipv4 name <pool-name>` on IOS-XR.
- Added parser support for `show port description` on Nokia SR OS.
- Added parser support for `show port-channel database` on NX-OS.
- Added parser support for `show port-security interface <interface> address vlan` on IOS-XE.
- Added parser support for `show port-security interface <interface>` on NX-OS.
- Added parser support for `show port-security` on NX-OS.
- Added parser support for `show post` on IOS-XE.
- Added parser support for `show power inline <interface> detail` on IOS-XE.
- Added parser support for `show power inline meter` on IOS-XE.
- Added parser support for `show power inline upoe-plus module <module>` on IOS-XE.
- Added parser support for `show pppoe session` on IOS-XE.
- Added parser support for `show pppoe summary` on IOS-XE.
- Added parser support for `show processes <pid>` on IOS-XE.
- Added parser support for `show processes cpu platform profile <profile>` on IOS-XE.
- Added parser support for `show processes cpu platform sorted <interval> profile <profile>` on IOS-XE.
- Added parser support for `show processes cpu platform sorted profile <profile>` on IOS-XE.
- Added parser support for `show processes cpu platform sorted` on IOS-XE.
- Added parser support for `show processes cpu platform` on IOS-XE.
- Added parser support for `show processes memory shared` on NX-OS.
- Added parser support for `show processes top once` on Arista EOS.
- Added parser support for `show protocols afi-all all` on IOS-XR.
- Added parser support for `show prp channel detail` on IOS-XE.
- Added parser support for `show ptp foreign-masters <interface>` on IOS-XR.
- Added parser support for `show ptp parent` on IOS-XE.
- Added parser support for `show ptp platform servo` on IOS-XR.
- Added parser support for `show ptp port <interface>` on IOS-XE.
- Added parser support for `show ptp time-property` on IOS-XE.
- Added parser support for `show qfp drops thresholds` on IOS-XE.
- Added parser support for `show radius server-group all` on IOS-XE.
- Added parser support for `show raw-socket tcp sessions local` on IOS-XE.
- Added parser support for `show raw-socket tcp sessions` on IOS-XE.
- Added parser support for `show raw-socket tcp statistic` on IOS-XE.
- Added parser support for `show redundancy application group <group-id>` and `show redundancy application group all` on IOS-XE.
- Added parser support for `show redundancy interchassis <group-id>` on IOS-XE.
- Added parser support for `show redundancy interchassis` on IOS-XE.
- Added parser support for `show redundancy linecard all` on IOS-XE.
- Added parser support for `show redundancy rpr` on IOS-XE.
- Added parser support for `show redundancy status` on NX-OS.
- Added parser support for `show redundancy switchover history` on IOS-XE.
- Added parser support for `show rep topology detail` on IOS-XE.
- Added parser support for `show rep topology segment <segment>` on IOS-XE.
- Added parser support for `show rep topology` on IOS and IOS-XE.
- Added parser support for `show rib client` on IOS-XE.
- Added parser support for `show rib ipv6 iid all` on IOS-XR.
- Added parser support for `show rip ipv6 [vrf <vrf>] database` on IOS-XR.
- Added parser support for `show rip ipv6 [vrf <vrf>] interface` on IOS-XR.
- Added parser support for `show rip ipv6 [vrf <vrf>] statistics` on IOS-XR.
- Added parser support for `show rip ipv6 [vrf <vrf>]` on IOS-XR.
- Added parser support for `show rom-mon switch <switch> <process>` on IOS-XE.
- Added parser support for `show rom-monitor <slot>` on IOS-XE.
- Added parser support for `show romvar` and `show romvar switch <switch>` on IOS-XE.
- Added parser support for `show router bgp routes vpn-ipv4` on Nokia SR OS.
- Added parser support for `show router bgp summary` on Nokia SR OS.
- Added parser support for `show router isis interface` on Nokia SR OS.
- Added parser support for `show router ldp interface` on Nokia SR OS.
- Added parser support for `show router mpls interface` on Nokia SR OS.
- Added parser support for `show router mpls lsp` on Nokia SR OS.
- Added parser support for `show router ospf interface` on Nokia SR OS.
- Added parser support for `show router pim interface` on Nokia SR OS.
- Added parser support for `show router rsvp interface` on Nokia SR OS.
- Added parser support for `show routing resource` on Palo Alto PAN-OS.
- Added parser support for `show routing` and `show routing <protocol>` on NX-OS.
- Added parser support for `show sampler <name>` on IOS-XE.
- Added parser support for `show sd-routing control local-properties summary` on IOS-XE.
- Added parser support for `show sd-routing control local-properties vbond` on IOS-XE.
- Added parser support for `show sd-routing control local-properties wan detail` on IOS-XE.
- Added parser support for `show sd-routing control local-properties wan ipv4` on IOS-XE.
- Added parser support for `show sd-routing control local-properties wan ipv6` on IOS-XE.
- Added parser support for `show sdm prefer custom` on IOS-XE.
- Added parser support for `show sdr detail` on IOS-XR.
- Added parser support for `show sdwan app-fwd cflowd flow-count` on IOS-XE.
- Added parser support for `show sdwan app-fwd dpi flows` on IOS-XE.
- Added parser support for `show sdwan app-fwd dpi summary` on IOS-XE.
- Added parser support for `show sdwan app-hosting oper-data` on IOS-XE.
- Added parser support for `show sdwan omp multicast-auto-discover` on IOS-XE.
- Added parser support for `show sdwan omp multicast-routes` on IOS-XE.
- Added parser support for `show sdwan policy access-list-associations` on IOS-XE.
- Added parser support for `show sdwan policy access-list-counters` on IOS-XE.
- Added parser support for `show sdwan policy app-route-policy-filter` on IOS-XE.
- Added parser support for `show sdwan policy data-policy-filter [<policy>]` on IOS-XE.
- Added parser support for `show sdwan policy ipv6 access-list-associations` on IOS-XE.
- Added parser support for `show sdwan policy ipv6 access-list-counters` on IOS-XE.
- Added parser support for `show sdwan policy service-path vpn <vpn> interface <interface> source-ip <source-ip> dest-ip <dest-ip> protocol <protocol> [all]` on IOS-XE.
- Added parser support for `show sdwan system on-demand [remote-system [system-ip <system-ip>]]` on IOS-XE.
- Added parser support for `show sdwan tenant <tenant> omp peers` on IOS-XE.
- Added parser support for `show sdwan tenant <tenant> omp routes` on IOS-XE.
- Added parser support for `show sdwan zbfw zonepair-statistics` on IOS-XE.
- Added parser support for `show sdwan zonebfwdp sessions` on IOS-XE.
- Added parser support for `show segment-routing local-block inconsistencies` on IOS-XR.
- Added parser support for `show segment-routing mapping-server prefix-sid-map ipv4 detail` on IOS-XR.
- Added parser support for `show segment-routing mpls connected-prefix-sid-map ipv4` on IOS-XE.
- Added parser support for `show segment-routing mpls connected-prefix-sid-map local ipv4` on IOS-XE.
- Added parser support for `show segment-routing mpls gb lock` on IOS-XE.
- Added parser support for `show segment-routing mpls gb` on IOS-XE.
- Added parser support for `show segment-routing mpls ipv4 connected-prefix-sid-map` on NX-OS.
- Added parser support for `show segment-routing mpls lb assigned-sids` on IOS-XE.
- Added parser support for `show segment-routing mpls lb lock` on IOS-XE.
- Added parser support for `show segment-routing mpls lb` on IOS-XE.
- Added parser support for `show segment-routing mpls mapping-server ipv4` on IOS-XE.
- Added parser support for `show segment-routing mpls state` on IOS-XE.
- Added parser support for `show segment-routing mpls` on NX-OS.
- Added parser support for `show segment-routing traffic-eng first-hop-resolution` on IOS-XE.
- Added parser support for `show segment-routing traffic-eng pcc lsp` on IOS-XR.
- Added parser support for `show segment-routing traffic-eng policy all detail` on IOS-XE.
- Added parser support for `show segment-routing traffic-eng policy all` on IOS-XE.
- Added parser support for `show segment-routing traffic-eng topology ipv4` on IOS-XE.
- Added parser support for `show service id <id> base` on Nokia SR OS.
- Added parser support for `show service id <id> interface` on Nokia SR OS.
- Added parser support for `show service id <id> sap` on Nokia SR OS.
- Added parser support for `show service sdp` on Nokia SR OS.
- Added parser support for `show service service-name-using` on Nokia SR OS.
- Added parser support for `show service service-using` on Nokia SR OS.
- Added parser support for `show service-acceleration high-availability status` on NX-OS.
- Added parser support for `show service-acceleration status details` on NX-OS.
- Added parser support for `show service-template` on IOS-XE.
- Added parser support for `show shmwin summary [location <location>]` on IOS-XR.
- Added parser support for `show smartpower categories` on IOS-XE.
- Added parser support for `show smartpower children` on IOS-XE.
- Added parser support for `show smartpower domain` on IOS-XE.
- Added parser support for `show smartpower level current children` on IOS-XE.
- Added parser support for `show smartpower usage` on IOS-XE.
- Added parser support for `show smartpower version` on IOS-XE.
- Added parser support for `show snmp mib bulkstat transfer` on IOS-XE.
- Added parser support for `show snmp mib ifmib ifindex` on IOS-XE.
- Added parser support for `show snmp mib` on IOS-XE.
- Added parser support for `show software authenticity keys` on IOS-XE.
- Added parser support for `show spanning-tree detail` on NX-OS.
- Added parser support for `show spanning-tree interface <interface> detail` on IOS-XE.
- Added parser support for `show spanning-tree issu-impact` on NX-OS.
- Added parser support for `show spanning-tree mst <name>` on IOS-XR.
- Added parser support for `show spanning-tree mst detail` on IOS-XE.
- Added parser support for `show spanning-tree mst detail` on NX-OS.
- Added parser support for `show spanning-tree mst interface <interface>` on IOS-XE.
- Added parser support for `show spanning-tree mstag <domain>` on IOS-XR.
- Added parser support for `show spanning-tree pvrst <name>` on IOS-XR.
- Added parser support for `show spanning-tree pvrstag <domain>` on IOS-XR.
- Added parser support for `show spanning-tree pvstag <domain>` on IOS-XR.
- Added parser support for `show spanning-tree summary totals` on IOS-XE.
- Added parser support for `show spanning-tree summary` on NX-OS.
- Added parser support for `show spanning-tree vlan <vlan> inconsistentports` on IOS-XE.
- Added parser support for `show stack-power detail switch <switch>` on IOS-XE.
- Added parser support for `show stack-power load-shedding` on IOS-XE.
- Added parser support for `show stackwise-virtual switch <switch> link` on IOS-XE.
- Added parser support for `show subscriber default-session` on IOS-XE.
- Added parser support for `show subscriber session all summary` on IOS-XR.
- Added parser support for `show subscriber session all` on IOS-XE.
- Added parser support for `show subscriber session detail` on IOS-XE.
- Added parser support for `show subscriber session detailed` on IOS-XE.
- Added parser support for `show subscriber session feature access-list` on IOS-XE.
- Added parser support for `show subscriber session feature l4redirect` on IOS-XE.
- Added parser support for `show subscriber session uid <uid> detailed` on IOS-XE.
- Added parser support for `show subscriber session uid <uid> feature access-list` on IOS-XE.
- Added parser support for `show subscriber session uid <uid> feature l4redirect` on IOS-XE.
- Added parser support for `show switch stack-bandwidth` on IOS-XE.
- Added parser support for `show switch stack-mode` on IOS-XE.
- Added parser support for `show switch stack-ports detail` on IOS-XE.
- Added parser support for `show switch stack-ring speed` on IOS-XE.
- Added parser support for `show switching-mode` on NX-OS.
- Added parser support for `show system cpu` on Nokia SR OS.
- Added parser support for `show system insecure configuration` on IOS-XE.
- Added parser support for `show system insecure profile` on IOS-XE.
- Added parser support for `show system integrity all compliance nonce <nonce>` on IOS-XE.
- Added parser support for `show system integrity all measurement nonce <nonce>` on IOS-XE.
- Added parser support for `show system integrity all trust_chain nonce <nonce>` on IOS-XE.
- Added parser support for `show system mode` on NX-OS.
- Added parser support for `show system mtu` on IOS-XE.
- Added parser support for `show system resources` on NX-OS.
- Added parser support for `show system routing mode` on NX-OS.
- Added parser support for `show system security mode` on IOS-XE.
- Added parser support for `show system stats` on IOS-XE.
- Added parser support for `show tcp detail pcb all` on IOS-XR.
- Added parser support for `show telemetry connection <index> detail` on IOS-XE.
- Added parser support for `show telemetry connection <index> subscription` on IOS-XE.
- Added parser support for `show telemetry ietf subscription <id> brief` on IOS-XE.
- Added parser support for `show telemetry ietf subscription <id> detail` on IOS-XE.
- Added parser support for `show telemetry ietf subscription <id> receiver` on IOS-XE.
- Added parser support for `show telemetry ietf subscription <id>` on IOS-XE.
- Added parser support for `show telemetry ietf subscription all receivers` on IOS-XE.
- Added parser support for `show telemetry ietf subscription dynamic brief` on IOS-XE.
- Added parser support for `show telemetry ietf subscription dynamic detail` on IOS-XE.
- Added parser support for `show telemetry ietf subscription dynamic` on IOS-XE.
- Added parser support for `show telemetry ietf subscription receiver` on IOS-XE.
- Added parser support for `show telemetry receiver all` on IOS-XE.
- Added parser support for `show telemetry receiver name <name>` on IOS-XE.
- Added parser support for `show template <template>` on IOS-XE.
- Added parser support for `show template binding target <interface>` on IOS-XE.
- Added parser support for `show template brief` on IOS-XE.
- Added parser support for `show template interface binding target <interface>` on IOS-XE.
- Added parser support for `show template interface source built-in Original all` on IOS-XE.
- Added parser support for `show template interface source user <template>` on IOS-XE.
- Added parser support for `show template service source user <template>` on IOS-XE.
- Added parser support for `show template` on IOS-XE.
- Added parser support for `show tenant <tenant> omp summary` on IOS-XE.
- Added parser support for `show tenant-summary` on IOS-XE.
- Added parser support for `show terminal` on IOS-XE.
- Added parser support for `show time-range <time-range-name>` on IOS-XE.
- Added parser support for `show topology detail <address-family> [multicast] all` and `show topology detail <address-family> [multicast] topo <topology>` on IOS-XE.
- Added parser support for `show topology detail all` on IOS-XE.
- Added parser support for `show topology detail vrf <vrf> all`, `show topology detail vrf <vrf> <address-family> [multicast] all`, and `show topology detail vrf <vrf> <address-family> [multicast] topo <topology>` on IOS-XE.
- Added parser support for `show topology` on IOS-XE.
- Added parser support for `show track <address-family> route` on IOS-XE.
- Added parser support for `show track dynamic` on IOS-XE.
- Added parser support for `show track list <subtype> brief` on NX-OS.
- Added parser support for `show traffic-collector external-interface` on IOS-XR.
- Added parser support for `show traffic-collector ipv4 counters prefix <prefix> detail` on IOS-XR.
- Added parser support for `show tunnel protection statistics` on IOS-XE.
- Added parser support for `show udld <interface>` on IOS-XE.
- Added parser support for `show umbrella config` on IOS-XE.
- Added parser support for `show umbrella deviceid` on IOS-XE.
- Added parser support for `show users` on NX-OS.
- Added parser support for `show utd engine standard config` on IOS-XE.
- Added parser support for `show utd engine standard statistics url` on IOS-XE.
- Added parser support for `show utd engine standard statistics` on IOS-XE.
- Added parser support for `show utd engine standard status` on IOS-XE.
- Added parser support for `show variables system` on IOS-XR.
- Added parser support for `show vdc detail` on NX-OS.
- Added parser support for `show vdc membership status` on NX-OS.
- Added parser support for `show vdc resource detail` and `show vdc resource <resource> detail` on NX-OS.
- Added parser support for `show vdc` on NX-OS.
- Added parser support for `show version RP <rp> <status>` on IOS-XE.
- Added parser support for `show version switch <switch-number> <route-processor> <mode>` on IOS-XE.
- Added parser support for `show vfi name <name>` on IOS-XE.
- Added parser support for `show virtual-service core` and `show virtual-service core name <name>` on NX-OS.
- Added parser support for `show virtual-service detail` and `show virtual-service detail name <name>` on NX-OS.
- Added parser support for `show virtual-service global` on NX-OS.
- Added parser support for `show virtual-service list` on NX-OS.
- Added parser support for `show virtual-service utilization name <name>` on NX-OS.
- Added parser support for `show vlan access-map` on IOS-XE.
- Added parser support for `show vlan counters` on NX-OS.
- Added parser support for `show vlan dot1q tag native` on IOS-XE.
- Added parser support for `show vlan filter` on IOS-XE.
- Added parser support for `show vlan id <vlan-id>` on IOS-XE.
- Added parser support for `show vlan interface` on IOS-XR.
- Added parser support for `show vlan internal usage` on IOS-XE.
- Added parser support for `show vlan mapping` on IOS-XE.
- Added parser support for `show vlan private-vlan type` on IOS-XE.
- Added parser support for `show vlan remote-span` on IOS-XE.
- Added parser support for `show vlan virtual-port` on IOS-XE.
- Added parser support for `show vlans dot1q <vlan> <interface>` on IOS-XE.
- Added parser support for `show vlans dot1q <vlan> second-dot1q <inner-vlan>` on IOS-XE.
- Added parser support for `show vmi neighbors detail` on IOS-XE.
- Added parser support for `show voice call summary` on IOS-XE.
- Added parser support for `show voice dsp a` on IOS-XE.
- Added parser support for `show voice dsp group all` on IOS-XE.
- Added parser support for `show voice dsp` on IOS-XE.
- Added parser support for `show vpc consistency-parameters global` on NX-OS.
- Added parser support for `show vpc orphan-ports` on NX-OS.
- Added parser support for `show vpdn group-select summary` on IOS-XE.
- Added parser support for `show vpdn tunnel pptp all` on IOS-XE.
- Added parser support for `show vpdn tunnel` on IOS-XE.
- Added parser support for `show vrf <vrf> detail` on NX-OS for named VRFs and `all`.
- Added parser support for `show vrf <vrf> interface [<interface>]` on NX-OS for named VRFs and `all`.
- Added parser support for `show vrf ipv6 <vrf>` on IOS-XE.
- Added parser support for `show vrrp statistics` on IOS-XR.
- Added parser support for `show vrrp summary` on NX-OS.
- Added parser support for `show vrrp vpn <vpn>` on IOS-XE.
- Added parser support for `show vxlan` on NX-OS.
- Added parser support for `show watchdog memory-state [location <location>]` on IOS-XR.
- Added parser support for `show wireless client mac <mac> detail` on IOS-XE.
- Added parser support for `show wireless client summary` on IOS-XE.
- Added parser support for `show wireless cts summary` on IOS-XE.
- Added parser support for `show wireless ewc-ap predownload status` on IOS-XE.
- Added parser support for `show wireless fabric client summary` on IOS-XE.
- Added parser support for `show wireless fabric summary` on IOS-XE.
- Added parser support for `show wireless fabric vnid mapping` on IOS-XE.
- Added parser support for `show wireless interface summary` on IOS-XE.
- Added parser support for `show wireless management trustpoint` on IOS-XE.
- Added parser support for `show wireless mobility ap-list` on IOS-XE.
- Added parser support for `show wireless mobility summary` on IOS-XE.
- Added parser support for `show wireless multicast` on IOS-XE.
- Added parser support for `show wireless profile flex summary` on IOS-XE.
- Added parser support for `show wireless profile policy detailed <policy>` on IOS-XE.
- Added parser support for `show wireless profile policy summary` on IOS-XE.
- Added parser support for `show wireless stats ap join summary` on IOS-XE.
- Added parser support for `show wireless stats client delete reasons` on IOS-XE.
- Added parser support for `show wireless stats client detail` on IOS-XE.
- Added parser support for `show wireless stats mobility` on IOS-XE.
- Added parser support for `show wireless tag site summary` on IOS-XE.
- Added parser support for `show wlan all` on IOS-XE.
- Added parser support for `show wlan id <wlan-id> client stats` on IOS-XE.
- Added parser support for `show wrr-queue bandwidth` on IOS-XE.
- Added parser support for `show wrr-queue cos-map` on IOS-XE.
- Added parser support for `show xconnect all` on IOS-XE.
- Added parser support for `show xdr linecard` on IOS-XE.
- Added parser support for `show xfsu eligibility` on IOS-XE.
- Added parser support for `show xfsu status` on IOS-XE.
- Added parser support for `show yang sync status` on IOS-XE.
- Added parser support for `show zone-pair security` on IOS-XE.
- Added parser support for full and single-entry `show consistency-checker mcast` scans on IOS-XE.
- Added support for three power supplies per switch in `show stack-power budgeting` on IOS-XE.
- IOS, IOS-XE and IOS-XR: about 100 more forms of commands that Muninn already parsed, such as `show interfaces <interface> switchport`, `show ip bgp neighbors <neighbor>`, `show mac address-table vlan <vlan>`, `show ip ospf <process> neighbor` and, on IOS-XR, `show ospf vrf <vrf> neighbor`. They return the same result as the command without the argument.
- IOS-XE: `show access-list`, `show adjacency`, `show aliases`, `show authentication sessions method details`, `show dot1x all`, `show interface link`, `show ip bgp neighbors advertised-routes`, `show ip prefix-list`, `show ipv6 access-lists`, `show object-group`, `show power available`, `show power status`, `show power supplies`, `show power used`, `show route-map`, `show spanning-tree root`, `show switch virtual`, using the parsers for the same output on IOS.
- IOS-XE: `show ip bgp vpnv4 all neighbors`.
- IOS: `show dhcp lease`, `show dmvpn`, `show file systems`, `show hosts summary`, `show interfaces description`, `show ip access-lists`, `show ip bgp`, `show ip eigrp interfaces detail`, `show ip eigrp neighbors detail`, `show ip http server status`, `show ip source binding`, `show redundancy`, `show stack-power`, `show switch detail`, `show vrf detail`, `show vrrp all`, `show vrrp brief`, using the parsers for the same output on IOS-XE.
- IOS: `show module`, including the submodule and online diagnostic tables.
- Parse DC supply types, states, and voltages from `show environment power` on IOS-XE.
- Parse HSRP hardware capabilities and group limits from `show standby capability` on IOS-XE.
- Parse IOS-XE LDP capability descriptions and versions from `show mpls ldp capabilities`.
- Parse IOS-XE LDP features, timers, and session settings from `show mpls ldp parameters`.
- Parse IOS-XE MPLS TE autorouting status and tunnel metrics from `show mpls traffic-eng autoroute`.
- Parse IOS-XE MPLS TE flooding, link bandwidth, and admission settings from `show mpls traffic-eng link-management summary`.
- Parse IOS-XE MPLS TE topology, link metrics, and bandwidth by priority from `show mpls traffic-eng topology`.
- Parse IOS-XE MPLS TE tunnel status, path options, RSVP signalling, and history from `show mpls traffic-eng tunnels`.
- Parse IOS-XE downstream generic label limits from `show mpls label range`.
- Parse IOS-XE fast reroute protection for MPLS TE tunnels and prefixes from `show mpls traffic-eng fast-reroute database`.
- Parse IOS-XE interface synchronization status and timers from `show mpls ldp igp sync`.
- Parse IOS-XE link and targeted hello sources and peer details from `show mpls ldp discovery`.
- Parse IOS-XE local and remote labels by VRF and prefix from `show mpls ldp bindings`.
- Parse IOS-XE mLDP peer state, paths, and next hops from `show mpls mldp neighbors`.
- Parse IOS-XE mLDP trees, upstream paths, and replication clients from `show mpls mldp database`.
- Parse IOS-XE signalling status, tunnel interfaces, and counts from `show mpls traffic-eng tunnels brief`.
- Parse KPI computation times and inventory records from `show product-analytics kpi report <report-id>` on IOS-XE.
- Parse KPI names and computation times by report from `show product-analytics kpi summary` on IOS-XE.
- Parse NETCONF-YANG feature states and SSH settings from `show netconf-yang status` on IOS-XE.
- Parse UTD dataplane settings by context from `show sdwan utd dataplane config` on IOS-XE.
- Parse UTD engine health and instance status from `show sdwan utd engine` on IOS-XE.
- Parse `show cts environment-data` on IOS-XE.
- Parse `show cts pacs` on IOS and IOS-XE.
- Parse `show cts role-based sgt-map all` on IOS-XE.
- Parse `show cts sxp connections` on IOS-XE.
- Parse `show port-security address` on IOS-XE.
- Parse `show port-security` on IOS-XE.
- Parse built-in supplies and paired wattages from `show environment power all` on IOS and IOS-XE.
- Parse configured and selected uplinks by address family from `show uac uplink` on IOS-XE.
- Parse fan speeds, airflow, and power supply fan states by switch from `show environment fan` on IOS-XE.
- Parse frame preemption status by interface from `show preemption summary` on IOS-XE.
- Parse internal telemetry connections and transport profiles from `show telemetry internal connection` on IOS-XE.
- Parse peer states and durations from `show cts sxp connections brief` on IOS-XE.
- Parse policy versions by product analytics report ID from `show product-analytics report summary` on IOS-XE.
- Parse signer and verifier details for running images and packages from `show software authenticity running` on IOS-XE.
- Parse telemetry peers and connection states by index from `show telemetry connection all` on IOS-XE.
- Parse telemetry protocol manager state and counters from `show telemetry internal protocol <protocol> manager <peer-ip> <port> source-vrf <vrf-id> <source-ip>` on IOS-XE.
- Parse telemetry sensor filters and data collectors from `show telemetry internal sensor stream <stream-type>` on IOS-XE.
- Parse telemetry sensor filters and data collectors from `show telemetry internal sensor subscription <subscription-id>` on IOS-XE.
- Parse telemetry subscription limits and counts by type from `show telemetry ietf subscription summary` on IOS-XE.
- Parse telemetry subscription statistics by connection from `show telemetry internal subscription all stats` on IOS-XE.
- Parse uplink autoconfiguration state and scores by VLAN from `show uac active-vlan` on IOS-XE.
- Parse uplink autoconfiguration state and scores by interface from `show uac active-port` on IOS-XE.
- Parse uplink probe counters and interface scores from `show uac uplink db` on IOS-XE.
- Recognized the reply that statistics are unavailable for `show platform hardware qfp active feature alg statistics login clear` on IOS-XE.

### Updated Parsers

- IOS `show adjacency` returns `reference_count`, the number printed after each address.
- IOS-XE `show power` and `show power detail` also return the redundancy mode and state, the number of active and available supplies, and the power summary, and parse output without any supplies.
- IOS-XE `show power` returns the main power supply and PoE module of routers under `power_modules`.
- NX-OS `show ip ospf neighbor` now returns `total_neighbors` for each OSPF process when the CLI prints the count.
- The IOS-XE `show dlep neighbor` parser now returns the printed socket number as `socket`.
- Viptela `show system status` now returns the controller compatibility, testbed mode, engineering signature, and control and data CPU counts.

### Fixed Parsers

- IOS `show ip mroute` and IOS-XE `show ip igmp snooping groups` and `show table-map` raise `EmptyOutputError` when the CLI prints no entries.
- IOS and IOS-XE `show endpoint-tracker` raises `ParseError` for output it doesn't recognize, instead of returning no trackers.
- IOS and IOS-XE `show interfaces switchport`: `Voice VLAN: dot1p` no longer raises `ParseError`, and `voice_vlan` is `"dot1p"`.
- IOS-XE `show environment power all`, `show env power` and `show env power all` read a power supply without input power.
- IOS-XE `show ip igmp snooping groups` and `show vlan mtu` raise `EmptyOutputError` when only the headings are printed, and `show license usage` does when an SD-WAN device is in controller mode.
- IOS-XE `show ip traffic` parses NHRP counters and returns `report_vrf_mismatch_drops` for IGMP. `show sdwan version` parses releases with a letter, such as `17.15.04c.0.107`. `show ip mroute`, `show ip mfib`, `show ip igmp groups`, `show ip msdp sa-cache`, `show l2vpn evpn mac`, `show l2vpn evpn mac ip`, `show vrrp brief`, `show standby delay` and `show endpoint-tracker records` raise `EmptyOutputError` when the CLI prints no entries, and `show mpls forwarding-table` raises `FeatureNotEnabledError` when MPLS isn't enabled.
- IOS-XE `show license status` and `show license all` parse output with a proxy, a zero reporting interval or trust code validity dates. They also return the transport `url`, the proxy settings as `proxy_address`, `proxy_port`, `proxy_username` and `proxy_password`, the `reporting_mode`, and `trust_code_installed_on` when one date is printed for the device.
- IOS-XE `show license status` parses output with a `License Conversion` section, and returns it as `license_conversion`.
- IOS-XE `show module`: supervisor rows keep their firmware, software and status when the redundancy table has a status column, and Catalyst 4500 rows without firmware are no longer dropped.
- IOS-XE `show power inline priority` raises `EmptyOutputError` when only the headings are printed.
- IOS-XE `show sdwan omp routes`: every path of a prefix is returned, instead of only the first one, and a row that can't be read raises `ParseError`.
- IOS-XR `show bgp nexthops` parses output without an address family heading and also returns `gateway_reference_count` and `gateway_af_bits`. `show l2vpn bridge-domain summary` parses the layout with VLAN switch, P2MP pseudowire and VNI counts. `show evpn ethernet-segment carving detail` and `show evpn internal-label` raise `EmptyOutputError` when only the headings are printed. The LPTS and bridge-domain commands raise `ParseError` for a row or count they can't read, instead of leaving it out.
- IOS-XR `show rip database` raises `EmptyOutputError` when the CLI says there are no routes to show.
- IOS-XR commands, such as `show lpts pifib hardware police location <location>`, raise `EmptyOutputError` when the CLI says the command is only supported on a line card.
- On IOS and IOS-XE, `show ip bgp neighbors` now returns indented peers, session settings, per-family counters, and TCP details.
- On IOS, `show ip bgp vpnv4 all neighbors` now returns address family translations, policy denials, refresh statistics, and TCP details.
- On IOS-XE, `show bgp all neighbors` now preserves address family headings and returns session timers and TCP details even when the CLI prints no per-peer family section.
- On IOS-XE, `show bgp ipv6 unicast neighbors` now preserves local AS options, configured timers, prefix counts, and TCP details.
- On IOS-XE, `show bgp neighbors` now returns indented peers, negotiated capabilities, community settings, and refresh statistics.
- On IOS-XE, `show ip bgp all neighbors` now preserves empty address family headings, BFD settings, message queue depths, and TCP details.
- On IOS-XE, `show ip nhrp` now returns the integer preference when printed for a mapping.
- On IOS-XE, `show ip protocols` now returns incoming and outgoing update filter lists for all interfaces and per interface, including the source and default setting.
- Return the overload bit of each level, with its suppressed prefixes and set time, in `overload_bit_levels` from `show isis` and `show isis protocol` on IOS-XR.

### Breaking Changes

- IOS `show ip bgp vpnv4 all neighbors` and IOS-XE `show bgp all neighbors` and `show ip bgp all neighbors`: neighbors are grouped by VRF, so an address used in two VRFs keeps both neighbors. `neighbors.<address>` is now `vrfs.<vrf>.neighbors.<address>`, with `default` when no VRF is printed, and the `vrf` field is gone.
- IOS-XE `show ip protocols`: `key_chain` is left out of a RIP interface when the CLI prints `none`.
- IOS-XE `show license all` parses output without a `License Usage` section, so `license_usage` can now be missing. Read it with `.get()`.
- IOS-XE `show license usage` parses headings that are only a license name in parentheses, and uses that name as the key. `license` can now be missing from an entry there and in `show license all`, so read it with `.get()`.
- IOS-XE `show module`: `ports` and `model` can now be missing, for slots without a readable card, and unreadable rows raise an error.
- IOS-XE `show module`: when the CLI prints a table for each switch, as StackWise Virtual pairs do, modules are under `switches.<switch>.modules` instead of `modules`, and `chassis` is under its switch. Before, only the last switch's modules were returned.
- IOS-XE `show power` returns the supplies of the `SW PID Serial#` table under `switches[<switch>].power_supplies[<slot letter>]`, with the same fields as `show environment all`. `model_no` and `type` can now be missing from a power supply, so read them with `.get()`.
- IOS-XE `show redundancy`: `configured_redundancy_mode` and `operating_redundancy_mode` can now be missing, because single-processor routers don't print them.
- IOS-XE `show stackwise-virtual link`: `link_status` and `protocol_status` can now be missing, so read them with `.get()`.
- IOS-XR `show bgp nexthops` and `show bgp all all nexthops` return a next hop printed with only a reference count, under the table ID `null`. `status`, `metric`, `notifications`, `last_rib_event` and `event_type` can now be missing, so read them with `.get()`.
- IOS-XR `show lpts pifib hardware police location <location>` parses the layout with a priority, policer IDs and a burst for each flow type. `burst_ms`, `policer_type` and `default_rate` can now be missing, so read them with `.get()`.
- Made `ingress_qos` and `egress_qos` optional for `show service sap-using` on Nokia SR OS when the CLI prints blanks or placeholders.
- NX-OS `show bfd neighbors` omits unavailable discriminators, hold multipliers, RH/RS, states, VRFs, and session types and preserves nonnumeric hold timers as strings.
- NX-OS `show bgp vrf all all neighbors` accepts dotted AS numbers as strings, omits missing AS numbers and peer indexes, and returns peers without a printed VRF under `neighbors`.
- NX-OS `show ip bgp summary` and `show bgp l2vpn evpn summary` now omit missing neighbor fields and table counters.
- NX-OS `show ip bgp` and `show bgp vrf all all` now omit placeholders for table version, router ID, and path weight.
- NX-OS `show ip eigrp neighbors` omits missing timers, uptime, queue counts, and sequence numbers and preserves nonnumeric timers as strings.
- On IOS and IOS-XE, `show environment power all` now omits unknown PID and serial values, makes supply status optional for built-in supplies, and raises an error for a row it cannot read, as do `show env power` and `show env power all` on IOS-XE.
- On IOS and IOS-XE, `show ip bgp neighbors` now returns `neighbors.<address>.remote_as` and `neighbors.<address>.local_as` as strings instead of integers, preserving dotted AS numbers.
- On IOS and IOS-XE, `show ip eigrp neighbors` moves `neighbors.<interface>.<address>` to `autonomous_systems.<as>.neighbors.<interface>.<address>` under an AS heading, prefixed by `vrfs.<vrf>` when a VRF is printed. Rows without a heading keep the original path.
- On IOS and IOS-XE, `show lldp neighbors detail` now makes `chassis_id` optional and uses the peer source MAC as the neighbor key when the chassis ID is absent.
- On IOS, `show ip bgp vpnv4 all neighbors` now returns `remote_as` and `local_as` under `vrfs.<vrf>.neighbors.<address>` as strings instead of integers, preserving dotted AS numbers.
- On IOS-XE, `show bgp all detail` now returns `address_families.<family>.routes.<prefix>.paths[].aggregator_as` as a string instead of an integer, including under `route_distinguishers.<rd>`.
- On IOS-XE, `show bgp all neighbors` now returns `remote_as` and `local_as` under `vrfs.<vrf>.neighbors.<address>` as strings instead of integers, preserving dotted AS numbers.
- On IOS-XE, `show bgp ipv6 unicast neighbors` now returns `neighbors.<address>.remote_as` and `neighbors.<address>.local_as` as strings instead of integers, preserving dotted AS numbers.
- On IOS-XE, `show bgp neighbors` now returns `neighbors.<address>.remote_as` and `neighbors.<address>.local_as` as strings instead of integers, preserving dotted AS numbers.
- On IOS-XE, `show bgp summary` now returns `local_as` and `neighbors.<address>.remote_as` as strings instead of integers and keeps dotted AS numbers as printed.
- On IOS-XE, `show env fan` now returns power supply fans printed without a switch in `fan_power_supplies`, and `switches` can be missing.
- On IOS-XE, `show environment all` can omit fan speed or state, sensor readings or units, and individual temperature fields when the CLI leaves them unreported.
- On IOS-XE, `show ip bgp all detail` now returns `address_families.<family>.routes.<prefix>.paths[].aggregator_as` as a string instead of an integer, including under `route_distinguishers.<rd>`.
- On IOS-XE, `show ip bgp all neighbors` now returns `remote_as` and `local_as` under `vrfs.<vrf>.neighbors.<address>` as strings instead of integers, preserving dotted AS numbers.
- On IOS-XE, `show ip eigrp neighbors detail` moves `neighbors.<interface>.<address>` to `autonomous_systems.<as>.neighbors.<interface>.<address>` under an AS heading, prefixed by `vrfs.<vrf>` when a VRF is printed. Rows without a heading keep the original path.
- On IOS-XE, `show ipv6 eigrp neighbors` moves `neighbors.<interface>.<address>` to `autonomous_systems.<as>.neighbors.<interface>.<address>` under an AS heading, prefixed by `vrfs.<vrf>` when a VRF is printed. Rows without a heading keep the original path.
- On IOS-XR, `show ospf interface` now makes `processes` optional because interfaces with a printed VRF appear under `vrfs`.
- On IOS-XR, `show rip database` now raises `EmptyOutputError` when only its heading is printed, instead of returning an empty `routes`.
- The IOS-XE `show device-tracking database` binding schema now marks `age` optional because MAC-filtered rows can leave it blank.
- The IOS-XE `show ipv6 route summary` schema now allows hexadecimal strings for `table_id`, while decimal IDs remain integers.
- The `domain_id`, `overlay_id`, `site_id`, `uptime`, and `routes` fields in `show sdwan omp peers` on IOS-XE are now optional for incomplete peers.
- The shared `show call-home` schema on IOS and IOS-XE now allows any alert group state and marks state and description as optional for sparse tables.
- The vBond peer `port` field in `show sdwan control local-properties` on IOS-XE is now optional when the CLI omits the port.
- Viptela `show system status`: `disks.<mount>.filesystem` can be missing, because some rows print no file system. The hypervisor type, cloud hosted flag and device role are now returned.

### Internal

- Align the `show sdwan omp peers` tests on IOS-XE with placeholder and duplicate-row handling.
- Generated schemas list union members in a fixed order.
- Key the unreleased IOS-XE `show xconnect all` parser by both ends of each cross-connect, and read VFI rows.
- Pre-commit no longer edits whitespace in captured parser fixtures.
- Read bridge domain interfaces and LDP peers without a host route in the unreleased IOS-XE bridge domain and LDP discovery parsers.
- Read bridge domain rows in the unreleased IOS-XE `show xconnect all` parser.
- Read more connection layouts in the unreleased IOS-XE `show cts sxp connections` and `show xconnect all` parsers.


## 0.17.0 - 2026-12-24

### Upgrading from 0.16.0

This release returns data that 0.16.0 left out without an error, and changes the results of the commands below. Pin `muninn-parsers<0.17` if your scripts use them and aren't ready. The entries under Breaking Changes and Fixed Parsers have the details.

#### Renamed or moved values

| Platform | Command | Change |
|---|---|---|
| IOS, IOS-XE | `show bfd neighbors details` | Six interval names now end in `_us` |
| IOS, IOS-XE | `show ip nat statistics` | Dynamic mappings keyed by policy instead of ID |
| IOS, IOS-XE | `show mpls l2transport vc` | `virtual_circuits[vc_id][destination]` |
| IOS-XE | `show dmvpn` | `peers[tunnel_address]` is a list of entries |
| IOS-XE | `show nve vni` | `bridge_domain` instead of `vlan` when the CLI prints `BD` |
| IOS-XE | `show radius statistics` | `last_source_port_identifiers[port]` |
| IOS-XR | `show access-lists afi-all`, `show access-lists ethernet-services` | Hit counter in `matches` instead of at the end of `match` |
| IOS-XR | `show bfd session destination <address> detail` | Latencies are floats |
| IOS-XR | `show l2vpn xconnect detail` | `vccv_cv_type` and `vccv_cc_type` hold the printed value, such as `0x6` |

#### Fields that can now be missing

Read these with `.get()`, or call `parse_with_nulls()` to get `None` for them.

| Platform | Command | Fields |
|---|---|---|
| IOS, IOS-XE | `show endpoint-tracker` | `probe_id`, `next_hop` |
| IOS-XE | `show crypto ikev2 stats` | `init_sa_rejected_queue_limit`, `sa_strength_enforcement_rejects` |
| IOS-XE | `show crypto map` | `type` |
| IOS-XE | `show endpoint-tracker static-route` | `rtt_msec` |
| IOS-XE | `show isis neighbors detail` | `ip_address` |
| IOS-XR | `admin show environment power` | `supply_type`, `input_voltage_a`, `input_voltage_b`, `input_current_a`, `input_current_b` |
| IOS-XR | `show ospfv3 neighbor` | `role` |

#### More rows raise `ParseError`

Some parsers skipped a row they couldn't read. The PIM, IGMP, MLD, endpoint tracker, certificate and power supply parsers listed under Fixed Parsers now raise `ParseError` instead.

### Added Parsers

- IOS: `show ip ospf`, `show ip ospf <process-id>`, `show ip bgp neighbors` and `show ip eigrp neighbors`, using the IOS-XE parsers.

### Updated Parsers

- IOS-XE parsers return more of the printed fields: `sessions_up_suspended` and `sessions_down_suspended` in `show sdwan bfd summary`, `source_interface` in `show flow exporter`, `trans_end_aging` in `show flow monitor`, `pending_event` in `show ip dhcp pool`, `relay_bindings_expired` and `port_based_allocation` in `show ip dhcp server statistics`, and `description` in `show ipv6 interface`.
- IOS-XR `show ospf interface` returns the router ID and address of the DR and BDR in `dr_router_id`, `dr_address`, `bdr_router_id` and `bdr_address`.

### Fixed Parsers

- IOS and IOS-XE `show ip ospf interface` read the address and area when the line has no interface ID, such as `Internet Address 10.12.0.1/24, Area 0, Attached via Interface Enable`. They were left out without an error, along with `attached_via` and the unnumbered interface.
- IOS and IOS-XE `show isis neighbors` and IOS-XE `show isis neighbors detail` return rows whose long system ID wraps onto a second line, and rows without an IP address. They were left out without an error. The detail command also returns `L1L2` adjacencies, and `show isis neighbors` returns the process tag of each interface in `tag`.
- IOS and IOS-XE: `show standby` returns `active_router_mac` when a `BFD enabled` line comes before it, and the BFD lines as `active_router_bfd_enabled` and `standby_router_bfd_enabled`. `show isis neighbors` and `show ip eigrp neighbors` raise `EmptyOutputError` when they print headings without neighbors.
- IOS-XE `show crypto pki certificates verbose` returns router self-signed certificates under their own heading instead of overwriting the certificate above, and also returns `storage` and an authority key ID printed after other extensions. `show crypto pki trustpoint status` returns a `certificate_requests` value of `None` and keeps masked fingerprints out of `subject_name`. `show cts role-based permissions` parses output without any policies, and `show endpoint-tracker tracker-group` raises `EmptyOutputError` when only the headings are printed.
- IOS-XE `show endpoint-tracker static-route` raises `EmptyOutputError` when only the heading is printed.
- IOS-XE `show endpoint-tracker tracker-group` reads the `Address Family` column into `address_family`. `show endpoint-tracker` and its `records`, `static-route` and `tracker-group` forms raise `ParseError` for a row they can't read, instead of leaving it out.
- IOS-XE `show ip ospf nsr` parses output whose `Active RP` line starts with a space.
- IOS-XE `show ip ospf traffic` parses output with only the global statistics. IOS-XE `show network-clocks synchronization` reads the `#` and `&` markers as `force_selected` and `manually_switched` instead of as part of the interface name. IOS and IOS-XE `show crypto pki certificates`, and IOS-XE `show crypto pki certificates verbose` and `show crypto pki certificate pem`, raise `ParseError` when a trustpoint has two different certificates of the same type, instead of returning only the last one.
- IOS-XE `show ip ospf traffic` returns every header and LSA error counter, including those that are 0, and no longer reports a process's error counts on its last interface. It also returns the traffic summary of each process in `summary_traffic`, statistics by neighbor in `neighbors`, the queues' `max_delay`, and every process instead of only one.
- IOS-XE `show ipv6 interface` returns interfaces that are administratively down, which it left out without an error while adding some of their values to the interface above. It also keeps addresses printed with flags such as `[TEN]`, and returns the flags.
- IOS-XE `show radius statistics` returns the access reject and accept counters, last used source ports and elapsed time when their lines are indented.
- IOS-XE `show switch stack-ports summary` parses a cable length of `No cable`, and IOS-XR `show install commit summary` parses the layout with a counted package list, in `package_count` and `committed_packages`. IOS-XE `show vlan private-vlan`, `show storm-control`, `show ip verify source` and `show interfaces transceiver detail` raise `EmptyOutputError` when there is nothing to list.
- IOS-XR `admin show environment power` returns a supply status of several words in full, reads a used power value followed by `/-`, and raises `ParseError` for a card row it can't read instead of leaving it out.
- IOS-XR `show access-lists afi-all` and `show access-lists ethernet-services` return a rule's hit counter in `matches` instead of at the end of `match`. IOS-XR `admin show environment power` raises `ParseError` for a power supply row it can't read, instead of leaving it out.
- IOS-XR `show bfd session destination <address> detail` accepts a session owner whose intervals use different units. It also returns intervals printed in seconds and echo latency printed in microseconds, which it left out without an error.
- IOS-XR `show eigrp ipv4 neighbors` and its `detail` form raise `FeatureNotEnabledError` when EIGRP isn't configured, and `show msdp statistics peer` raises `EmptyOutputError` when there are no peers.
- IOS-XR `show igmp interface` and `show mld interface` read `protocol_status` from `IGMP_AFD is enabled on interface`, which was left out without an error. They also return the multihoming status and location, and raise `ParseError` on a line they don't recognize.
- IOS-XR `show l2vpn xconnect detail` parses pseudowires that are down, backup pseudowires (in `backup`, as in `show l2vpn xconnect`) and ACs in a redundancy group. A value printed as `unknown` is left out. It also returns the encapsulation and protocol of LDP pseudowires, the pseudowire class, the reason a segment is down, the incoming and outgoing status, MAC withdraw counts and when the pseudowire last went down.
- IOS-XR `show lldp` raises `FeatureNotEnabledError` when LLDP is off, and IOS-XE `show nve vni` and `show nve peers` raise `EmptyOutputError` when there are no entries. All three raised `ParseError`.
- IOS-XR `show ospf interface` keeps adjacent neighbors printed with a note such as `(Designated Router)`, which it left out without an error.
- IOS-XR `show ospfv3 interface` accepts interfaces that are administratively down.
- IOS-XR `show ospfv3` accepts a process heading that ends with the VRF name, and `show ospfv3 interface` accepts broadcast interfaces and lines with an MTU. It also returns the bandwidth, RIB LC sync, MTU, priority, DR and BDR.
- IOS-XR `show pim ipv4 interface` returns the interfaces whose DR is `this system` or `not elected`, which it left out without an error. `dr_address` holds that text as printed. This command and `show pim ipv4 neighbor` now raise `ParseError` for a row they can't read.
- IOS-XR: `show rip` parses when the default metric is `Not set`, `show eigrp ipv4 neighbors` parses a process without a name (keyed `null`) and detail lines without a prefix count, and `show interfaces description` leaves out `description` for every interface that has none. `show lacp` and `show evpn ethernet-segment` raise `EmptyOutputError` when there is nothing to list.
- These commands now raise `EmptyOutputError` instead of `ParseError` when the CLI output says there is nothing to report: `show hsrp`, `show isis segment-routing srv6 locators`, `show mld interface`, `show msdp peer`, `show msdp summary`, `show pim ipv4 group-map`, `show pim ipv4 interface`, `show pim ipv4 neighbor`, `show pim vrf all ipv4 interface detail` and `show static vrf all ipv6 topology detail` on IOS-XR, and `show dmvpn` and `show ip pim rp mapping` on IOS-XE. IOS-XR `show pce ipv4 peer` and `show pce lsp` raise `FeatureNotEnabledError` when the PCE process is not running.

### Breaking Changes

- IOS and IOS-XE `show bfd neighbors details`: intervals that the CLI prints in microseconds have names ending in `_us`. `timers.tx_interval_ms` and `timers.rx_interval_ms` are now `tx_interval_us` and `rx_interval_us`, `received_min_rx_interval` is `received_min_rx_interval_us`, and `min_tx_interval`, `min_rx_interval` and `min_echo_interval` under `last_packet` are `min_tx_interval_us`, `min_rx_interval_us` and `min_echo_interval_us`. The values don't change.
- IOS and IOS-XE `show endpoint-tracker` returns tracker groups, whose rows were left out because they print `-` for the RTT, probe ID and next hop. `probe_id` and `next_hop` can now be missing, so read them with `.get()`.
- IOS and IOS-XE `show ip nat statistics`: dynamic mappings are keyed by policy, such as `access-list 10`, instead of the mapping ID. `dynamic_mappings["inside_source"]["1"]` is now `dynamic_mappings["inside_source"]["access-list 10"]`, and the ID is in its `id` field.
- IOS and IOS-XE `show mpls l2transport vc`: virtual circuits are keyed by VC ID, then destination address, so a backup pseudowire no longer replaces the primary with the same VC ID. `virtual_circuits["100"]` is now `virtual_circuits["100"]["10.0.0.2"]`.
- IOS-XE `show crypto ikev2 stats`: `init_sa_rejected_queue_limit` and `sa_strength_enforcement_rejects` are left out when the release does not print them, instead of raising `ParseError`. Read them with `.get()`.
- IOS-XE `show crypto map` parses the maps of SD-WAN tunnels, which print no map type and no access list name. `type` can now be missing, so read it with `.get()`. The entries of an access list without a name are in `access_list_entries`.
- IOS-XE `show dmvpn`: `interfaces.<interface>.peers` is keyed by the peer's tunnel address instead of a row number, and each address holds a list of entries because the CLI can print an address more than once. Replace `peers["1"]` with `peers["10.253.0.1"][0]`.
- IOS-XE `show endpoint-tracker static-route` returns a tracker whose RTT is `Timeout`, which was left out before. `rtt_msec` can now be missing, so read it with `.get()`.
- IOS-XE `show isis neighbors detail`: `ip_address` is left out for a neighbor printed without one, instead of leaving out the neighbor. Read it with `.get()`.
- IOS-XE `show nve vni`: when the CLI prints a `BD` column, its value is now `vnis.<vni>.bridge_domain` instead of `vlan`. Output with a `VLAN` column is unchanged.
- IOS-XE `show radius statistics` returns every last used source port. Replace `last_source_port_identifier[1]` with `last_source_port_identifiers[port]`, where `port` is what `last_source_port_identifier[0]` returned. `triple_counters` no longer has a `Source Port Range` entry, and the range is in `source_port_range`.
- IOS-XR `admin show environment power` reads power shelves, whose supplies have `input_voltage`, `input_current` and `power_shelf`, with totals in `power_shelf_totals`. `supply_type`, `input_voltage_a`, `input_voltage_b`, `input_current_a` and `input_current_b` can now be missing, so read them with `.get()`.
- IOS-XR `show bfd session destination <address> detail`: `min_latency_ms`, `max_latency_ms` and `avg_latency_ms` are floats instead of integers, because the CLI can print microseconds. For example, `1105 us` is `1.105`.
- IOS-XR `show l2vpn xconnect detail`: `vccv_cv_type` and `vccv_cc_type` hold the printed value, such as `0x6`, instead of the last name below it. All the names are in the lists `vccv_cv_type_names` and `vccv_cc_type_names`, as in `show l2vpn bridge-domain detail`.
- IOS-XR `show ospfv3 neighbor`: `role` is left out for neighbors printed as `FULL/  -`, such as point-to-point ones, instead of raising `ParseError`. Read it with `.get()`.

### Internal

- Added real captures of a pseudowire that is down to the IOS-XR `show l2vpn xconnect detail` fixtures.
- The check for an empty IOS-XE `show dmvpn` table no longer slows down on output with tunnels.


## 0.16.0 - 2026-12-22

### Upgrading from 0.15.0

Most parsers change in this release. Update your scripts before you upgrade, or pin `muninn-parsers<0.16` until you can.

#### Fields the CLI did not print are left out

Muninn 0.15.0 filled in values such as `0`, `False`, `Unknown` or an empty dictionary when the CLI output did not include a field. `parse()` now leaves those fields out, so reading one with brackets can raise `KeyError`. For example, IOS-XE `show crypto isakmp policy` only returns `default_ike_policy` when the CLI prints a default policy:

```python
result["default_ike_policy"]  # 0.15.0: False. 0.16.0: KeyError when not printed
result.get("default_ike_policy")  # 0.16.0: None when not printed
```

To keep every field on every entry, call `parse_with_nulls()`, which sets unreported fields to `None`:

```python
result = muninn.Muninn().parse_with_nulls("iosxe", "show crypto isakmp policy", output)
result["default_ike_policy"]  # None when not printed
```

An empty table is still returned as `{}` or `[]` when the CLI output says that it has no entries.

#### Saved results need to be regenerated

A result saved from 0.15.0 can differ from a 0.16.0 result for the same CLI output. Regenerate any baselines or snapshots you compare against.

#### More output raises an exception

These exceptions are raised by `Muninn` and by direct calls such as `ShowClockParser.parse()`, which used to raise `ValueError`:

| CLI output | Exception | Also caught by |
|---|---|---|
| Nothing to parse | `EmptyOutputError` | `MuninnError` |
| Only says that a feature is off | `FeatureNotEnabledError` | `EmptyOutputError` |
| Says that the command was rejected | `CommandRejectedError` | `ParseError` |
| Cannot be read without guessing or losing data | `ParseError` | `MuninnError` |

#### Some results have a new shape

These commands move data, usually because two rows could overwrite each other. The entries under Breaking Changes give the old and new paths.

| Platform | Command | New shape |
|---|---|---|
| IOS, IOS-XE | `show cdp neighbors` | `neighbors[local_interface][device_id][port_id]` |
| IOS | `show crypto session detail` | ESP SAs keyed by SPI |
| IOS, IOS-XE | `show ip dhcp snooping binding` | `interfaces[name].vlans[vlan][mac][ip]` |
| IOS | `show ip eigrp topology` | `autonomous_systems` and `vrfs` |
| IOS, IOS-XE | `show ip ospf database` | `sections` keyed by LSA type |
| IOS, IOS-XE | `show mac address-table` | `tables[heading].mac_table[vlan][mac]` when headings are printed |
| IOS, IOS-XE | `show processes memory` | `pools[name]` |
| IOS, IOS-XE | `show version` | `switch_stack` keyed by switch number |
| IOS | `show authentication sessions method details` | `ipv6_addresses` list |
| IOS | `show crypto ipsec sa detail` | `interfaces[name].selectors[local][remote]` |
| IOS | `show ip bgp neighbors advertised-routes` | `routes[prefix]` is a list of paths |
| IOS | `show ip ospf database network`, `router` | `processes[id]` |
| IOS | `show object-group` | Hosts, networks and nested groups are lists |
| IOS-XE | `show ip ospf database opaque-area`, `opaque-link`, `summary` | Keyed by LSA type or area ID |
| IOS-XE | `show platform hardware authentication status`, `show power`, `show power detail` | No `switches["1"]` unless a switch is printed |
| IOS-XE | `show udld neighbor` | `neighbors[local_interface][device_name][port_id]` |
| IOS-XE | `show vrrp all`, `show vrrp detail` | `interfaces[name].groups[group].address_families[family]` |
| IOS-XR | `admin show environment fan` | Fans keyed by printed name |
| IOS-XR | `show bfd session`, `show bfd sessions` | `[interface][destination]` |
| IOS-XR | `show bgp summary`, `all evpn`, `instance all` and `vpnv4 unicast` summaries | Address family name instead of `default` |
| IOS-XR | `show evpn evi mac` | `[evi][mac][ip]` |
| IOS-XR | `show isis adjacency`, `show isis database detail`, `show isis statistics` | Grouped by instance |
| IOS-XR | `show isis hostname` | `levels` is a list |
| IOS-XR | `show l2vpn bridge-domain detail`, `brief location` | `bridge_domains` keyed by `group:name` |
| IOS-XR | `show lldp neighbors detail` | `neighbors[local_interface][chassis_id][port_id]` |
| IOS-XR | `show mpls ldp neighbor detail` | Families keyed `IPv4` and `IPv6` |
| IOS-XR | `show ospf interface` | `neighbors` is a list |
| NX-OS | `show bgp all dampening flap-statistics` | Networks nested by route distinguisher when printed |
| NX-OS | `show bgp vrf all ipv4 unicast detail` | `paths` is a list |
| NX-OS | `show hsrp all` | `interfaces[name].groups[group]` |
| NX-OS | `show ip arp detail vrf all` | `interfaces[name][address]` |
| NX-OS | `show ip eigrp neighbors` | `processes[as].vrfs[vrf].neighbors[address]` |
| NX-OS | `show processes cpu` | `processes[pid]` |
| NX-OS | `show vlan access-map` | `access_maps[name][sequence]` |
| Arista EOS | `show ip bgp detail` | `paths` is a list |
| Arista EOS | `show ip ospf database` | LSA types keyed by printed heading |
| PAN-OS | `show routing route` | `[virtual_router][prefix]` is a list |

#### Some parser modules were renamed

If you import parsers directly, modules with a hyphen in their name now use an underscore, such as `muninn.parsers.ios.show_class_map`. The Breaking Changes entry that starts with "Update direct parser imports" lists every rename. Calling `Muninn().parse()` with a command is not affected.

### Added Parsers

- Accept IOS `show ip route vrf` with a named VRF.
- Accept IOS `show policy-map interface` with a named output interface.
- Add the Cisco SD-WAN controller OS (`viptela`, `cisco_viptela`) for Manager, Controller and Validator, with parsers for `show version` and `show system status`.
- Added ACI parsing for `show interface switchport`.
- Added ACI parsing for `show interface`.
- Added ACI parsing for `show inventory`.
- Added ACI parsing for `show ip interface mgmt0`.
- Added ACI parsing for `show vrf all detail`.
- Added IOS parsing for `show interface <interface> switchport`.
- Added IOS parsing for `show spanning-tree interface <interface>`.
- Added IOS-XE parsing for `show aaa servers` to report RADIUS endpoints, availability and service failures.
- Added IOS-XE parsing for `show access-session interface <interface> details`.
- Added IOS-XE parsing for `show access-session`.
- Added IOS-XE parsing for `show adjacency detail`.
- Added IOS-XE parsing for `show archive`.
- Added IOS-XE parsing for `show arp [<interface-or-ip>]`.
- Added IOS-XE parsing for `show authentication sessions interface <interface> details`.
- Added IOS-XE parsing for `show authentication sessions`.
- Added IOS-XE parsing for `show banner exec`.
- Added IOS-XE parsing for `show bfd neighbors details`.
- Added IOS-XE parsing for `show bfd neighbors`.
- Added IOS-XE parsing for `show bgp l2vpn evpn summary`.
- Added IOS-XE parsing for `show class-map [<name>]`.
- Added IOS-XE parsing for `show crypto gdoi gm acl download` and `show crypto gdoi gm acl local`.
- Added IOS-XE parsing for `show crypto gdoi gm pubkey`.
- Added IOS-XE parsing for `show crypto gdoi ipsec sa`.
- Added IOS-XE parsing for `show crypto gdoi rekey sa`.
- Added IOS-XE parsing for `show crypto ikev2 sa detail`.
- Added IOS-XE parsing for `show crypto ikev2 sa`.
- Added IOS-XE parsing for `show crypto ikev2 session`.
- Added IOS-XE parsing for `show crypto ipsec sa detail`.
- Added IOS-XE parsing for `show crypto ipsec sa`.
- Added IOS-XE parsing for `show crypto key mypubkey rsa <key-name>`, including key size and storage information.
- Added IOS-XE parsing for `show crypto map`.
- Added IOS-XE parsing for `show crypto pki certificates <trustpoint>`.
- Added IOS-XE parsing for `show crypto pki certificates`.
- Added IOS-XE parsing for `show crypto session detail`.
- Added IOS-XE parsing for `show crypto session`.
- Added IOS-XE parsing for `show cts role-based permissions`.
- Added IOS-XE parsing for `show device-tracking database`.
- Added IOS-XE parsing for `show dot1x all details`.
- Added IOS-XE parsing for `show endpoint-tracker`.
- Added IOS-XE parsing for `show env fan`.
- Added IOS-XE parsing for `show env power all`.
- Added IOS-XE parsing for `show env power`.
- Added IOS-XE parsing for `show env temperature`.
- Added IOS-XE parsing for `show environment power all`.
- Added IOS-XE parsing for `show environment temperature`.
- Added IOS-XE parsing for `show errdisable recovery`.
- Added IOS-XE parsing for `show etherchannel load-balancing`.
- Added IOS-XE parsing for `show flow exporter`.
- Added IOS-XE parsing for `show flow monitor <name> cache`.
- Added IOS-XE parsing for `show flow monitor`.
- Added IOS-XE parsing for `show hosts`.
- Added IOS-XE parsing for `show install summary`.
- Added IOS-XE parsing for `show interfaces <interface> counters errors`.
- Added IOS-XE parsing for `show interfaces <interface> link`.
- Added IOS-XE parsing for `show interfaces <interface> transceiver`.
- Added IOS-XE parsing for `show interfaces counters errors`.
- Added IOS-XE parsing for `show interfaces description`.
- Added IOS-XE parsing for `show interfaces link`.
- Added IOS-XE parsing for `show interfaces status err-disabled`.
- Added IOS-XE parsing for `show interfaces transceiver detail`.
- Added IOS-XE parsing for `show interfaces transceiver`.
- Added IOS-XE parsing for `show ip arp inspection vlan <vlan>`.
- Added IOS-XE parsing for `show ip bgp <address-family> neighbors <neighbor> advertised-routes`.
- Added IOS-XE parsing for `show ip bgp neighbors <neighbor> advertised-routes`.
- Added IOS-XE parsing for `show ip cef summary`.
- Added IOS-XE parsing for `show ip cef`.
- Added IOS-XE parsing for `show ip dhcp pool`.
- Added IOS-XE parsing for `show ip dhcp server statistics`.
- Added IOS-XE parsing for `show ip dhcp snooping database`.
- Added IOS-XE parsing for `show ip eigrp topology`.
- Added IOS-XE parsing for `show ip eigrp vrf <vrf> topology`.
- Added IOS-XE parsing for `show ip igmp groups`.
- Added IOS-XE parsing for `show ip igmp interface`.
- Added IOS-XE parsing for `show ip igmp snooping groups`.
- Added IOS-XE parsing for `show ip igmp snooping`.
- Added IOS-XE parsing for `show ip mfib`.
- Added IOS-XE parsing for `show ip mroute count`.
- Added IOS-XE parsing for `show ip msdp peer`.
- Added IOS-XE parsing for `show ip msdp sa-cache`.
- Added IOS-XE parsing for `show ip nhrp`.
- Added IOS-XE parsing for `show ip ospf database network`.
- Added IOS-XE parsing for `show ip ospf database router`.
- Added IOS-XE parsing for `show ip ospf interface brief`.
- Added IOS-XE parsing for `show ip ospf neighbor detail`.
- Added IOS-XE parsing for `show ip pim rp mapping`.
- Added IOS-XE parsing for `show ip pim rp`.
- Added IOS-XE parsing for `show ip pim vrf {vrf} autorp` to report Auto-RP discovery and listener settings in each VRF.
- Added IOS-XE parsing for `show ip pim vrf {vrf} interface` to report PIM interface settings and DR election in each VRF.
- Added IOS-XE parsing for `show ip pim vrf {vrf} neighbor` to report PIM adjacencies in each VRF.
- Added IOS-XE parsing for `show ip pim vrf {vrf} rp` to report multicast group mappings in each VRF.
- Added IOS-XE parsing for `show ip pim vrf {vrf} tunnel` to report PIM register tunnels in each VRF.
- Added IOS-XE parsing for `show ip route 0.0.0.0`.
- Added IOS-XE parsing for `show ip source binding`.
- Added IOS-XE parsing for `show ip traffic`.
- Added IOS-XE parsing for `show ip verify source`.
- Added IOS-XE parsing for `show ipv6 access-list [<name>]`.
- Added IOS-XE parsing for `show ipv6 eigrp topology` to report IPv6 EIGRP prefixes, metrics and successor paths.
- Added IOS-XE parsing for `show ipv6 interface brief`.
- Added IOS-XE parsing for `show ipv6 neighbors [<interface>]`.
- Added IOS-XE parsing for `show ipv6 ospf graceful-restart` to report OSPFv3 graceful restart helper policy.
- Added IOS-XE parsing for `show ipv6 route summary`.
- Added IOS-XE parsing for `show key chain`.
- Added IOS-XE parsing for `show l2vpn evpn mac ip`.
- Added IOS-XE parsing for `show l2vpn evpn mac`.
- Added IOS-XE parsing for `show lacp counters`.
- Added IOS-XE parsing for `show lacp neighbor`.
- Added IOS-XE parsing for `show license all`.
- Added IOS-XE parsing for `show license status`.
- Added IOS-XE parsing for `show license udi`.
- Added IOS-XE parsing for `show license usage`.
- Added IOS-XE parsing for `show license`.
- Added IOS-XE parsing for `show line <line>`, which shows one line by its absolute number.
- Added IOS-XE parsing for `show line vty <line>`.
- Added IOS-XE parsing for `show line | include VTY`.
- Added IOS-XE parsing for `show lisp session`.
- Added IOS-XE parsing for `show lldp neighbors <interface> detail`.
- Added IOS-XE parsing for `show memory`.
- Added IOS-XE parsing for `show mka sessions detail` to report the status, latest and old SAK, timers, policy and peers of every MKA session on an interface.
- Added IOS-XE parsing for `show monitor capture <name>`.
- Added IOS-XE parsing for `show monitor capture`.
- Added IOS-XE parsing for `show mpls interfaces <interface>`.
- Added IOS-XE parsing for `show mpls interfaces`.
- Added IOS-XE parsing for `show mpls l2transport vc`.
- Added IOS-XE parsing for `show ntp status` to report NTP synchronization and clock source.
- Added IOS-XE parsing for `show platform diag`.
- Added IOS-XE parsing for `show port-security interface <interface>`.
- Added IOS-XE parsing for `show ptp brief`.
- Added IOS-XE parsing for `show ptp clock`.
- Added IOS-XE parsing for `show redundancy states`.
- Added IOS-XE parsing for `show sdm prefer`.
- Added IOS-XE parsing for `show snmp community` to report SNMP community access restrictions without storing identities.
- Added IOS-XE parsing for `show snmp engineID` to report remote SNMP engine bindings.
- Added IOS-XE parsing for `show snmp group` to report SNMP group permissions by security model and context.
- Added IOS-XE parsing for `show snmp host` to report SNMP notification destinations and security models.
- Added IOS-XE parsing for `show snmp user`.
- Added IOS-XE parsing for `show snmp` to report SNMP configuration and error counters.
- Added IOS-XE parsing for `show spanning-tree inconsistentports`.
- Added IOS-XE parsing for `show spanning-tree instances`.
- Added IOS-XE parsing for `show spanning-tree mst configuration`.
- Added IOS-XE parsing for `show stackwise-virtual dual-active-detection pagp`.
- Added IOS-XE parsing for `show storm-control`.
- Added IOS-XE parsing for `show switch stack-ports summary`.
- Added IOS-XE parsing for `show switch stack-ports`.
- Added IOS-XE parsing for `show tacacs` to report TACACS+ server state and connection failures.
- Added IOS-XE parsing for `show version installed` and `show version running`.
- Added IOS-XE parsing for `show vlan private-vlan`.
- Added IOS-XE parsing for `show vlans <vlan>`.
- Added IOS-XE parsing for `show vtp password`.
- Added IOS-XE parsing for `traceroute [<ip>]`.
- Added IOS-XR `show bgp neighbor <neighbor>` parsing with configured timers and fast fallover.
- Added IOS-XR `show cef <prefix>` parsing to read the forwarding action and path properties.
- Added IOS-XR `show clock detail` parsing to read the clock and its synchronization source.
- Added IOS-XR `show flow exporter <exporter> location <location>` parsing to read operational status and drop counters.
- Added IOS-XR `show flow exporter-map <map>` parsing to read effective collector settings and source addresses.
- Added IOS-XR `show flow monitor-map <map>` parsing to read flow records, exporter bindings and cache settings.
- Added IOS-XR `show install active summary` parsing to read release labels and optional package versions.
- Added IOS-XR `show memory summary` parsing to read physical, application and shared pools by node.
- Added IOS-XR `show mpls forwarding tunnels <tunnel> detail` support with encapsulation sizes.
- Added IOS-XR `show mpls traffic-eng tunnel <tunnel>` parsing with delay, reoptimization and path-invalidation settings.
- Added IOS-XR `show mpls traffic-eng tunnels brief` parsing for tunnel status and state by name and destination.
- Added IOS-XR `show mpls traffic-eng tunnels tabular` parsing for local tunnel numbers and remote LSP groups.
- Added IOS-XR `show mpls traffic-eng tunnels` parsing for tunnel configuration, path options and signalling state.
- Added IOS-XR `show qos interface <interface> input` parsing to read hierarchical ingress classes, markings and policers.
- Added IOS-XR `show route vrf <vrf> ipv4 static` parsing for installed routes and multipath targets.
- Added IOS-XR `show rsvp interface` parsing for RSVP bandwidth limits and utilization by interface.
- Added IOS-XR `show rsvp session` parsing for RSVP sessions by type, destination, port and protocol or extended tunnel ID.
- Added IOS-XR `show running-config flow exporter-map` parsing to read configured exporter maps by name.
- Added IOS-XR parsers for `show rpl route-policy`, returning each policy's statements, conditions, referenced sets, set actions and terminal actions, and `show rpl route-policy brief`, returning the policy names.
- Added IOS-XR parsing for `show access-lists afi-all`.
- Added IOS-XR parsing for `show access-lists ethernet-services`.
- Added IOS-XR parsing for `show arp detail`.
- Added IOS-XR parsing for `show arp traffic detail`.
- Added IOS-XR parsing for `show bfd session destination <ip-address> detail`.
- Added IOS-XR parsing for `show bfd session destination <ip-address>`.
- Added IOS-XR parsing for `show bgp <address-family> <prefix>`.
- Added IOS-XR parsing for `show bgp all all nexthops`.
- Added IOS-XR parsing for `show bgp dampened-paths`.
- Added IOS-XR parsing for `show bgp ipv4 labeled-unicast summary`, `show bgp l2vpn vpls summary` and `show bgp l2vpn vpws summary`.
- Added IOS-XR parsing for `show bgp l2vpn vpls`.
- Added IOS-XR parsing for `show bgp nexthops`.
- Added IOS-XR parsing for `show bgp vrf <vrf> ipv4 unicast`.
- Added IOS-XR parsing for `show bgp vrf all ipv4 labeled-unicast summary`.
- Added IOS-XR parsing for `show cef <prefix> detail`.
- Added IOS-XR parsing for `show controllers optics <port>`.
- Added IOS-XR parsing for `show dhcp ipv4 server binding`.
- Added IOS-XR parsing for `show eigrp ipv4 neighbors detail`.
- Added IOS-XR parsing for `show eigrp ipv4 neighbors`.
- Added IOS-XR parsing for `show ethernet tags`.
- Added IOS-XR parsing for `show evpn ethernet-segment carving detail`.
- Added IOS-XR parsing for `show evpn ethernet-segment detail`.
- Added IOS-XR parsing for `show evpn ethernet-segment`.
- Added IOS-XR parsing for `show evpn evi inclusive-multicast detail`.
- Added IOS-XR parsing for `show evpn evi inclusive-multicast`.
- Added IOS-XR parsing for `show evpn evi mac detail`.
- Added IOS-XR parsing for `show evpn evi mac private`.
- Added IOS-XR parsing for `show evpn internal-label`.
- Added IOS-XR parsing for `show frequency synchronization interfaces`.
- Added IOS-XR parsing for `show hsrp status`.
- Added IOS-XR parsing for `show hsrp summary`.
- Added IOS-XR parsing for `show igmp groups summary`.
- Added IOS-XR parsing for `show igmp interface`.
- Added IOS-XR parsing for `show igmp summary`.
- Added IOS-XR parsing for `show install commit summary`.
- Added IOS-XR parsing for `show install inactive summary`.
- Added IOS-XR parsing for `show interfaces accounting`.
- Added IOS-XR parsing for `show inventory raw`.
- Added IOS-XR parsing for `show ipv6 interface`.
- Added IOS-XR parsing for `show ipv6 neighbors detail`.
- Added IOS-XR parsing for `show isis fast-reroute summary`.
- Added IOS-XR parsing for `show isis lsp-log`.
- Added IOS-XR parsing for `show isis protocol`.
- Added IOS-XR parsing for `show isis segment-routing srv6 locators`.
- Added IOS-XR parsing for `show isis spf-log`.
- Added IOS-XR parsing for `show l2route evpn mac all`.
- Added IOS-XR parsing for `show l2route evpn mac-ip all`.
- Added IOS-XR parsing for `show l2route topology`.
- Added IOS-XR parsing for `show l2vpn bridge-domain bd-name <bd> detail private no-statistics location <location>`.
- Added IOS-XR parsing for `show l2vpn bridge-domain summary`.
- Added IOS-XR parsing for `show l2vpn bridge-domain`.
- Added IOS-XR parsing for `show l2vpn forwarding bridge-domain <bd> private no-statistics location <location>`.
- Added IOS-XR parsing for `show l2vpn forwarding bridge-domain mac-address location <location>`.
- Added IOS-XR parsing for `show l2vpn forwarding location <location>`.
- Added IOS-XR parsing for `show l2vpn xconnect brief`.
- Added IOS-XR parsing for `show lacp system-id`.
- Added IOS-XR parsing for `show lacp`.
- Added IOS-XR parsing for `show line`.
- Added IOS-XR parsing for `show lldp entry *`.
- Added IOS-XR parsing for `show lldp interface`.
- Added IOS-XR parsing for `show lldp traffic`.
- Added IOS-XR parsing for `show lldp`.
- Added IOS-XR parsing for `show macsec secy stats interface <interface> sc`.
- Added IOS-XR parsing for `show mfib route summary`.
- Added IOS-XR parsing for `show mld groups detail`.
- Added IOS-XR parsing for `show mld interface`.
- Added IOS-XR parsing for `show mpls label range`.
- Added IOS-XR parsing for `show mpls label table detail`.
- Added IOS-XR parsing for `show mpls ldp bindings`.
- Added IOS-XR parsing for `show mpls ldp discovery detail`.
- Added IOS-XR parsing for `show mpls ldp discovery`.
- Added IOS-XR parsing for `show mpls ldp graceful-restart`.
- Added IOS-XR parsing for `show mpls ldp igp sync`.
- Added IOS-XR parsing for `show mpls ldp interface`.
- Added IOS-XR parsing for `show mpls ldp neighbor`.
- Added IOS-XR parsing for `show mpls ldp nsr summary`.
- Added IOS-XR parsing for `show mrib route summary`.
- Added IOS-XR parsing for `show mrib route`.
- Added IOS-XR parsing for `show msdp context`.
- Added IOS-XR parsing for `show msdp peer`.
- Added IOS-XR parsing for `show msdp sa-cache`.
- Added IOS-XR parsing for `show msdp statistics peer`.
- Added IOS-XR parsing for `show msdp summary`.
- Added IOS-XR parsing for `show ospf database external`.
- Added IOS-XR parsing for `show ospf database network`.
- Added IOS-XR parsing for `show ospf database opaque-area`.
- Added IOS-XR parsing for `show ospf database router`.
- Added IOS-XR parsing for `show ospf database summary`.
- Added IOS-XR parsing for `show ospf database`.
- Added IOS-XR parsing for `show ospf interface brief`.
- Added IOS-XR parsing for `show ospf neighbor detail`.
- Added IOS-XR parsing for `show ospf sham-links`.
- Added IOS-XR parsing for `show ospf summary`.
- Added IOS-XR parsing for `show ospf virtual-links`.
- Added IOS-XR parsing for `show ospf`.
- Added IOS-XR parsing for `show ospfv3 database`.
- Added IOS-XR parsing for `show ospfv3 interface`.
- Added IOS-XR parsing for `show ospfv3 neighbor detail`.
- Added IOS-XR parsing for `show ospfv3 neighbor` with process and VRF filters.
- Added IOS-XR parsing for `show ospfv3`.
- Added IOS-XR parsing for `show pce ipv4 peer`.
- Added IOS-XR parsing for `show pce lsp`.
- Added IOS-XR parsing for `show pim interface detail`.
- Added IOS-XR parsing for `show pim rpf summary`.
- Added IOS-XR parsing for `show pim topology summary`.
- Added IOS-XR parsing for `show policy-map interface <interface>`.
- Added IOS-XR parsing for `show processes blocked`.
- Added IOS-XR parsing for `show processes memory detail`.
- Added IOS-XR parsing for `show processes`.
- Added IOS-XR parsing for `show protocols`.
- Added IOS-XR parsing for `show ptp foreign-masters brief`.
- Added IOS-XR parsing for `show rib tables summary`.
- Added IOS-XR parsing for `show rib tables`.
- Added IOS-XR parsing for `show rip database`.
- Added IOS-XR parsing for `show rip interface`.
- Added IOS-XR parsing for `show rip statistics`.
- Added IOS-XR parsing for `show rip`.
- Added IOS-XR parsing for `show route summary` and its IPv4, IPv6 and multi-VRF variants.
- Added IOS-XR parsing for `show rpl prefix-set`.
- Added IOS-XR parsing for `show rsvp session detail`.
- Added IOS-XR parsing for `show segment-routing srv6 locator`.
- Added IOS-XR parsing for `show segment-routing srv6 sid`.
- Added IOS-XR parsing for `show segment-routing traffic-eng policy`.
- Added IOS-XR parsing for `show snmp host`.
- Added IOS-XR parsing for `show snmp`.
- Added IOS-XR parsing for `show ssh history`.
- Added IOS-XR parsing for `show ssh session details`.
- Added IOS-XR parsing for `show static topology detail`.
- Added IOS-XR parsing for `show tacacs`.
- Added IOS-XR parsing for `show terminal`.
- Added IOS-XR parsing for `show variables boot`.
- Added IOS-XR parsing for `show vrrp detail`.
- Added IOS-XR parsing for `show vrrp summary`.
- Added NX-OS parsing for `show hardware rate-limiter`.
- Added NX-OS parsing for `show logging`.
- Added NX-OS parsing for `show system internal kernel meminfo`.
- Added `show bgp vpnv6 unicast summary` to the IOS-XR VPNv4 unicast summary parser, which reads its identical output.
- Added an IOS-XR parser for `admin show sdr`, covering the System Admin SDR table with VM location, IP address, status, boot count and start time.
- Added an IOS-XR parser for `show bgp all all process` that returns BGP process settings and per-family limits and distances.
- Added an IOS-XR parser for `show bgp instance all vrf default ipv4 unicast`, and registered the `show bgp vrf <vrf> ipv4 unicast` parser for `show bgp vpnv4 unicast vrf <vrf>`; both return routes by network, next hop and occurrence.
- Added an IOS-XR parser for `show bgp instances` that returns address families and VRF counts by instance name.
- Added an IOS-XR parser for `show bgp neighbor brief` that returns default VRF session summaries keyed by peer address.
- Added an IOS-XR parser for `show bgp vrf <vrf> ipv4 unicast <prefix>`, covering the entry's RD, versions, local label and best path, and per path the AS path, next hop and metric, peer and router ID, labels, origin attributes, status flags, path IDs, communities and VPN import source; a prefix not in the table returns `not_in_table`.
- Added an IOS-XR parser for `show bgp vrf all neighbors` that returns peer details by VRF and neighbor address.
- Added an IOS-XR parser for `show bundle brief`.
- Added an IOS-XR parser for `show cdp interface`.
- Added an IOS-XR parser for `show cdp neighbors`.
- Added an IOS-XR parser for `show cdp`.
- Added an IOS-XR parser for `show config failed startup`, covering the startup time and any configuration lines and errors that failed to apply.
- Added an IOS-XR parser for `show context location all`, covering each node's core dumps: core location, PID and process, core file, dump time, program, XR version, signal and faulting thread.
- Added an IOS-XR parser for `show filesystem location all`, covering each node's file systems by prefix with size, free space, type and flags.
- Added an IOS-XR parser for `show hw-module fpd` on 64-bit IOS-XR, covering auto-upgrade state and, per card location, each FPD's hardware version, attribute flags, status, and running and programmed versions.
- Added an IOS-XR parser for `show isis database`.
- Added an IOS-XR parser for `show isis topology summary`.
- Added an IOS-XR parser for `show l2vpn api-statistics all`, which returns the call counts of every API at once.
- Added an IOS-XR parser for `show rpl route-policy <name> detail`, covering the policies shown (as for `show rpl route-policy`) and each referenced named set's elements and comments, grouped by set type.
- Added an IOS-XR parser for `show ssh server`.
- Added an IOS-XR parser for `show users`, covering each session's line, user, service, connection count, idle time and location, plus the session running the command.
- Added parser support for `show bgp internal vrf <vrf> route-target` on NX-OS.
- Added parser support for `show consistency-checker l2 module <module>` on NX-OS.
- Added parser support for `show fabric forwarding internal svi-info [vlan <vlan>]` on NX-OS.
- Added support for `show logging internal` on Cisco ISE.
- IOS-XR `show redundancy details` (roles, event times, switch-over count, reload reasons) and `show controllers np tm counters all location` (per NP/TM transmit and drop counters).
- On IOS-XE, `show archive config differences` counts additions and removals without retaining configuration content.
- On IOS-XE, `show bgp vpnv6 unicast vrf NAME summary` reports peer state and whether established sessions supply routes.
- On IOS-XE, `show ip arp vrf NAME` reports ARP entries in a single VRF.
- On IOS-XE, `show ip route isis` and `show ip route vrf NAME` group forwarding paths by resolution VRF, gateway and interface.
- Parse ADE-OS and installed ISE versions from `show version`.
- Parse Cisco IOS-XR `show redundancy` node roles, partners, standby and nonstop routing readiness.
- Parse IOS RADIUS endpoints, status, outages and per-service error counts from `show aaa servers`.
- Parse IOS-XE SD-WAN `show sdwan control local-properties`, `show sdwan omp summary`, `show sdwan omp routes`, `show sdwan bfd sessions` and `show sdwan certificate installed`.
- Parse IOS-XE `show interfaces trunk` output.
- Parse IOS-XE `show ip dhcp snooping` output.
- Parse IOS-XE `show spanning-tree interface` for MST and PVST.
- Parse IOS-XE `show spanning-tree mst` with or without an instance number.
- Parse IOS-XE `show udld` output.
- Parse IOS-XE `show wlan summary` on wireless controllers: the WLAN count and each WLAN's profile name, SSID, status and 2.4/5 GHz and 6 GHz security, keyed by WLAN ID. Adds a `Wireless` parser tag.
- Parse IOS-XR `show bgp vpnv4 unicast`, `show bgp vpnv6 unicast` and `show bgp instance all vrf default vpnv4 unicast` by route distinguisher, prefix and next hop, including prefixes that wrap the Network column.
- Parse IOS-XR `show rpl <route-policy|set> <name> references`: reference counts and each referencing policy's usage and status; a reply with no references is empty output.
- Parse ISE CDP neighbors by local interface, device and remote port from `show cdp neighbors`.
- Parse ISE TCP and UDP listeners across workers of the same name from `show ports`.
- Parse ISE `show memory`: total, free, cached and swap-cached memory and the Mem and Swap rows of the free command.
- Parse ISE application and patch versions from `show application version ise`.
- Parse ISE backup history by repository and backup type from `show backup history`.
- Parse ISE interface addresses, link state, MTU and error counters from `show interface`.
- Parse ISE inventory identifiers using the padded Cisco inventory format from `show inventory`.
- Parse ISE routes and gateways per egress interface from `show ip route`.
- Parse ISE service names and states from `show application status ise`.
- Parse SD-WAN controller (`viptela`) `show control local-properties`, `show orchestrator local-properties`, `show orchestrator valid-vedges`, `show orchestrator valid-vmanage-id`, `show orchestrator valid-vsmarts`, `show control connections`, `show ip route` (and `vpn <n>`), `show ntp peer`, `show aaa users`, `show aaa users last-login` and `request nms all status`.
- Parse `show cef vrf all brief` on Cisco IOS-XR.
- Parse `show cef vrf all ipv6 brief` on Cisco IOS-XR.
- Parse `show cef` on Cisco IOS-XR.
- Parse `show mpls forwarding tunnels detail` on Cisco IOS-XR.
- Parse `show mpls forwarding tunnels` on Cisco IOS-XR.
- Parse `show mpls forwarding` on Cisco IOS-XR.
- Parse `show mpls ldp interface brief` on Cisco IOS-XR.
- Parse `show mpls ldp parameters` on Cisco IOS-XR.
- Parse `show mpls ldp summary` on Cisco IOS-XR.
- Parse `show route vrf all ipv4 bgp` on Cisco IOS-XR.
- Parse `show route vrf default ipv4 connected` on Cisco IOS-XR.
- Parse `show route vrf default ipv4 summary` on Cisco IOS-XR.
- Parse configured ISE NTP servers and synchronization indicators from `show ntp`.
- Parse the ISE ICMP echo response setting from `show icmp_status`.
- Parse the ISE unique device identifier from `show udi`.
- Parse the configured ISE time zone from `show timezone`.
- Share the IOS-XE `show bootvar` parser with classic IOS.
- Share the IOS-XE `show ip route vrf <name> summary` parser with classic IOS.
- Share the IOS-XE `show policy-map control-plane` parser with classic IOS.
- Share the IOS-XE `show vrf` parser with classic IOS.
- Support the IOS-XR `show macsec mka interface statistics interface` spelling with the shared MKA statistics parser.

### Updated Parsers

- Added IOS-XE support for per-interface `show controllers ethernet-controller` statistics.
- Added address family information to IOS `show endpoint-tracker` results when present.
- Added advertised update groups and peers to IOS-XR `show bgp vrf <vrf> ipv4 unicast <prefix>` results.
- Added index and retransmission pointers to IOS `show ip ospf neighbor detail` results.
- Added network peak statistics and multipath counts to IOS-XE `show ip bgp summary` results.
- Added peak network counts, timestamps and ages to IOS-XE `show bgp all summary` results.
- Added peak network counts, timestamps and ages to IOS-XE `show bgp ipv6 unicast summary` results.
- Added peak network counts, timestamps and ages to IOS-XE `show bgp vrf <vrf> all summary` results.
- Added peak network counts, timestamps and ages to IOS-XE `show ip bgp all summary` results.
- Added router and process IDs, index, retransmission pointers and pending retransmission timers to IOS-XE `show ipv6 ospf neighbor detail` results.
- Added sensor states, signed readings and ranges from IOS-XE show environment all.
- Added state codes, keepalive and progression details to IOS-XE `show redundancy state` output.
- Added the singular IOS-XE show interface command for named interfaces.
- Added timer sources and policy details to IOS `show authentication sessions method details` results.
- Added unnumbered interface references to IOS `show ipv6 interface brief` results.
- Cover XRd peer discovery counts in `show mpls ldp neighbor brief` on Cisco IOS-XR.
- Distinguish masked IOS-XE ISAKMP peers within the same keyring.
- Extended IOS-XR `show ipv4 interface` to cover all VRFs and unnumbered sources.
- Extended IOS-XR `show isis adjacency <interface> detail` to distinguish starred addresses from the full address list.
- Group established IOS-XE ISAKMP peers independently of connection IDs and recognize deleted associations.
- IOS `show archive` now reports when the archive feature is disabled.
- IOS `show environment power all` now retains absent supplies and omits unavailable PoE readings.
- IOS `show environment temperature` now reports outlet and external sensors and rejects mismatched switch readings.
- IOS `show snmp user` now includes user status.
- IOS-XE `show vrrp all` and `show vrrp detail` now use the `show vrrp` parser and return `state_change_reason` and `configured_priority` when printed, including priorities marked `Configured`.
- Identified role-based lists in IOS `show ipv6 access-lists` output.
- Parse IOS-XR `show bgp vrf default ipv4 unicast neighbors` with the `show bgp neighbors` parser.
- Parse recovery mode and per-switch reload settings from IOS-XE StackWise Virtual dual-active detection.
- Read the method and key chain from the IOS-XE inline IP SLA authentication status.
- Reassemble wrapped ACI VLAN names and group tenant membership across local VLAN IDs.
- Reuse the IOS-XE spanning tree parser for per-VLAN output.
- Support IOS `show access-lists <acl>` for named and numbered access lists.
- Support IOS `show ip access-lists <acl>` for named and numbered IPv4 access lists.
- Support IOS `show policy-map interface <interface> input` and preserve policing action arguments.
- Support IOS-XE `show access-lists <acl>` for named and numbered access lists.
- Support IOS-XE `show ip access-lists <acl>` for named and numbered IPv4 access lists.
- Support IOS-XE `show ip access-lists` and keep counters and current schedule state out of IPv4 rule text.
- Support IOS-XE `show policy-map interface <interface> input` and preserve policing action arguments.
- Support IOS-XE `show policy-map interface <interface> output`.
- Support `show ipv4 interface brief` with the Cisco IOS-XR `show ip interface brief` parser.
- The IOS-XR BGP VRF prefix parser now supports `show ip bgp vrf <vrf> <prefix>` and includes advertised update groups and peers.
- The IOS-XR `admin show inventory` parser now also reads the 64-bit IOS-XR System Admin layout (unquoted `Name:`/`Descr:` and `PID:`/`VID:`/`SN:` columns).
- The IOS-XR `show controllers all phy` parser is now also registered for `show controllers <interface> phy`, the only form some platforms such as the ASR 9000 accept.
- Treat bare IOS-XE table headings and missing default routes as empty output.
- Updated IOS `show lldp neighbors detail` to include peer source MAC addresses, management OIDs, and power via MDI details.
- Updated IOS `show vlans` to include native VLAN transmit modes and retain zero oversubscription drop counts.
- Updated IOS parsing for `show bfd neighbors details` to preserve session diagnostics, packet fields and separate echo counters.
- Updated IOS parsing for `show ip bgp neighbors advertised-routes` to preserve wrapped routes, additional paths and VRF details.
- Updated IOS parsing for `show ip eigrp topology` to capture VRF tables with per-path composite distances.
- Updated IOS parsing for `show ip ospf database network` to preserve additional processes and network LSAs under shorter area headings.
- Updated IOS parsing for `show ip ospf database router` to preserve additional processes and MTID metrics.
- Updated IOS parsing for `show mpls l2transport vc` to preserve complete VFI names.
- Updated IOS-XE `show lldp neighbors detail` to include management OIDs, peer source MAC addresses, neighbor timing, and power via MDI details.
- Updated IOS-XE `show vlans` to include native VLAN transmit modes and retain zero oversubscription drop counts.
- Updated IOS-XR `show interfaces detail` to include each bundle member's duplex, speed and state.
- Updated IOS-XR `show interfaces` to include bundle member interfaces, duplex, speed and state alongside the reported member count.
- Updated IOS-XR `show lldp neighbors detail` to preserve multiple neighbors per interface, parent bundles and wrapped or repeated management details.

### Fixed Parsers

- A long malformed line no longer makes the IOS-XE `show switch` empty-output check or the `show environment all` sensor rows backtrack for seconds.
- Accept the plural IOS-XE UDLD neighbors command and preserve multiple peers per interface.
- Declare the existing processor and I/O memory pool summaries in the IOS result type.
- Derive IOS-XE MACsec channel presence from the reported counts and recognize empty summary tables.
- Distinguish empty IOS-XE NETCONF session displays from service errors and reject duplicate session IDs.
- Distinguish the two CA failure sections and report only printed counters in IOS-XR `show macsec mka statistics interface`.
- Distinguish vPC members from the ACI fabric peer link and report local member health.
- Expand the IOS and IOS-XE `Ce` and `Vp` interface abbreviations to `Cellular` and `Virtual-PPP`, so `show interfaces description` now returns `Cellular0/2/0` and `Virtual-PPP1` instead of `Ce0/2/0` and `Vp1`.
- Expose OSPF Router and Hello task names independently of runtime PIDs.
- Expose the current IOS username independently of the allocated terminal.
- Extended IOS-XR `show interfaces` parsing for numbered tunnel-te detail commands.
- Extended IOS-XR `show rsvp neighbors` parsing for repeated global blocks and duplicate interface detection.
- Extended IOS-XR parsing for `show isis segment-routing label table`.
- Fixed IOS `show crypto ipsec sa detail` to retain per-selector counters and directional ESP associations while excluding console noise from interface fields.
- Fixed IOS `show crypto key mypubkey rsa` to exclude prompts and syslog messages from public key data.
- Fixed IOS `show crypto pki certificates` parsing to retain self-signed certificates, subject serial numbers and multiline CRL locations.
- Fixed IOS `show crypto session detail` to retain flow counters and lifetimes and include SPI values, sibling flags and replay support in ESP entries.
- Fixed IOS `show interface link` parsing to ignore syslog messages and other lines without a valid interface name.
- Fixed IOS-XE `show crypto key mypubkey all` to exclude prompts and syslog messages from public key data.
- Fixed IOS-XE `show crypto key mypubkey rsa` to exclude prompts and syslog messages from public key data.
- Fixed IOS-XE `show environment all` parsing for ISR sensor locations, Catalyst fan airflow and unpowered supplies with missing ratings.
- Fixed IOS-XR `show install inactive` losing packages when an SDR appears again.
- Fixed IOS-XR `show inventory` skipping the next item when a PID row is missing.
- Fixed IOS-XR `show mpls forwarding interface <interface> detail` to group IP and TE paths by destination instead of overwriting equal-label next hops.
- Fixed IOS-XR `show mpls ldp neighbor detail` to ignore prompts, command echoes and syslog messages in peer lists.
- Fixed `show track` on NX-OS dropping the type, instance and state of interface tracks, the state of list tracks, and reading part of a list track's name as its instance.
- Fixed parsing of the compact IOS-XE show module table on fixed Catalyst switches.
- Handle wrapped IPv6 neighbors and IPv4 labeled-unicast in single-VRF IOS XR BGP summaries.
- Handle wrapped XPN suites and exclude N/A from applied IOS-XE MKA interfaces.
- IOS `show platform diag` now retains the hardware type of each subslot.
- IOS and IOS-XE BGP neighbor parsers no longer add the address family heading above the next neighbors to the previous neighbor.
- IOS and IOS-XE `show bfd neighbors details` reads version 0 packets, packets without a C bit and timers labelled `Holdown`.
- IOS-XE `show bootvar` preserves the next reload configuration register alongside the current register for each supervisor.
- IOS-XE `show ipv6 eigrp neighbors detail` joins wrapped link-local addresses to their timers and topology details. Both this command and `show ipv6 eigrp neighbors` retain the printed neighbor handle.
- IOS-XR `show bgp neighbors` now handles local AS options and Idle reasons and reports BFD state and peer restart timers.
- IOS-XR `show redundancy summary` parses rows without role letters, as printed by IOS XR 7.11 on ASR 9000, instead of failing with "No redundancy pairs found".
- IOS-XR `show redundancy summary` recognizes an active node when the standby column ends at `N/A`.
- Identify username debug filters independently of condition numbers and handle empty replies.
- Ignore truncated recovery instructions in the IOS errdisable reason table.
- Keep IOS-XE StackWise Virtual neighbor ports when the first remote port is blank.
- Keep IOS-XR MAC security actions and backup pseudowire associations in bridge-domain detail.
- Keep additional numbered StackWise Virtual links under the current IOS-XE switch when its number is omitted.
- Keep all interfaces in IOS-XR `show isis statistics` and preserve instance-wide level counters when an unfamiliar interface type appears first.
- Keep authentication lists with hexadecimal IDs and inline server groups.
- Keep distinct virtual ports on an IOS-XE MKA interface and reject incomplete session rows.
- NX-OS `show bgp vrf all ipv4 unicast detail` reads numeric MEDs and Extcommunity lines, separates AS paths from source annotations and recognizes when no path is best.
- NX-OS `show ip bgp` and `show bgp vrf all all` now keep shifted route values intact, retain extra paths and wrapped EVPN routes with their L2VNI, and reject unreadable rows or routes before a VRF heading.
- NX-OS `show ip bgp` now raises `ParseError` when a route row is unreadable or appears before a VRF heading.
- NX-OS and ACI `show lldp neighbors` and `detail` ignore a repeated neighbor advertisement instead of failing the whole parse.
- Omitted `license_priority` from IOS `show license` results when the device prints `None`.
- Omitted empty match criteria from IOS `show class-map` results.
- On Cisco IOS and IOS-XE, `show ip arp` retains incomplete ARP entries even without a MAC address.
- On Cisco IOS and IOS-XE, `show isis neighbors` recognizes combined L1L2 adjacencies.
- On Cisco IOS and IOS-XE, `show logging` reads console filtering status, persistent logging URLs and disk, file and batch sizes.
- On Cisco IOS-XE, `show bgp all detail` keeps inaccessible VPN paths, selection details without a table, aggregators and import sources, and raises `EmptyOutputError` when BGP is inactive.
- On Cisco IOS-XE, `show bgp all` includes VRF import and export maps with their address families, prefix counts and limits, and raises `EmptyOutputError` when BGP is inactive.
- On Cisco IOS-XE, `show crypto ipsec profile` reports the DH group and keeps transform sizes with their algorithms.
- On Cisco IOS-XE, `show ip bgp` raises `EmptyOutputError` when BGP is inactive.
- On Cisco IOS-XE, `show ip sla responder` reports control message and error counts for both versions and permanent UDP and TCP listeners.
- On Cisco IOS-XE, `show isis database` separates multiple tags under `instances` and keeps the existing single-tag result.
- On Cisco IOS-XE, `show route-map all` also raises `EmptyOutputError` when the output is only the static and dynamic headers.
- On Cisco IOS-XE, `show route-map all` raises `EmptyOutputError` when there are no static or dynamic route maps.
- On Cisco IOS-XE, `show vrrp` reads bare group descriptions and minimum preemption delays.
- On Cisco IOS-XR, `show evpn evi mac` raises `EmptyOutputError` for an empty MAC table.
- On Cisco IOS-XR, `show isis adjacency` keeps adjacencies that are not up, without an uptime, and `show isis` reads redistributed protocols listed under `Redistributing:`.
- On Cisco IOS-XR, `show isis` reads an indexed SRGB range, `show isis interface brief` includes passive interfaces, and `show isis statistics` reads queue drops labelled `Total Drops`.
- On Cisco IOS-XR, `show l2vpn xconnect` keeps the backup pseudowire and its state alongside the primary.
- On Cisco IOS-XR, the BGP neighbor and `show evpn evi detail` parsers leave out the maximum prefix count and multicast settings when the device doesn't print them, instead of reporting `0` or `No`.
- On IOS and IOS-XE, `show ip bgp neighbors advertised-routes` now keeps routes whose next hop starts early and reports a parse error if a row with status codes cannot be read.
- On IOS, IOS-XE and NX-OS, `show inventory` keeps earlier components with the same name and distinct serial numbers in `additional_inventory`, keyed by name and serial number. The last component remains in `inventory`.
- On IOS-XE, `show bgp all detail` retains VPNv6 paths with link-local next hops and separates bracketed import RDs.
- On IOS-XE, `show boot system` treats headers without data as empty output.
- On IOS-XE, `show file systems` reads write-only file systems and preserves aliases on multi-prefix rows.
- On IOS-XE, `show ip sla summary` now reports empty output when only a table header is present.
- On IOS-XE, `show ipv6 eigrp neighbors` recognizes wrapped link-local addresses and reports empty output when only the AS banner is present.
- On IOS-XE, `show license summary` recognizes an unregistered device with no licenses in use as empty.
- On IOS-XE, `show line` treats a header without terminal lines as empty.
- On IOS-XE, `show netconf-yang datastores` recognizes inactive NETCONF-YANG replies as empty.
- On IOS-XE, `show netconf-yang sessions` recognizes empty session tables and unavailable processes.
- On IOS-XE, `show platform hardware qfp active datapath utilization summary` accepts indented CPP headers.
- On IOS-XE, `show platform resources` treats headers without data as empty output.
- On IOS-XE, `show platform software audit summary` treats headers without data as empty output.
- On IOS-XE, `show platform` treats headers without data as empty output.
- On IOS-XE, `show processes cpu` treats headers without data as empty output.
- On IOS-XE, `show processes memory platform sorted` treats headers without data as empty output.
- On IOS-XE, `show users wide` treats headers without logged-in users as empty.
- On IOS-XR, `show cdp neighbors detail` rejects duplicate local port, device and remote port combinations instead of silently overwriting a neighbor.
- On IOS-XR, `show controllers {interface} stats` recognizes a statistics header without counters as empty output.
- On IOS-XR, `show isis database detail` accepts hexadecimal pseudonode and fragment numbers and rejects duplicate LSP IDs.
- Parse IOS-XR MACsec policy tables without a total or delay protection column.
- Parse XRd build and platform information in Cisco IOS-XR `show version` even when hardware fields are absent.
- Parse configured IOS accounting method chains alongside permanent lists.
- Parse configured IOS authorization method chains alongside permanent lists.
- Preserve IOS-XR MKA location counters across blank lines and short separators and omit absent counters.
- Preserve additional remote ports for an LLDP device on a shared NX-OS or ACI link.
- Preserve multiple LLDP chassis and port advertisements on an NX-OS or ACI interface.
- Preserve simultaneous primary and fallback sessions and parse hexadecimal SCI port numbers in IOS-XR `show macsec mka session`.
- Preserve sparse IOS-XE MACsec statistics without supplying zeros for missing counters.
- Preserve the distinction between missing and disabled IOS-XE MACsec status settings and channels.
- Preserved protocol, incomplete entries, load and time information in IOS `show arp` output.
- Preserved wrapped replies, label stacks, VRFs, hostnames and AS numbers in IOS `traceroute` output.
- Read IOS priority bandwidth and fair queueing from class definitions.
- Read IOS-XE MKA session errors even when the Session Failures subheading is absent.
- Read the IOS RSA modulus size from its ASN.1 length even when the public key bytes are redacted.
- Read the IOSv GRUB version and I/O memory percentage from `show boot`.
- Read the Validator peers of SD-WAN `show control local-properties`: the table header was taken together with the line above it, so the peers were dropped.
- Recognize NX-OS BFD rows with an optional BSID column and unavailable holddown time.
- Recognize header-only NX-OS temperature tables while retaining available virtual fan data.
- Recognize inactive and header-only IOS-XE StackWise Virtual bandwidth output as empty.
- Recognize inactive and header-only IOS-XE StackWise Virtual link output as empty.
- Recognize indented IOS class map headings.
- Retain both session roles in IOS-XR `show macsec mka summary` and handle older four-column tables.
- Retain multiple snooping clients per VLAN and parse static source bindings on IOS-XE.
- Separate permanent IOS host mappings from expiring cache entries and recognize static-only lookup.
- Share IOS-XR version parsing with `show version brief` to support XRd and optional chassis data.
- Support IOS-XR EVPN detail by VPN ID and include the L3VRF label mode.
- `show platform resources` on IOS-XE reads fixed switches, which print resources without a component heading, under `system`.

### Core Features

- Added `parse_with_nulls()` to parsers and `Muninn`. It returns the same dict as `parse()` with fields the device did not report set to `None`.
- Added `parse_without_nulls()` to parsers and `Muninn`. It does the same as `parse()`.
- Every parser has a generated Pydantic model in `muninn.models`, where fields the device did not report are `None`, and a generated TypedDict in `muninn.nulls` that describes its `parse_with_nulls()` result.
- Output that only says a feature is off (such as `% CDP is not enabled`) raises `FeatureNotEnabledError`, a subclass of `EmptyOutputError`. Output that says the command was rejected (such as `% Invalid input detected`) raises `CommandRejectedError`, a subclass of `ParseError`.
- Support the Cisco ISE admin CLI as `ise` or `cisco_ise`.
- `SchemaDoc` describes dictionary keys and ambiguous fields in a parser's `TypedDict`, and `muninn.schema` has ready-made key types such as `InterfaceName`, `VrfName` and `NeighborAddress`. The generated types, their JSON schema and the parser library show the descriptions.

### Core Fixes

- Empty-output patterns only run on replies up to 1,500 characters, and several no longer backtrack on long space runs.
- IOS-XE PIM queries now report empty output when multicast is disabled for the requested VRF.
- IOS-XE reports empty routing tables and inactive routing processes through `EmptyOutputError`.
- IOS-XR `show bgp instance all ...` output that only says the requested address family is not configured, under a `BGP instance N:` header, now raises `EmptyOutputError` instead of a parse error.
- IOS-XR commands now raise `EmptyOutputError` instead of `ParseError` when the device prints only a timestamp, or says that IS-IS, BGP or a BGP address family isn't configured or that no routes match.
- Recognize empty IOS-XE Catalyst inventory, controller, environment, StackWise Virtual and PoE tables.
- Recognize inactive IOS-XE switching features and header-only tables as empty output.
- Report inactive features and empty ACI switch tables as empty output.
- Type checkers now see the return type of directly imported parsers, and the package ships a `py.typed` marker.
- `MUNINN_PARSER_PATHS` accepts the documented `os.pathsep`-separated list instead of failing to parse; the minimum pydantic-settings version is now 2.7.0.

### Breaking Changes

- Arista EOS `show environment cooling` now omits `fans` when the device does not print it.
- Arista EOS `show inventory` now omits `totals`, `power_supplies`, `fan_modules`, `ports` and `transceivers` when the device does not print them.
- Arista EOS `show ip access-lists` now omits `parsed` for an empty rule body and omits unreported `parsed.source`, `parsed.destination`, `parsed.source_port.ports` and `parsed.destination_port.ports`.
- Arista EOS `show ip bgp detail` changes `vrfs[vrf].prefixes[prefix].paths[next_hop#id#repeat]` to `vrfs[vrf].prefixes[prefix].paths[i]` in printed order. Read `next_hop` and the optional `rx_path_id` on each path.
- Arista EOS `show ip bgp summary` now omits `neighbors` when the device does not print it.
- Arista EOS `show ip bgp` now omits `routes` and `origin` when the device does not print them.
- Arista EOS `show ip helper-address` now omits `dhcp_relay_option_82`, `dhcpv6_relay_link_layer_option_79`, `dhcp_smart_relay`, `interfaces` and `dhcp_servers` when the device does not print them. This applies to both global and per-interface smart relay settings.
- Arista EOS `show ip ospf database` changes `areas[area][short_name]` to `areas[area][heading]` using `Router`, `Net`, `Summary Net`, `Summary ASB` and `Type-7 AS External` in place of `router`, `network`, `summary`, `asbr_summary` and `nssa_external`, respectively. Read `external_lsas[link_id]` at `external_lsas["Type-5 AS External"][link_id]`.
- Arista EOS `show ip ospf database` now omits `areas` when the device does not print it.
- Arista EOS `show ip ospf summary` now omits `areas` when the device does not print it.
- Arista EOS `show ip route` now omits `vrf` and `next_hops` when the device does not print them.
- Arista EOS `show ipv6 bgp summary` now omits `neighbors` when the device does not print it.
- Arista EOS `show mlag` now omits `ports.disabled`, `ports.configured`, `ports.inactive`, `ports.active_partial` and `ports.active_full` when the device does not print them.
- Arista EOS `show pim ipv4 neighbor` now raises `ParseError` for rows before a VRF heading instead of returning them under `["default"][neighbor]`. Rows under a heading still use `[vrf][neighbor]`.
- Arista EOS `show version` now omits `uptime.days`, `uptime.hours` and `uptime.minutes` when the device does not print them.
- Arista EOS `show vlan` now omits `name` and `status` when the device does not print them.
- Arista EOS `show vrf` now omits `rd`, `ipv4_state` and `ipv6_state` when the device does not print them.
- BGP neighbor parsers for NX-OS, IOS, IOS-XE, IOS-XR, FTD and Junos now omit fields the device did not print. They used to return made-up values such as `0`, `0.0.0.0` or `Unknown`, so use `.get()` for fields that are now `NotRequired`.
- Calling a parser's `parse()` or a model's `parse()` directly now raises the same exceptions as `Muninn`. Code that caught `ValueError` should catch `ParseError`, or `EmptyOutputError` for blank output.
- Cisco FTD `show bgp neighbors <ip> advertised-routes` now omits `total_prefixes`, `routes` and `path` when the device does not print them.
- Cisco FTD `show bgp neighbors <ip> routes` now omits `total_prefixes` and `routes` when the device does not print them.
- Cisco FTD `show bgp neighbors` now omits `bgp_operational` when the output shows neither an established session nor an explicit BGP failure.
- Cisco FTD `show bgp summary` now omits `bgp_operational` when the output shows neither an established session nor an explicit BGP failure.
- Cisco FTD `show interface detail` now returns logical `packets_input`, `bytes_input`, `packets_output`, `bytes_output` and `packets_dropped` under `traffic_statistics` so raw packet and byte counts remain available on the interface.
- Cisco FTD `show ip` now omits `system_addresses` and `current_addresses` when the device does not print them.
- Cisco FTD `show route summary` now omits `subnets`, `replicates` and `overhead` when the device does not print them.
- For IOS-XE `show platform hardware authentication status` without switch headings, read `components` instead of `switches["1"].components`. Output with switch headings retains `switches[number].components`.
- For NX-OS `show bgp vrf all all`, switch direct imports from `ShowBgpVrfAllAllParser` to `ShowIpBgpParser` and from `ShowBgpVrfAllAllModel` to `ShowIpBgpModel` in the same modules. Parsed field paths are unchanged.
- IOS `show authentication sessions method details` now lists each session's IPv6 addresses in printed order, even when there is only one. `ipv6_address` → `ipv6_addresses[0]`.
- IOS `show crypto ipsec sa detail` now separates the traffic selectors on each interface. The last value of each printed label at `interfaces[iface][label]` → typed fields at `interfaces[iface].selectors[local][remote]`, including `counters`, `inbound_esp_sas` and `outbound_esp_sas`. `Crypto map tag` splits into `crypto_map` and `local_address` on the interface, and `protected_vrf` is on each selector when the CLI output names a VRF.
- IOS `show debug condition`, IOS-XE `show crypto isakmp key`, `show crypto isakmp sa` and `show ip sla summary`, and ACI `show vlan` now raise `EmptyOutputError` instead of returning an empty result when the CLI output has no entries.
- IOS `show ip bgp neighbors advertised-routes` now returns a list of paths for each prefix, in printed order. Read the first path at `routes[prefix][0]` instead of `routes[prefix]`.
- IOS `show ip bgp vpnv4 all neighbors` now omits `address_families` when the device does not print it.
- IOS `show ip ospf database network` now groups network LSAs by process. `router_id` and `areas` → `processes[id].router_id` and `processes[id].areas`, and the key replaces the `process_id` field. `attached_routers` is now a list of router IDs in printed order. `areas` and `attached_routers` are omitted when the CLI output does not include them.
- IOS `show ip ospf database router` now groups router LSAs by process. `router_id` and `areas` → `processes[id].router_id` and `processes[id].areas`, and the key replaces the `process_id` field. Area keys now match the CLI output, so a printed area `0` moves from `"0.0.0.0"` to `"0"`.
- IOS `show route-map` now omits `match_clauses` and `set_clauses` when their headings are absent.
- IOS `show spanning-tree`, `show etherchannel summary`, `show cdp neighbors` and `show lldp neighbors` now return an empty table instead of raising `EmptyOutputError` when the CLI output reports zero entries.
- IOS and IOS-XE `show archive` now omit `entries` when the device reports neither an archive table nor a count of zero.
- IOS and IOS-XE `show boot` now omits the `active` entry alongside other switches when unreported.
- IOS and IOS-XE `show bootvar` now omits the `active` entry alongside a standby supervisor when unreported.
- IOS and IOS-XE `show call-home` now omits `settings`, `alert_groups` and `profiles` when unreported.
- IOS and IOS-XE `show cdp neighbors` now keeps several ports of the same neighbor on one interface. `neighbors[local_interface][device_id]` → `neighbors[local_interface][device_id][port_id]`.
- IOS and IOS-XE `show ip dhcp snooping binding` now keeps several bindings on the same interface and VLAN. `interfaces[name].vlan[vlan]` → `interfaces[name].vlans[vlan][mac][ip]`. Each entry contains `type` and `lease` (seconds or `"infinite"`), and a duplicate binding raises `ParseError`.
- IOS and IOS-XE `show ip interface` now omits `helper_addresses`, `multicast_groups` and `input_features` when the device does not print them.
- IOS and IOS-XE `show ip route` with no routes now returns an empty `routes` table instead of raising `EmptyOutputError`. IOS-XE `show netconf-yang sessions` returns `{"session_count": 0, "sessions": {}}` when the CLI output reports zero sessions, and omits `session_count` when the count line is not printed.
- IOS and IOS-XE `show platform` now omit subslot `type`, `state` and `insert_time` when their columns are blank.
- IOS and IOS-XE `show power inline` now omit `interfaces` when the device prints power figures without an interface table.
- IOS and IOS-XE `show processes cpu` now omit `processes` when the device prints summary information without a process table.
- IOS and IOS-XE `show spanning-tree inconsistentports` now omit `vlans` when only grouped entries or a positive count appear. A reported zero still returns an empty table.
- IOS and IOS-XE `show spanning-tree summary` now omit `defaults`, `vlans` and `summary.total_vlans` when the device does not print the corresponding settings, table or count.
- IOS and IOS-XE `show vtp status` now retain MST and UNKNOWN feature modes in `additional_operating_modes` while keeping the VLAN mode in `operating_mode`.
- IOS-XE `show arp summary` now omits `interface_entry_counts` when unreported.
- IOS-XE `show avb domain` now omits `priority_code_point`, `vlan`, `core_ports`, `boundary_ports`, and `interfaces` when the device does not print them.
- IOS-XE `show bgp all detail` now omits `paths_available`, `best_path`, `paths`, `as_path`, `origin`, and `valid` when the device does not print them. It omits `best` only when no path flag supplies it and the route header cannot establish it for a complete set of paths.
- IOS-XE `show bgp all neighbors` now omits `address_families` when the device does not print it.
- IOS-XE `show bgp all` now omits `origin` when the path column is absent and `routes` for route distinguishers without a route table.
- IOS-XE `show bgp ipv6 unicast neighbors` now omits `address_families` when the device does not print it.
- IOS-XE `show bgp ipv6 unicast` now omits `origin` when the path column is absent and `routes` for route distinguishers without a route table.
- IOS-XE `show bgp neighbors` now omits `address_families` when the device does not print it.
- IOS-XE `show boot system` now omits the `active` entry alongside other switches when unreported.
- IOS-XE `show caller summary` now omits `analog_calls`, `vpdn_analog_calls`, `isdn_calls`, `vpdn_isdn_calls`, `vpdn_calls`, `pppoa_calls`, `pppoe_calls` and `total_unique_users_logged_in` when unreported.
- IOS-XE `show cisp summary` now omits `cisp.running` when unreported.
- IOS-XE `show controller ethernet-controller` now omits `last_update` when the device does not print it.
- IOS-XE `show crypto eli all` now omits `engines` and engine `state` when unreported.
- IOS-XE `show crypto isakmp policy` now omits `default_ike_policy` when the device does not print it.
- IOS-XE `show crypto isakmp sa` now omits `ipv4_sa` and `ipv6_sa` when unreported.
- IOS-XE `show crypto pki trustpoint` now omits `subject_name` when unreported.
- IOS-XE `show dlep clients` now omits `server_ip` and `fields` when the device does not print them.
- IOS-XE `show dlep counters` now omits `header`, `dlep_version`, `dlep_local_ip`, and `dlepv5_tcp_port` when the device does not print them.
- IOS-XE `show dlep neighbor` now omits `local_ip` when the device does not print it.
- IOS-XE `show dmvpn` now omits `type`, `nhrp_peer_count`, `peers`, `peer_nbma_address`, and `entry_count` when the device does not print them.
- IOS-XE `show dns-lookup cache` now omits `status`, `vrf_name`, `host_name`, `dns_server`, `error_code`, and `ips` when the device does not print them.
- IOS-XE `show environment status` now omits `power_supplies` and `fan_trays` when unreported.
- IOS-XE `show esmc detail` now omits `administrative_configurations` and `operational_status` when the device does not print them.
- IOS-XE `show esmc` now omits `admin`, `mode`, `esmc_tx`, `esmc_rx`, `oper`, and `port_status` when the device does not print them.
- IOS-XE `show etherchannel auto` now omits `port_channels` when the device does not print it.
- IOS-XE `show hosts summary` now omits `name_servers` when the device does not print it.
- IOS-XE `show interfaces summary vlan` now omits `configured_vlans` when the device does not print it.
- IOS-XE `show ip bgp all detail` now omits `paths_available`, `best_path`, `paths`, `as_path`, `origin`, and `valid` when the device does not print them. It omits `best` only when no path flag supplies it and the route header cannot establish it for a complete set of paths.
- IOS-XE `show ip bgp all neighbors` now omits `address_families` when the device does not print it.
- IOS-XE `show ip bgp all` now omits `origin` when the path column is absent and `routes` for route distinguishers without a route table.
- IOS-XE `show ip bgp neighbors` now omits `address_families` when the device does not print it.
- IOS-XE `show ip bgp regexp <pattern>` now omits `origin` when the device does not print it.
- IOS-XE `show ip bgp` now omits `origin` when the device does not print it.
- IOS-XE `show ip dhcp snooping statistics` now omits `packets_forwarded`, `packets_dropped`, and `packets_dropped_from_untrusted_ports` when the device does not print them.
- IOS-XE `show ip eigrp neighbors detail` now omits `software_version`, `retransmit_count`, `retry_count`, and `topology_ids_from_peer` when the device does not print them.
- IOS-XE `show ip eigrp timers` now omits `processes` and `timers` when the device does not print them.
- IOS-XE `show ip interface <interface>` now omits `helper_addresses`, `multicast_groups` and `input_features` when the device does not print them.
- IOS-XE `show ip ospf database database-summary detail` now omits `routers` when the device does not print it.
- IOS-XE `show ip ospf database database-summary` now omits `areas` and `process_summary` when the device does not print them.
- IOS-XE `show ip ospf database nssa-external` now omits `areas` when the device does not print it.
- IOS-XE `show ipv6 eigrp neighbors detail` now raises `ParseError` for a neighbor row before any AS heading instead of placing it under `neighbors["0"]`.
- IOS-XE `show logging onboard rp active message detail` now omits `facility`, `severity`, and `mnemonic` when the device prints only an unrecognized message ID and timestamp.
- IOS-XE `show macdb summary` now omits unreported `clients`, `software`, `hardware` and `platform` sections and counters (`interfaces`, `mac_addresses`, `forwarding_entities`, `active_count`, `mac_reserve_count`, `mac_reserve_fail`, `mac_active_count`, `mac_smf_count`). This includes per-client software and hardware forwarding counters.
- IOS-XE `show macsec summary` now omits `summary_interfaces`, `macsec_capable`, and `macsec_enabled` when the device does not print those tables. It omits `has_secure_channels` when the output does not establish channel state.
- IOS-XE `show platform packet-trace statistics` now omits unreported `ingress`, `inject`, `forward`, `punt`, `drop`, and `consume` counters, their `packets_received` and `packets_processed` sections, and missing protocol rows (`infra`, `tcp`, `udp`, `ip`, `ipv6`, `arp`) in `pkt_dir_in` and `pkt_dir_out`.
- IOS-XE `show platform sudi pki` now omits `issuers` when the device does not print the issuer table.
- IOS-XE `show pppatm session` no longer returns the echoed command in `summary_lines`, and omits `sessions_in_state`, `sessions_total` and `sessions` when the CLI output does not include them.
- IOS-XE `show udld neighbor` now keeps every neighbor on an interface. `neighbors[local_interface]` → `neighbors[local_interface][device_name][port_id]`.
- IOS-XE `show vrrp all` and `show vrrp detail` now report `master_down_expires_secs` in seconds even when the device prints milliseconds. For `3066 msec`, the value changes from `3066.0` to `3.066`.
- IOS-XE `show vrrp all` moves `interfaces[interface][group]` to `interfaces[interface].groups[group].address_families[family]` so IPv4 and IPv6 entries for the same group are both retained. Groups without a family label use the `IPv4` key.
- IOS-XE `show vrrp detail` moves `interfaces[interface][group]` to `interfaces[interface].groups[group].address_families[family]` so IPv4 and IPv6 entries for the same group are both retained. Groups without a family label use the `IPv4` key.
- IOS-XE `show vrrp` now omits `address_family` when the group heading names no family. Look up those groups under `address_families["IPv4"]` as before.
- IOS-XR `show bfd session` now returns `result[expanded_interface][destination]` instead of `result[destination]` so sessions to the same address on different interfaces are preserved. The session’s `interface` field was removed. Read the expanded interface name from the outer key.
- IOS-XR `show bfd sessions` now returns `result[expanded_interface][destination]` instead of `result[destination]` so sessions to the same address on different interfaces are preserved. The session’s `interface` field was removed. Read the expanded interface name from the outer key.
- IOS-XR `show bgp all evpn summary` uses the command family when the heading is absent. `address_families["default"]` -> `address_families["L2VPN EVPN"]`.
- IOS-XR `show bgp instance all summary` uses the command family when the heading is absent. `instances[instance].address_families["default"]` -> `instances[instance].address_families["IPv4 Unicast"]`.
- IOS-XR `show bgp summary` uses the command family when the heading is absent. `address_families["default"]` -> `address_families["IPv4 Unicast"]`.
- IOS-XR `show bgp vpnv4 unicast summary` uses the command family when the heading is absent. `address_families["default"]` -> `address_families["VPNv4 Unicast"]`.
- IOS-XR `show bgp vrf all neighbors <neighbor> advertised-routes` requires a printed VRF name. `vrfs["default"]` -> `vrfs[vrf]`, with `ParseError` if the name is missing.
- IOS-XR `show dhcp ipv4 proxy binding interface <interface>` requires a printed VRF name. `vrfs["default"].interfaces` -> `vrfs[vrf].interfaces`, with `ParseError` if the name is missing.
- IOS-XR `show dhcp ipv4 proxy binding` requires a printed VRF name. `vrfs["default"].interfaces` -> `vrfs[vrf].interfaces`, with `ParseError` if the name is missing.
- IOS-XR `show lldp neighbors detail` now keeps every neighbor on an interface. `neighbors[local_interface]` → `neighbors[local_interface][chassis_id][port_id]`. The keys replace the `chassis_id` and `port_id` fields.
- IOS-XR `show mpls ldp neighbor detail`, including VRF and interface filters, now omits empty `discovery_sources` entries for unrecognized lines and reports disabled session protection as `enabled: False` without adding an unprinted `session_protection.state`.
- IOS-XR `show processes cpu` now omits `processes` when the device does not print it.
- IOS-XR `show rsvp neighbors` now omits `interfaces` when the device does not print it.
- IOS-XR `show vrf all detail` now omits `interfaces`, `address_families`, `import_route_targets`, and `export_route_targets` when the device does not print them.
- IOS-XR `show vrf all` now omits `address_families`, `import_route_targets`, and `export_route_targets` when the device does not print them.
- NX-OS `show bgp all dampening flap-statistics` now parses the Flap Statistics tables. Under `vrfs[vrf].address_families[family]`, `networks[prefix][]` moves to `route_distinguishers[rd].networks[prefix][]` when a route distinguisher is printed. Each row has `current_penalty`, `suppress_limit`, `reuse_limit` and an optional `reuse_time` instead of `path` and `reuse`, and omits `peer`, `status`, `best` and `path_type` when they are not printed. The old Reuse/Path layout is no longer supported because it had no known source. Please report it if your device prints that layout.
- NX-OS `show bgp vrf all all neighbors` now omits `address_families` when the device does not report it. An explicit BFD admin state now determines `bfd_enabled`.
- NX-OS `show bgp vrf all all` now omits `origin` and `path_type` when the device does not report them.
- NX-OS `show bgp vrf all ipv4 unicast detail` now returns each prefix's paths as a list in printed order. `paths["1"]` → `paths[0]`. It omits `router_id`, `local_as`, `prefixes`, `version`, `weight`, `origin`, `status` and `best_path` when the CLI output does not include them, and `as_path` for locally originated paths.
- NX-OS `show hsrp all` moves `groups["interface/group"]` to `interfaces[interface].groups[group]`. Read the interface name and group number from the string keys. The entry no longer repeats `interface` or `group`.
- NX-OS `show ip arp detail vrf all` now returns `interfaces[interface][address]` in place of `arp_entries[address]` so the same address on different interfaces retains both entries. Each entry includes `vrf` only when printed.
- NX-OS `show ip bgp neighbors` now omits `address_families` when the device does not report it. An explicit BFD admin state now determines `bfd_enabled`.
- NX-OS `show ip bgp summary vrf` now omits `neighbors` when the device does not report it. Address family headings remain visible even without a neighbor table.
- NX-OS `show ip bgp` now omits `origin` and `path_type` when the device does not report them.
- NX-OS `show ip eigrp neighbors` now keeps neighbors with the same address in different VRFs separate. Update lookups from `processes[as_number].neighbors[address]` to `processes[as_number].vrfs[vrf].neighbors[address]`.
- NX-OS `show ip ospf database` now omits `areas` when the device does not report it.
- NX-OS `show ip ospf neighbor` now omits `neighbors` when the device does not report it.
- NX-OS `show ipv6 route` now omits `next_hops` when the device does not report it.
- NX-OS `show mac address-table` now omits `kind` when the device does not report it. Look up rows by VLAN, MAC address and port to see every printed port for the same MAC address.
- NX-OS `show port-channel summary` now omits `mode` and `status` when the device does not report them. Only R/S and U/D flags supply these values.
- NX-OS `show processes cpu` moves `processes["pid/name"]` to `processes[pid]`. Use the PID as a string and read the process name from `processes[pid].name`.
- NX-OS `show processes cpu` now omits `processes` when the device does not report it.
- NX-OS `show route-map` now omits `match_clauses` and `set_clauses` when the device does not report them. Printed headings with no clauses still return empty lists.
- NX-OS and ACI `show interface` now keeps `interface_type` separate from `ether_type` and reports the second load interval’s rates in `load_interval_2_rates`.
- NX-OS and ACI `show ip route` now omits `protocol`, `process`, and `next_hops` when the device does not report them.
- NX-OS and ACI `show module` now omits `ports`, `module_type`, and `status` when the device does not report them. A printed port count of zero is preserved.
- NX-OS and ACI `show version` now omits `plugins` and `chassis` when the device does not report them. The NX-OS software banner now appears in `software_banner` separately from the hardware model.
- NX-OS and ACI `show vrf detail` now omits `max_routes` and `mid_threshold` when the device does not report them. Printed zeroes are preserved.
- On Arista EOS, `show environment temperature` now omits `system_status` when the output does not report it.
- On Arista EOS, `show ip bgp detail` now omits `best_path`, `flags`, `igp_metric`, `local_as`, `local_preference`, `metric`, `origin`, `path_count`, `prefixes`, `received`, `router_id`, and `weight` when the output does not report them.
- On Cisco FTD, `show asp drop` now omits `flow_drops`, `frame_drops`, and `last_clearing` when the output does not report them.
- On Cisco FTD, `show failover` now omits `active_time`, `failover_replication`, `failover_unit`, `interface_policy`, `interface_poll_frequency`, `interface_poll_holdtime`, `interfaces`, `lan_interface_id`, `lan_interface_name`, `lan_interface_status`, `last_failover`, `max_monitored_interfaces`, `monitored_interfaces`, `reconnect_timeout`, `serial_mate`, `serial_ours`, `slots`, `unit_poll_frequency`, `unit_poll_holdtime`, `version_mate`, and `version_ours` when the output does not report them.
- On Cisco FTD, `show route bgp` now omits `gateway_of_last_resort` when the output does not report it.
- On Cisco FTD, `show route` now omits `gateway_of_last_resort` when the output does not report it.
- On Cisco IOS-XR, `admin show environment fan` uses the printed fan heading and raises `ParseError` if a reading has no heading. Update lookups from `<location>.fans.FAN_<zero-based position>.speed_rpm` to `<location>.fans.<printed fan name>.speed_rpm`.
- On Cisco IOS-XR, `show isis statistics` is now keyed by instance under `instances`, `show isis hostname` returns `levels` as a list, and the adjacency and LSP counts in `show isis adjacency` and `show isis database detail` are keyed by instance and level. The database's neighbors and prefixes are keyed by topology and then neighbor or prefix instead of being lists. Devices with several instances or levels previously lost or mixed this data.
- On Cisco IOS-XR, the keys in `bridge_domains` for `show l2vpn bridge-domain brief location <location>` changed from numeric ID strings to `group:name` (for example, `LAB:BLUE`). Each row includes the integer `bridge_domain_id`.
- On Cisco IOS-XR, the keys in `bridge_domains` for `show l2vpn bridge-domain detail` changed from numeric ID strings to `group:name` (for example, `LAB:BLUE`). Each row includes the integer `bridge_domain_id`. Both forms with and without `location` are supported. Text settings remain in `storm_control`. Per-class limits and enabled states appear in `storm_control_policies` independently of flooding. Detail also retains MAC limits, VFI settings and pseudowire options.
- On IOS and IOS-XE, `ping [<destination>]` now omits per-packet results (`packet_data`) when the device does not print them.
- On IOS and IOS-XE, `show archive`, `show cdp neighbors`, `show lldp interface` and `show lldp neighbors` now raise `FeatureNotEnabledError` when the feature is off, instead of returning an empty result. So do `show snmp view` on IOS and `show bgp ipv6 unicast` on IOS-XE. `show archive` no longer has an `enabled` field.
- On IOS and IOS-XE, `show bfd neighbors details` now omits the local address (`local_address`) and timer fields (`tx_interval_ms`, `rx_interval_ms` and `multiplier`) when the device does not print them.
- On IOS and IOS-XE, `show cdp neighbors detail` now omits `entry_addresses`, `platform`, `capabilities`, `hold_time` and `version` when the device does not report them.
- On IOS and IOS-XE, `show cdp` now omits `send_interval` and `holdtime` when the device does not report them. With CDP disabled, the result still includes `cdp_enabled: false`.
- On IOS, `show crypto session detail` now keys `inbound_esp_sas` and `outbound_esp_sas` by SPI within each flow. A repeated SPI in the same direction raises an error.
- On IOS and IOS-XE, `show crypto session detail` now omits session status values (`status`) when the device does not print them.
- On IOS and IOS-XE, `show environment power all` now omits power supply entries (`power_supplies`) when the device does not print them.
- On IOS and IOS-XE, `show environment` now omits `major_alarms`, `minor_alarms` and `state` when the device does not report them.
- On IOS and IOS-XE, `show errdisable recovery` now omits the `reasons` and `pending_interfaces` tables when the device does not print them.
- On IOS and IOS-XE, `show interfaces transceiver` (including IOS-XE `show interfaces <interface> transceiver`) now omits the `module`, `lanes` and `idprom` diagnostic sections when the device does not print them.
- On IOS and IOS-XE, `show interfaces` now omits `active_members` and `members` when the device does not report them. The schema also marks `hardware`, `mtu`, `bandwidth_kbps`, `delay_usec` and `encapsulation` as optional for partial output.
- On IOS and IOS-XE, `show ip bgp summary` now omits `memory` and non-VPNv6 `neighbors` sections when the device does not print them. Earlier peers sharing an address with a different remote AS are available in `additional_neighbors`, keyed by address and remote AS.
- On IOS, `show ip eigrp topology` now returns one `ShowIpEigrpTopologyResult` with optional `autonomous_systems` and `vrfs` keys. Output with both unscoped and VRF sections now returns both keys instead of raising an error.
- On IOS and IOS-XE, `show ip ospf database router` now omits `areas`, `links`, `link_data`, `tos_metrics` and `metric` when the device does not report them.
- On IOS and IOS-XE, `show ip ospf database` now keys `sections` by LSA type. Each type groups area tables under `areas` by area ID and AS-wide entries under `lsas`.
- On IOS and IOS-XE, `show ip ospf database` now omits process `sections` when the device does not print them.
- On IOS and IOS-XE, `show ip ospf interface` now omits `cisco_nsf` and `ietf_nsf` when the device does not report them. The schema also marks `interface_id`, `area`, `process_id`, `router_id`, `network_type`, `cost` and all fields inside `flood_stats` as optional for partial output.
- On IOS and IOS-XE, `show ip route` now omits `mask` and the /32 suffix on route keys when the device does not print them. It skips empty entries in `next_hops`.
- On IOS and IOS-XE, `show ipv6 route` now omits `vrf`, `entry_count`, `routes` and `next_hops` when the device does not report them.
- On IOS and IOS-XE, `show logging` now omits `syslog`, `console_logging`, `monitor_logging`, `buffer_logging`, `count_and_timestamp_logging`, `trap_logging`, `log_buffer_size_bytes` and `logs` when the device does not report them. Trap hosts also omit unreported `link_status`, `message_lines_logged`, `message_lines_rate_limited`, `message_lines_dropped_by_md`, `xml_disabled`, `sequence_number_disabled` and `filtering_disabled`. Disabled monitor, buffer and trap sections report `enabled: false`. The trap section omits unreported `level` and `message_lines_logged`.
- On IOS and IOS-XE, `show mac address-table` moves `mac_table[vlan][mac]` to `tables[heading].mac_table[vlan][mac]` when the switch prints `Displaying entries from` headings. This keeps each supervisor and linecard entry separate. Output without headings keeps the original path.
- On IOS and IOS-XE, `show mac-address-table` moves `mac_table[vlan][mac]` to `tables[heading].mac_table[vlan][mac]` when the switch prints `Displaying entries from` headings. This keeps each supervisor and linecard entry separate. Output without headings keeps the original path.
- On IOS and IOS-XE, `show policy-map control-plane` now omits `class_map`, `packets`, `bytes`, `rate` (including `interval`, `offered_rate_bps`, and `drop_rate_bps`), `match`, `actions`, `bps`, and `marker_statistics` when the device does not print them. Use `.get()` for these optional fields.
- On IOS and IOS-XE, `show processes cpu sorted` now omits `processes` and `process` when the device does not report them.
- On IOS and IOS-XE, `show processes memory` and `show processes memory sorted` key summaries by printed pool name. `processor_pool` → `pools["Processor"]`, `io_pool` → `pools["I/O"]`, `reserve_p_pool` → `pools["reserve P"]`, and `lsmpi_io_pool` → `pools["lsmpi_io"]`.
- On IOS and IOS-XE, `show snmp group` now omits `storage_type` and `row_status` when the device does not report them. IOS-XE also omits `groups` or `community_groups` when no corresponding groups appear.
- On IOS and IOS-XE, `show snmp user` now omits `engine_id`, `storage_type`, `authentication_protocol`, `privacy_protocol` and `group_name` when the device does not report them.
- On IOS and IOS-XE, `show spanning-tree` now omits `protocol`, `root_id`, `bridge_id`, `is_root` and `interfaces` when the device does not report them. The schema also marks `priority`, `address`, `hello_time`, `max_age` and `forward_delay` in both IDs and `priority_base` and `sys_id_ext` in `bridge_id` as optional for partial output.
- On IOS and IOS-XE, `show version` now keys `switch_stack` by switch number. Conflicting rows for one switch number raise an error.
- On IOS and IOS-XE, `show vlan` now omits `name`, `status`, `said`, `mtu`, `trans1` and `trans2` when the device does not report them. Private VLAN entries also omit an unreported `type`.
- On IOS and IOS-XE, `show vrf` now omits `interfaces` when the device prints neither an interface column nor any interfaces.
- On IOS, `show aaa method-lists accounting` now omits accounting queues (`acct_queues`) when the device does not print them.
- On IOS, `show aaa method-lists authentication` now omits the `queues` and `permanent_lists` collections when the device does not print them.
- On IOS, `show aaa method-lists authorization` now omits authorization queues (`author_queues`) when the device does not print them.
- On IOS, `show access-list` now omits `source`, `destination` and `ports` values when the device does not print them.
- On IOS, `show access-lists <acl>`, and on IOS-XE, `show access-lists [<acl>]`, now omit `source`, `destination` and `ports` when the device does not print them.
- On IOS, `show authentication sessions method details` now omits authentication methods (`methods`) when the device does not print them.
- On IOS, `show hosts` now omits `domain_lookup_enabled`, `name_servers` and `hosts` when the device does not report them.
- On IOS, `show ip bgp neighbors advertised-routes`, and on IOS-XE, `show ip bgp [<address-family>] neighbors <neighbor> advertised-routes`, now omit `routes` and `origin` when the device does not print them.
- On IOS, `show ipv6 access-lists` now omits `source`, `destination` and `ports` values when the device does not print them.
- On IOS, `show object-group` returns lists in printed order under `object_groups[name]`. `hosts[host]` → `hosts[i]`, `nested_groups[group]` → `nested_groups[i]`, `ipv4_networks[prefix]` → `ipv4_networks[i]`, and `ipv6_prefixes[prefix]` → `ipv6_prefixes[i]`.
- On IOS-XE, `show bgp all summary` now omits `memory` and non-VPNv6 `neighbors` sections when the device does not print them. Earlier peers sharing an address with a different remote AS are available in `additional_neighbors`, keyed by address and remote AS.
- On IOS-XE, `show bgp ipv6 unicast summary` now omits `memory` and non-VPNv6 `neighbors` sections when the device does not print them. Earlier peers sharing an address with a different remote AS are available in `additional_neighbors`, keyed by address and remote AS.
- On IOS-XE, `show bgp vrf <vrf> all summary` now omits `memory` and non-VPNv6 `neighbors` sections when the device does not print them. Earlier peers sharing an address with a different remote AS are available in `additional_neighbors`, keyed by address and remote AS.
- On IOS-XE, `show interfaces <interface>` now omits `active_members` and `members` when the device does not report them. The schema also marks `hardware`, `mtu`, `bandwidth_kbps`, `delay_usec` and `encapsulation` as optional for partial output.
- On IOS-XE, `show ip bgp all summary` now omits `memory` and non-VPNv6 `neighbors` sections when the device does not print them. Earlier peers sharing an address with a different remote AS are available in `additional_neighbors`, keyed by address and remote AS.
- On IOS-XE, `show ip ospf database opaque-area` now keys `sections` by LSA type and each type’s `areas` by area ID.
- On IOS-XE, `show ip ospf database opaque-link` now keys `areas` by area ID.
- On IOS-XE, `show ip ospf database summary` now keys `sections` by area ID.
- On IOS-XE, `show ip ospf events` now omits `events` when the device does not print it.
- On IOS-XE, `show ip ospf fast-reroute` now omits `configured` when the device does not print it.
- On IOS-XE, `show ip ospf flood-list` now omits `interfaces` when the device does not print it.
- On IOS-XE, `show ip ospf max-metric` now omits `topologies` and `max_metric_active` when the device does not print them.
- On IOS-XE, `show ip ospf request-list` now omits `neighbors` when the device does not print it.
- On IOS-XE, `show ip ospf retransmission-list` now omits `neighbors` when the device does not print it.
- On IOS-XE, `show ip ospf summary-address` now omits `addresses` when the device does not print it.
- On IOS-XE, `show ip ospf topology-info` now omits `mtid` when the device does not print it.
- On IOS-XE, `show ip route ospf` now omits `mask` and leaves the prefix without a `/32` suffix when neither the route nor its subnet heading supplies a mask.
- On IOS-XE, `show ipv6 eigrp neighbors detail` now omits `software_version`, `retransmit_count`, `retry_count` and `topology_ids_from_peer` when the device does not print them.
- On IOS-XE, `show ipv6 ospf database` now omits `areas` when the device does not print it.
- On IOS-XE, `show ipv6 route bgp` now omits `vrf`, `entry_count`, `routes` and `next_hops` when the device does not report them.
- On IOS-XE, `show ipv6 route ospf` now omits `vrf`, `entry_count`, `routes` and `next_hops` when the device does not report them.
- On IOS-XE, `show isis flex-algo` now omits `levels` when the device does not print it.
- On IOS-XE, `show logging onboard rp active counter detail` now omits `summary` and `continuous` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show logging onboard rp active environment detail` now omits `summary` and `continuous` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show macsec statistics interface <interface>` now omits `secy_counters` and `controlled_port_counters` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show network-clocks synchronization` now omits `settings` and `interfaces` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show platform integrity sign` now omits `boot.slots`, `boot.loader`, `version`, `hash`, `os_hashes`, and `pcr_registers` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show platform resources` now omits component `status` and `role` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show platform software infractructure inject` now omits `l3_statistics` when the device does not report L3 statistics. Use `.get()` for this optional field.
- On IOS-XE, `show policy-map <policy-name>` now omits `classes` when no class rows are reported.
- On IOS-XE, `show policy-map interface` now omits `classes`, `packets`, and `bytes` when the device does not print them. The police schema also marks `conformed_bps`, `exceeded_bytes`, `exceeded_action`, `exceeded_bps` as optional in partial output. Use `.get()` for these optional fields.
- On IOS-XE, `show policy-map multipoint` now omits `service_policy`, `class_map`, `packets`, `bytes`, `rate` (including `interval`, `offered_rate_bps`, and `drop_rate_bps`), `match`, `qos_set`, and `marker_statistics` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show policy-map` now omits `classes` for policies with no reported class rows.
- On IOS-XE, `show power detail` moves headerless rows from `switches["1"].power_supplies` -> `power_supplies` and `switches["1"].fan_trays` -> `fan_trays`. Printed switch headings still use `switches[number]`.
- On IOS-XE, `show power detail` now omits `power_supplies` and `fan_trays` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show power` moves headerless rows from `switches["1"].power_supplies` -> `power_supplies` and `switches["1"].fan_trays` -> `fan_trays`. Printed switch headings still use `switches[number]`.
- On IOS-XE, `show power` now omits `power_supplies` and `fan_trays` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show ppp statistics` now omits `statistics`, `mib_counters`, and `disconnect_reasons` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show pppoe statistics` now omits `pppoe_events` and `pppoe_statistics` when the device does not report them. Use `.get()` for these optional fields.
- On IOS-XE, `show processes cpu history` now omits `average` when the chart has no digit rows. Use `.get()` for this optional field.
- On IOS-XE, `show processes memory platform sorted` now omits `processes` when the device does not print the process table.
- On IOS-XE, `show radius statistics` now omits `single_counters` or `triple_counters` when the device prints no rows of that kind.
- On IOS-XE, `show sdwan control connections` now omits `organization` when the organization column is blank.
- On IOS-XE, `show sdwan tenant-summary` now omits `max_tenants`, `num_active_tenants`, and `tenants` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show spanning-tree detail` now omits `is_root` and `ports` when the device does not print them. The schema also marks `bridge_priority`, `sys_id_ext`, `bridge_address`, `hello_time`, `max_age`, `forward_delay`, `topology_change_flag`, `topology_detected_flag`, `topology_changes`, `last_change`, `times`, `timers`, all members of `times`, `root_info.priority` and `root_info.address` as optional. Optional port fields now include `port_path_cost`, `port_priority`, `port_identifier`, `designated_root_priority`, `designated_root_address`, `designated_bridge_priority`, `designated_bridge_address`, `designated_port_id`, `designated_path_cost`, `timers`, `forwarding_transitions`, `link_type`, `bpdu`. Use `.get()` for these optional fields.
- On IOS-XE, `show stack-power detail` now omits `stack_mode`, `stack_topology`, `port_status`, and `neighbor_on_port` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show stackwise-virtual dual-active-detection` now omits `switches` when the device does not print the detection port table.
- On IOS-XE, `show standby all` now omits `state`, `hello_time`, `hold_time`, `preemption`, and `priority` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show subscriber lite-session` now omits `total_lite_sessions_up` and `sessions` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show subscriber session` now omits `sessions` when the device reports a positive total without printing session rows.
- On IOS-XE, `show subscriber statistics` now returns `Mean call rate per minute` in `call_rates` keyed by section heading, preserving both subscriber and lite session rates. It omits `metrics` when no other metrics appear.
- On IOS-XE, `show track` now omits `track_type`, `state`, `change_count`, and `last_change` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show vlan brief` now omits `name`, `status` and `ports` when the device does not print them.
- On IOS-XE, `show vrrp all` now omits `state`, `virtual_ip_address`, `virtual_mac_address`, `advertisement_interval_secs`, `preemption`, and `priority` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show vrrp detail` now omits `state`, `virtual_ip_address`, `virtual_mac_address`, `advertisement_interval_secs`, `preemption`, and `priority` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, `show vrrp` now omits `state`, `virtual_ip_address`, `virtual_mac_address`, `advertisement_interval_secs`, `preemption`, and `priority` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XE, the `show ipv6 ospf interface` schema now marks `index`, `queue_length`, `last_scan_length`, `max_scan_length`, `last_scan_time_msec` and `max_scan_time_msec` inside `flood_stats` as optional for partial output.
- On IOS-XR, `admin show environment power` now omits `power_group`, `chassis_number`, `total_capacity_watts`, `total_required_watts`, `total_input_watts`, `total_output_watts`, `chassis_summary`, `power_supplies`, `power_group_totals`, `power_consumers` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `ping` now omits `packet_data` when the device does not print it. Use `.get()` for this optional field.
- On IOS-XR, `show asic-errors all location <location>` now omits `number_of_nodes`, `sbe_error_count`, `mbe_error_count`, `parity_error_count`, `crc_error_count`, `generic_error_count`, `reset_error_count` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show bfd session` now omits `hardware_offload` when the device does not print it. Use `.get()` for this optional field.
- On IOS-XR, `show bfd sessions` now omits `hardware_offload` when the device does not print it. Use `.get()` for this optional field.
- On IOS-XR, `show bgp all evpn summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp instance all summary` now omits `neighbors` when the device does not print it. Use `.get()` for this optional field.
- On IOS-XR, `show bgp l2vpn evpn neighbors` now omits `address_families` when the device does not print it. Use `.get()` for this optional field.
- On IOS-XR, `show bgp l2vpn evpn` now omits `route_distinguishers`, `weight` and `origin` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp neighbors` now omits `address_families` when the device does not print it. Use `.get()` for this optional field.
- On IOS-XR, `show bgp summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vpnv4 unicast summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vrf <vrf> ipv4 unicast summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vrf <vrf> ipv6 unicast summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vrf <vrf> summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vrf <vrf>` now omits `route_distinguishers`, `weight` and `origin` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vrf all ipv4 unicast summary` now omits `neighbors`, `spk`, `msg_rcvd`, `msg_sent`, `tbl_ver`, `in_queue` and `out_queue` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show bgp vrf all neighbors <neighbor> advertised-routes` now omits `prefixes`, `as_path` and `origin` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show cdp neighbors detail` now omits `entry_addresses`, `platform`, `capabilities`, `version` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show configuration rollback changes last <count>` now omits `sections` when the device does not print it. A complete empty configuration still returns an empty dictionary.
- On IOS-XR, `show controllers fabric fia drops ingress location <location>` now omits `category`, `counters` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show evpn evi mac` preserves MAC spelling and keeps each IP binding. Change `[evi][lowercase_mac].ip_address` to the key `[evi][printed_mac][ip]` and read route fields at `[evi][printed_mac][ip][field]` instead of `[evi][lowercase_mac][field]`.
- On IOS-XR, `show hsrp detail` now omits `preempt`, `virtual_ip_configured` and `virtual_mac_configured` when the device does not print them. Use `.get()` to check these flags.
- On IOS-XR, `show install active` now omits `active_packages` when the device does not print it. An explicit count of zero still returns an empty list.
- On IOS-XR, `show install inactive` now omits `inactive_packages` when the device does not print it. An explicit report of no packages still returns an empty list.
- On IOS-XR, `show install request` now omits `in_progress` when the device does not print it. A previous operation alone no longer implies that an operation is running.
- On IOS-XR, `show interfaces summary` now omits `by_type` when the device does not print it. A nonzero total without per-type rows no longer produces an empty dictionary.
- On IOS-XR, `show interfaces` now omits `bundle_members` when the device does not print it. An explicit count of zero still returns an empty dictionary.
- On IOS-XR, `show isis adjacency` now omits `nsf` when the device does not report it. A missing NSF column used to return `Yes`.
- On IOS-XR, `show isis database detail` now rejects an LSP or count before the first IS-IS heading (`instances["default"]["Level-2"]`, `total_lsp_count["default"]` or `local_lsp_count["default"]` -> `ParseError`).
- On IOS-XR, `show isis database summary` now omits `router_lsps`, `pseudo_node_lsps`, `all_lsps`, `att_bit_set`, `ovl_bit_set`, `fragment_zero`, `topologies`, `all_fragments`, `active_l1`, `active_l2`, `active_total`, `purged_l1`, `purged_l2`, `purged_total`, `all_l1`, `all_l2`, `all_total` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show isis interface` now rejects an interface before the first IS-IS heading (`instances["default"]` -> `ParseError`).
- On IOS-XR, `show isis neighbors detail` now omits `area_addresses` and `topologies` when the device does not report them.
- On IOS-XR, `show isis neighbors detail` now rejects a neighbor before the first IS-IS heading (`instances["default"]` -> `ParseError`).
- On IOS-XR, `show isis neighbors` now rejects a neighbor before the first IS-IS heading (`instances["default"]` -> `ParseError`).
- On IOS-XR, `show isis statistics` now omits `high_water_mark`, `total_traffic`, `drops`, `full_spf`, `periodic`, `partial_route_calc`, `next_hop_calculations`, `lsps_sourced_new`, `lsps_sourced_refresh`, `ipv4_unicast`, `lsps_sent`, `lsps_rcvd`, `csnps_sent`, `csnps_rcvd`, `psnps_sent`, `psnps_rcvd`, `pdu_counters`, `lsp_retransmissions`, `lsp_checksum_errors`, `update_queue`, `input_queue`, `levels`, `interfaces`, `current`, `maximum`, `total` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show isis` now omits `metric`, `rib_connected`, `levels`, `redistributed_protocols`, `distance`, `advertise_passive_only`, `srlb_start`, `srlb_end`, `srgb_start`, `srgb_end`, `system_id`, `is_levels`, `manual_area_addresses`, `routing_area_addresses`, `multi_instance_id`, `job_id`, `pid`, `respawn_count`, `started`, `null0_ready`, `lsp_mtu`, `lsp_full_level1`, `lsp_full_level2`, `non_stop_forwarding`, `most_recent_startup_mode`, `te_connection_status`, `xtc_connection_status`, `overload_bit`, `maximum_metric`, `topologies`, `interfaces` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show l2vpn api-statistics <subsystem> detail <mode> api <api_name>` now omits `calls_all`, `calls_ok`, `calls_fail`, `size_min`, `size_max`, `size_avg`, `last_success`, `last_bulk_fail`, `last_indv_fail`, `last_long_call`, `longest_call`, `smallest_bulk`, `largest_bulk` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show l2vpn bridge-domain brief location <location>` now omits `num_pbbs`, `num_pbbs_up`, `num_vnis` and `num_vnis_up` when the device does not report them. Printed zeros are preserved, including on wrapped lines.
- On IOS-XR, `show l2vpn capability` now omits `capability_mode`, `system_capabilities`, `node_capabilities` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show l2vpn forwarding message counters private location <location>` now omits `event_trace_history`, `event_trace_total_events` and `round_trip_delays` when the device does not report them.
- On IOS-XR, `show l2vpn forwarding resource detail location <location>` now omits `shared_memory`, `hardware_resources`, `mode`, `current_available_bytes`, `max_available_bytes` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show l2vpn forwarding summary private location <location>` now omits `shared_memory`, `xconnect_entries`, `xconnects_down_due_to`, `invalid_xid_drops`, `exceeded_max_drops`, `maximum_xids`, `maximum_internal_ids`, `p2p_xconnects`, `bridge_port_xconnects`, `nexthops`, `bridge_domains`, `mac_statistics`, `ipmac_statistics`, `p2mp_ptree_entries`, `pwhe_main_port_entries`, `evpn_multicast_replication` when the device does not print them. Within those sections, missing fields are also omitted, including `major_version_num`, `minor_version_num`, `shared_memory_timestamp`, `total`, `up`, `down`, `ac_pw_atom`, `ac_pw_iid`, `ac_pw_l2tpv2`, `ac_pw_l2tpv3`, `ac_pw_l2tpv3_ipv6`, `ac_ac`, `ac_bp`, `pwhe_ac_bp`, `ac_unknown`, `pw_bp`, `pw_unknown`, `pbb_bp`, `pbb_unknown`, `evpn_bp`, `evpn_unknown`, `vni_bp`, `vni_unknown`, `monitor_session_pw`, `monitor_session_unknown`, `vpws_pw`, `vpls_pw`, `virtual_ac`, `pbb`, `evpn`, `vni`, `global_`, `bundle_ac`, `with_routed_interface`, `with_pbb_evpn_enabled`, `with_evpn_enabled`, `with_p2mp_enabled`, `updates_dropped`, `static`, `routed`, `bmac`, `source_bmac`, `locally_learned`, `remotely_learned`, `locally_learned_ipv4`, `default`, `l2vpn`, `stitching`, `remotely_learned_ipv4`, `locally_learned_ipv6`, `remotely_learned_ipv6`. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show l2vpn xconnect summary location <location>` now omits `number_of_groups`, `number_of_xconnects`, `xconnect_states`, `xconnect_types`, `xconnect_ac_types`, `number_of_admin_down_segments`, `mp2mp_xconnects`, `ce_connections`, `backup_pw`, `backup_interface` when the device does not print them. Within those sections, missing counters are also omitted, including `up`, `down`, `advertised`, `non_advertised`, `configured`, `admin_down`, `unresolved`, `standby`, `standby_ready`, `ac_pw`. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show logging` now omits `log_entries` when the buffer is unreported. The schema also marks `console_logging_enabled` as optional when the console line is absent.
- On IOS-XR, `show lpts pifib hardware police location <location>` now omits `statistics.packets_accepted_by_deleted_entries`, `statistics.packets_dropped_by_deleted_entries` and `statistics.run_out_of_statistics_counter_errors` when the device does not report them.
- On IOS-XR, `show macsec mka summary` rejects sessions before a node heading (`nodes["default"][interface]` -> `ParseError`).
- On IOS-XR, `show mpls forwarding interface <interface> detail` now omits `updated`, `version`, `priority`, `label_stack`, `nhid`, `encap_id`, `path_idx`, `backup_path_idx`, `weight`, `mac_encaps`, `mtu`, `outgoing_interface_full`, `ifhandle`, `packets_switched` when the device does not print them. Use `.get()` for fields that are now `NotRequired`.
- On IOS-XR, `show mpls ldp neighbor detail`, including VRF and interface filters, preserve printed address family names under each peer’s `discovery`, `discovery_sources`, `addresses` and `bound_addresses` (`["ipv4"]` -> `["IPv4"]`, `["ipv6"]` -> `["IPv6"]`).
- On IOS-XR, `show ospf interface` (including scoped forms) now returns router IDs in printed order. Under `processes[id].interfaces[name]`, `neighbors[router_id]` → `neighbors[i]`.
- On IOS-XR, `show ospf neighbor` rejects a heading without a process ID (`processes["default"].neighbors` -> `ParseError`).
- On IOS-XR, `show pim ipv4 interface` rejects rows before a VRF heading (`vrfs.default[interface]` -> `ParseError`).
- On IOS-XR, `show pim ipv4 neighbor` rejects rows before a VRF heading (`vrfs.default[address]` -> `ParseError`).
- On IOS-XR, `show route [vrf <vrf>] ipv4 <prefix> [detail]` now omits `candidate_default`, `labeled_sr` and `paths` when the device does not print them. Use `.get()` for these optional fields.
- On IOS-XR, `show route [vrf <vrf>] ipv6 <prefix> [detail]` now omits `candidate_default`, `labeled_sr` and `paths` when the device does not print them. Use `.get()` for these optional fields.
- On Junos, `show bgp summary` now omits `neighbors` when absent from the output.
- On Junos, `show chassis cluster interfaces` now omits `control_interfaces`, `fabric_interfaces`, `redundant_ethernet_interfaces`, `redundant_pseudo_interfaces`, and `monitored_interfaces` when absent from the output.
- On Junos, `show chassis cluster status` now omits `nodes` when absent from the output.
- On Junos, `show route summary` now omits `highwater_mark`, `tables`, and `protocols` when absent from the output.
- On Junos, `show route` now omits `prefixes` and `next_hops` when absent from the output.
- On Junos, `show task replication` now omits `protocols` when absent from the output.
- On Junos, `show version` now omits `software_packages` when absent from the output.
- On Junos, `show vlans` now omits `interfaces` when absent from the output.
- On Linux, `dmidecode -t memory` now omits `physical_memory_arrays` and `memory_devices` when absent from the output.
- On Linux, `ifconfig` now omits `counters`, `link_encap`, `rx_bytes`, `rx_dropped`, `rx_errors`, `rx_frame`, `rx_overruns`, `rx_packets`, `tx_bytes`, `tx_carrier`, `tx_collisions`, `tx_dropped`, `tx_errors`, `tx_overruns`, `tx_packets`, and `tx_queue_length` when the output does not report them.
- On Linux, `ip address show` now omits `addresses`, `link_type`, and `state` when the output does not report them. An explicit `<>` now yields an empty `flags` list.
- On Linux, `ip link show` now omits `link_type` and `state` when the output does not report them. An explicit `<>` now yields an empty `flags` list.
- On Linux, `nmcli connection show` now omits `type` when absent from the output.
- On Linux, `top` now omits `processes` when absent from the output.
- On NX-OS and ACI, `show vlan` now omits `name`, `status`, `type`, `vlan_mode` and `private_vlan.type` when the device does not print them. ACI also omits `statuses` for a tenant when none of its VLANs reports a status.
- On NX-OS and ACI, `show vpc` now omits `peer_status`, `keepalive_status`, `configuration_consistency_status`, `per_vlan_consistency_status`, `vpc_role`, `number_of_vpcs`, `peer_gateway`, `graceful_consistency_check` and `auto_recovery_status` when the device does not print them.
- On NX-OS, `show bgp all nexthop-database` now omits `igp_route_type`, `igp_preference`, `attached`, `local`, `reachable`, `labeled`, `resolve_time`, `rib_route`, `metric_next_advertise`, `rnh_epoch`, `trigger_delay_critical_ms` and `trigger_delay_non_critical_ms` when the device does not print them.
- On NX-OS, `show bgp l2vpn evpn summary` now omits `memory`, `network_entries`, `paths`, `bytes_used`, `attribute_entries`, `as_path_entries`, `community_entries`, `clusterlist_entries` (including the associated `count` and `bytes` fields) and `neighbors` when the device does not print them.
- On NX-OS, `show bgp process vrf all` now omits `process`, `process_id`, `protocol_started_reason`, `protocol_tag`, `protocol_state`, `isolate_mode`, `mmode`, `memory_state`, `as_format`, `attributes`, `num_attribute_entries`, `hwm_attribute_entries`, `bytes_used`, `entries_pending_delete`, `hwm_entries_pending_delete`, `paths_per_attribute_hwm`, `as_path_entries`, `bytes_used_by_as_path_entries`, `vrfs`, `vrf_id`, `vrf_state`, `router_id`, `configured_router_id`, `confed_id`, `cluster_id`, `configured_peers`, `pending_config_peers`, `established_peers`, `vrf_rd`, `address_families`, `table_id`, `table_state` and `counters` (including `peers`, `active_peers`, `routes`, `paths`, `networks` and `aggregates`) when the device does not print them. An otherwise unrecognized reply retains an empty `process` section for compatibility.
- On NX-OS, `show bgp sessions` now omits `vrfs`, `peers`, `established_peers` and `router_id` when the device does not print them.
- On NX-OS, `show bgp vrf all all nexthop-database` now omits `igp_route_type`, `igp_preference`, `attached`, `local`, `reachable`, `labeled`, `resolve_time`, `rib_route`, `metric_next_advertise`, `rnh_epoch`, `filtered`, `pending_update`, `trigger_delay_critical` and `trigger_delay_non_critical` when the device does not print them.
- On NX-OS, `show hsrp all` now omits `local_state`, `priority`, `configured_priority`, `preempt`, `forwarding_threshold_lower`, `forwarding_threshold_upper`, `hellotime`, `holdtime`, `virtual_ip`, `active_router` and `standby_router` (including `address`), `virtual_mac_address`, `state_changes`, `last_state_change` and `ip_redundancy_name` when the device does not print them.
- On NX-OS, `show interface transceiver details` now omits `name`, `part_number`, `revision` and `serial_number` when the device does not print them.
- On NX-OS, `show ip bgp summary` now omits `memory`, `network_entries`, `paths`, `bytes_used`, `attribute_entries`, `as_path_entries`, `community_entries`, `clusterlist_entries` (including the associated `count` and `bytes` fields) and `neighbors` when the device does not print them.
- On NX-OS, `show vlan access-map` returns each sequence separately. `access_map_id[name].access_map_sequence[seq]` → `access_maps[name][seq]`. An incomplete sequence raises `ParseError`.
- On Nokia SR OS, `show router bgp summary family` now omits `admin_state`, `counters`, `oper_state`, `total_bgp_paths`, `total_path_memory`, `total_peer_groups`, `total_peers`, `total_vpn_peer_groups`, and `total_vpn_peers` when the output does not report them.
- On Nokia SR OS, `show router interface` now omits `ip_addresses` when absent from the output.
- On Nokia SR OS, `show system ntp all` now omits `associations` when absent from the output.
- On PAN-OS, `show high-availability all` now omits `local` and `peer` when absent from the output. It keeps the Group Link settings under `link_monitoring.group_link` so they no longer overwrite the parent settings.
- On PAN-OS, `show high-availability path-monitoring` now omits `paths` when absent from the output.
- On PAN-OS, `show interface management` now omits `name` when absent from the output.
- On PAN-OS, `show routing route` now omits `nexthop` and `flags` when absent from the output.
- On Palo Alto PAN-OS, `show arp all` now omits `default_timeout`, `max_entries`, `total_entries`, and `total_entries_shown` when the output does not report them.
- On Palo Alto PAN-OS, `show mac all` now omits `default_timeout`, `max_entries`, `total_entries`, and `total_entries_shown` when the output does not report them.
- PAN-OS `show routing route` now returns `result[virtual_router][prefix][index]` in printed order where `result[prefix]` used to keep only the last route. Seven-digit ages now stay in `age` without spilling into `interface`. Each row requires a virtual router heading. The parser omits empty `flags`.
- The IOS-XE `show ip http server status` parser now omits `http_server`, `http_secure_server`, and `enabled` when the device does not print them.
- The IOS-XE `show ip ospf [process-id]` parser now omits `areas`, `num_interfaces`, and `default_route.always` when the device does not print them.
- The IOS-XE `show ip ospf nsr` parser now omits `nsr_status` when the device does not print it.
- The IOS-XE `show ip ospf traffic` parser now omits `processes`, `interfaces`, `router_id`, `input_queue`, `update_queue`, and `output_queue` when the device does not print them. The schema also makes individual queue counters, interface packet totals, interface `last_clearing`, and global `received_*` and `sent_*` counters optional.
- The IOS-XE `show ipv6 ospf [process-id]` parser now omits `areas`, `num_interfaces`, and `default_route.always` when the device does not print them.
- The IOS-XE `show isis database detail` parser now omits `tag` when the device does not print it.
- The IOS-XE `show isis database` parser now omits `tag` and `levels` when the device does not print them.
- The IOS-XE `show isis neighbors detail` parser now omits `area_addresses`, `snpa`, `state_changed`, `format`, `remote_tid`, `local_tid`, `interface_name`, and `neighbor_circuit_id` when the device does not print them.
- The IOS-XE `show macsec status interface <interface>` parser now omits `ciphers_supported`, `cipher`, `access_control`, `sci`, `transmit_sa`, `receive_sa`, `next_pn`, `an`, `delay_protect_next_pn`, `delay_protect_lpn`, `delay_protect_enable`, `include_sci`, `transmitting`, and `receiving` when the device does not print them. Unrecognized boolean values no longer imply `False`. Printed association counters remain available when channel identifiers or flags are missing.
- The IOS-XE `show meraki connect` parser now omits `service_line` and `sections` when the device does not print them.
- The IOS-XE `show meraki migration` parser now omits `migration_in_progress` when the device does not print it.
- The IOS-XE `show mka sessions` parser now omits `total_mka_sessions`, `secured_sessions`, `pending_sessions`, `local_tx_sci`, `policy_name`, `inherited`, `key_server`, `port_id`, `peer_rx_sci`, `macsec_peers`, `status`, and `ckn` when the device does not print them.
- The IOS-XE `show mka statistics` parser now omits `mka_session_totals`, `ca_statistics`, `sa_statistics`, `mkpdu_statistics`, `mkpdus_validated_and_received`, `mkpdus_transmitted`, `mkpdus_validated_and_received_breakdown`, `mkpdus_transmitted_breakdown`, `distributed_sak`, `distributed_cak`, `mka_error_counter_totals`, `session_failures`, `sak_failures`, `ca_failures`, `macsec_failures`, and `mkpdu_failures` when the device does not print them. Individual session, CA, SA and failure counters are also optional in partial sections.
- Update direct parser imports to use the paths below. CLI commands and parsed output are unchanged.

  - FTD `show bgp neighbors <ip> advertised-routes` — `muninn.parsers.cisco_ftd.show_bgp_neighbors_advertised-routes` -> `muninn.parsers.cisco_ftd.show_bgp_neighbors_advertised_routes`
  - IOS and IOS-XE `show class-map` — `muninn.parsers.ios.show_class-map` -> `muninn.parsers.ios.show_class_map`
  - IOS and IOS-XE `show ip bgp neighbors advertised-routes` — `muninn.parsers.ios.show_ip_bgp_neighbors_advertised-routes` -> `muninn.parsers.ios.show_ip_bgp_neighbors_advertised_routes`
  - IOS and IOS-XE `show ipv6 access-lists` — `muninn.parsers.ios.show_ipv6_access-lists` -> `muninn.parsers.ios.show_ipv6_access_lists`
  - IOS `show policy-map` — `muninn.parsers.ios.show_policy-map` -> `muninn.parsers.ios.show_policy_map`
  - IOS `show spanning-tree root` — `muninn.parsers.ios.show_spanning-tree_root` -> `muninn.parsers.ios.show_spanning_tree_root`
  - IOS-XE `show access-lists` and `show ip access-lists` — `muninn.parsers.iosxe.show_access-lists` -> `muninn.parsers.iosxe.show_access_lists`
  - IOS and IOS-XE `show call-home` — `muninn.parsers.iosxe.show_call-home` -> `muninn.parsers.iosxe.show_call_home`
  - IOS-XE `show ip ospf database database-summary` — `muninn.parsers.iosxe.show_ip_ospf_database_database-summary` -> `muninn.parsers.iosxe.show_ip_ospf_database_database_summary`
  - IOS-XE `show isis flex-algo` — `muninn.parsers.iosxe.show_isis_flex-algo` -> `muninn.parsers.iosxe.show_isis_flex_algo`
  - IOS-XE `show platform packet-trace all` — `muninn.parsers.iosxe.show_platform_packet-trace_all` -> `muninn.parsers.iosxe.show_platform_packet_trace_all`
  - IOS-XE `show platform packet-trace statistics` — `muninn.parsers.iosxe.show_platform_packet-trace_statistics` -> `muninn.parsers.iosxe.show_platform_packet_trace_statistics`
  - IOS-XE `show platform packet-trace summary` — `muninn.parsers.iosxe.show_platform_packet-trace_summary` -> `muninn.parsers.iosxe.show_platform_packet_trace_summary`
  - IOS-XE `show policy-map` — `muninn.parsers.iosxe.show_policy-map` -> `muninn.parsers.iosxe.show_policy_map`
  - IOS and IOS-XE `show policy-map control-plane` — `muninn.parsers.iosxe.show_policy-map_control-plane` -> `muninn.parsers.iosxe.show_policy_map_control_plane`
  - IOS and IOS-XE `show policy-map interface` — `muninn.parsers.iosxe.show_policy-map_interface` -> `muninn.parsers.iosxe.show_policy_map_interface`
  - IOS-XE `show policy-map multipoint` — `muninn.parsers.iosxe.show_policy-map_multipoint` -> `muninn.parsers.iosxe.show_policy_map_multipoint`
  - NX-OS `show bgp all dampening flap-statistics` — `muninn.parsers.nxos.show_bgp_all_dampening_flap-statistics` -> `muninn.parsers.nxos.show_bgp_all_dampening_flap_statistics`
  - NX-OS `show bgp all nexthop-database` — `muninn.parsers.nxos.show_bgp_all_nexthop-database` -> `muninn.parsers.nxos.show_bgp_all_nexthop_database`
  - NX-OS `show interface snmp-ifindex` — `muninn.parsers.nxos.show_interface_snmp-ifindex` -> `muninn.parsers.nxos.show_interface_snmp_ifindex`
  - NX-OS `show spanning-tree root` — `muninn.parsers.nxos.show_spanning-tree_root` -> `muninn.parsers.nxos.show_spanning_tree_root`
  - IOS `show crypto key mypubkey rsa` — `muninn.parsers.ios.show_crypto_key_mypubkey_rsa` -> `muninn.parsers.iosxe.show_crypto_key_mypubkey_rsa`
- `Muninn` loads the `parser_paths` set by `MUNINN_PARSER_PATHS` or `set_parser_paths()` on its first parse, without a call to `load_local_parsers()`, and direct parser calls such as `ShowClockParser.parse()` use those local parsers with the same execution mode and fallback. Direct calls read the configuration once per process. Paths set only in `pyproject.toml` still need `load_local_parsers()`.

### Internal

- Added IOL coverage of `show hosts summary` on IOS-XE 17.18.2.
- Added IOL coverage of `show ntp associations` on IOS-XE 17.18.2.
- Added a capture-based regression test for IOS-XR `show isis statistics` when MgmtEth appears first in the interface list.
- Added a test that every parser fixture matches the parser's declared schema, and corrected the schemas of `show processes memory`, `show version` and `show standby internal`.
- Covered the repeated AVC denial count printed by IOS-XE on the Catalyst 9000v.
- Document why Arista EOS `show ip bgp summary` and `show ipv6 bgp summary` use `vrfs["default"]` when EOS omits the default VRF heading.
- Documented the conventions that parser results follow, with the reasoning behind each.
- Documented the three ways to get a parser result, with a benchmark script to compare them.
- Documented why each list of dictionaries in parser fixtures outside IOS and IOS-XE has no unique key.
- Every dictionary key in every parser schema now has a description, and tests fail for a new key without one.
- On IOS-XR, `show mpls ldp igp sync` narrows `[vrf][interface].peers[peer][field]` -> `[vrf][interface].peers[peer]["flags"]` (optional string). Parsed output is unchanged.
- On IOS-XR, `show ospf vrf all interface brief` uses the required process ID from the heading (`processes.default` fallback -> `processes[process_id]`). Valid output is unchanged.
- Replace eleven generated or edited IOS, IOS-XE, IOS-XR and NX-OS fixtures with byte-for-byte Genie and ntc-templates captures. Record upstream sources for five existing Genie fixtures.
- Replaced the community and route-target values in the IOS-XR `show rpl route-policy` test fixture with made-up values.
- Tests now fail when a parser returns a made-up value for a line the device did not print.
- The check for IOS-XR replies with nothing to report no longer slows down on output with a lot of blank space.
- Use TypedDicts for access-list matches on IOS, IOS-XE and Arista EOS, service object-group matches on IOS and IP source bindings on IOS-XE.


## 0.15.0 - 2026-12-14

### Added Parsers

- Added IOS-XE parsers for `show bgp ipv6 unicast`, `show bgp ipv6 unicast summary`, `show bgp ipv6 unicast neighbors`, `show ipv6 route bgp` and `show ipv6 route ospf`.
- Added IOS-XE parsers for `show ipv6 ospf`, `show ipv6 ospf interface`, `show ipv6 ospf neighbor`, `show ipv6 ospf neighbor detail` and `show ipv6 ospf database`.

### Updated Parsers

- IOS-XE `show ip ospf` now returns redistribution, default route, maximum metric and area range settings, and whether each area is active.

### Fixed Parsers

- IOS and IOS-XE `show ip ospf interface` no longer reports `Hello suppressed` as a neighbor's role. It is now the `hello_suppressed` flag.
- IOS-XE `show bgp all` now returns IPv6 networks the router originates (next hop `::`), and paths whose next hop is IPv4-mapped or long enough to wrap the line. They were dropped.
- IOS-XE `show bgp all` now returns an empty result when BGP is not configured, instead of an error.
- IOS-XE `show ip bgp neighbors` no longer drops a neighbor whose `local-as` has options such as `no-prepend replace-as`, or adds its details to the previous neighbor.
- IOS-XE `show ip bgp neighbors` no longer returns empty `last_read` and `last_write` values for neighbors that have no session.
- IOS-XE `show ip ospf` no longer drops areas marked `(Inactive)`, or reports the redistribution warning threshold as the LSA limit's threshold.


## 0.14.1 - 2026-12-13

### Fixed Parsers

- `show call-home` on IOS and IOS-XE now returns configured mail servers in `mail_servers` and snapshot commands in `snapshot_commands`. They were missing from the result.
- `show cdp` on IOS and IOS-XE now reports CDP as off for `% CDP is not enabled`, which previously raised a parse error, and returns version 1 when CDPv2 advertisements are off.
- `show isis database detail` on IOS-XE now returns inter-area and external prefixes, with the kind in `route_type`. They were missing from the result.
- `show spanning-tree` on IOS and IOS-XE now returns ports blocked by root guard and similar checks (`BKN*100`). They were missing from the interface table.


## 0.14.0 - 2026-12-13

### Updated Parsers

- IOS and IOS-XE BGP summary commands now return each neighbor's session `state`, with `Established` when the device prints a prefix count instead. `state_pfxrcd` is unchanged.
- `show spanning-tree summary` on IOS and IOS-XE now parses MST mode, with port counts under `mst_instances` and `summary.total_msts` in place of `summary.total_vlans`. VLAN ranges in `root_bridge_for` are expanded.

### Fixed Parsers

- `show cdp neighbors` and `show lldp neighbors` on IOS and IOS-XE now return no neighbors when the protocol is off or the device has none. They previously raised a parse error.
- `show interfaces` on IOS and IOS-XE now keeps the tunnel TTL, fast tunneling, key and sequencing settings when a tunnel has a key, sequencing is on or fast tunneling is off.
- `show vtp status` on IOS and IOS-XE now returns the VLAN feature's mode with VTP version 3, not the last feature's, and parses transparent and off modes, which have no `configuration_revision`.


## 0.13.0 - 2026-12-13

### Added Parsers

- Added `show standby` support on IOS-XE and recognized default HSRP priorities on IOS and IOS-XE.

### Fixed Parsers

- IOS-XE `show ip protocols` now returns the EIGRP router ID, distances and automatic summarization, the sources OSPF redistributes, and every source BGP redistributes instead of only the first.
- IOS-XE `show isis neighbors detail` now returns each area address of a neighbor in several areas as its own item, instead of one joined string.


## 0.12.1 - 2026-12-13

### Fixed Parsers

- IOS-XE `show ip sla statistics` now returns no operations, instead of raising `ParseError`, when the device has none configured.
- IOS-XE `show isis neighbors detail`, `show isis topology` and `show isis node summary` now parse an IS-IS process that has no tag, under the tag `null`.


## 0.12.0 - 2026-12-13

### Fixed Parsers

- On IOS and IOS-XE, `show lldp neighbors` and `show cdp neighbors` no longer drop neighbors on some port types, `Fi` ports are named `FiveGigabitEthernet` in every parser, and `show macsec summary` no longer leaves a trailing space in interface names.

### Breaking Changes

- `muninn.utils.canonical_interface_name` now requires the `os` keyword.


## 0.11.2 - 2026-12-13

### Fixed Parsers

- Fixed IOS and IOS-XE `show interface status` dropping Ethernet and other numbered ports with unrecognized prefixes.
- Fixed IOS-XE `show spanning-tree detail` omitting plain PortFast mode and per-port loop guard.


## 0.11.1 - 2026-12-13

### Fixed Parsers

- `show ip ospf neighbor` on IOS and IOS-XE no longer drops neighbors in `2WAY/DROTHER`, or neighbors on demand circuits, whose dead time is `-`. `dead_time` is now optional and is left out for those.
- `show ip ospf` on IOS-XE now sets `is_abr` and `is_asbr` for a router that is both an area border and an autonomous system boundary router. Previously neither was set.

### Internal

- Dropped xenon in favour of Ruff's built-in cyclomatic complexity checks (C90/mccabe, max-complexity 10). ([#1519](https://github.com/ChartinoLabs/Muninn/pull/1519))


## 0.11.0 - 2026-11-22

### Added Parsers

- Added parser support for `show bgp vrf <vrf> all summary` on Cisco IOS-XE. ([#1506](https://github.com/ChartinoLabs/Muninn/pull/1506))


## 0.10.1 - 2026-11-22

### Fixed Parsers

- Parse the IOS-XR 7.x `show install inactive` output for an empty software repository ("No inactive package(s) in software repository") as zero inactive packages instead of failing. ([#1504](https://github.com/ChartinoLabs/Muninn/pull/1504))


## 0.10.0 - 2026-11-22

### Fixed Parsers

- Parse the IOS-XR 7.x layout of `show install inactive` on Cisco IOS-XR, which lists inactive packages under an "N inactive package(s) found:" header instead of per SDR. ([#1499](https://github.com/ChartinoLabs/Muninn/pull/1499))
- Read route targets from Cisco IOS-XR `show vrf all` output that prints the AFI and SAFI on the same line; previously every VRF came back with no address families. ([#1500](https://github.com/ChartinoLabs/Muninn/pull/1500))

### Core Fixes

- The minimum supported netutils is now 1.17.3. With netutils 1.17.2, 17 parser tests failed on interface name canonicalization (for example `TenGigE0/0/0/20`).
- `ParserTag` and `ExecutionMode` are now `enum.StrEnum` subclasses, so `str()` and f-strings give the member's value (for example `"BGP"`) instead of the qualified name (`"ParserTag.BGP"`). Equality with plain strings is unchanged. This also fixes the parser library in the docs, which listed tags as `ParserTag.BGP`.

### Breaking Changes

- Muninn now requires Python 3.11 or later. Python 3.10 is no longer supported, and `typing_extensions` is no longer a direct dependency.

### Internal

- Updated the development and docs dependencies (ruff 0.17.6, ty 0.0.107, pre-commit 4.7.0, mkdocs-material 9.8.2), the locked runtime dependencies (pydantic-settings 2.16.3, pydantic 2.14.4), and the GitHub Actions (setup-uv v10.4.0, setup-python v7). Fixed the diagnostics ty 0.0.107 reports: removed 112 redundant casts, typed the VRRP field dispatch tables with `Callable`, and updated the renamed rule codes in ignore comments.


## 0.9.0 - 2026-11-18

### Updated Parsers

- Extended NX-OS parsers for ACI switch output: `show interface brief` parses the tunnel section, `show interface status` returns the tunnel table under `tunnels`, `show ip interface brief` returns `prefix_length` when the address has one, and `show vpc` returns `type_2_consistency_status` and reads ACI's `Operational Layer3 Peer` label. ([#1497](https://github.com/ChartinoLabs/Muninn/pull/1497))

### Fixed Parsers

- Fixed NX-OS parsers dropping rows from ACI switch output: `show interface status` now accepts the `sfpabsent`, `out-of-ser` and `parentdown` statuses, `show ip interface brief` now reads `unassigned` and prefixed addresses (such as `192.0.2.30/27`) and the `Address` column header, and `show environment` now reads `12.0 Volts`, `N/A W` power supplies, `N/A` module allocations and the `Fan Speed:` line. ([#1497](https://github.com/ChartinoLabs/Muninn/pull/1497))

### Core Features

- Added Cisco ACI (`cisco_aci`, aliases `aci`, `aci-nxos` and `aci_nxos`) as its own OS for ACI leaf and spine switches; interface names canonicalize as on NX-OS. A parser can now register for several OSes by stacking `@register`; `cls.os` and `cls.command` keep the primary registration (the decorator closest to the class). The NX-OS parsers for `show version`, `show vlan`, `show vpc`, `show environment`, `show interface brief`, `show interface status`, `show ip interface brief`, `show ip route`, `show lldp neighbors`, `show lldp neighbors detail`, `show module` and `show vrf detail` are registered for ACI too. Other NX-OS parsers do not resolve for ACI. ([#1497](https://github.com/ChartinoLabs/Muninn/pull/1497))

### Breaking Changes

- `show vpc` on NX-OS no longer returns `domain_id: 0` when no vPC domain is configured, or empty `delay_restore_status` and `delay_restore_svi_status` values when the device does not print those lines; the keys are now omitted instead. ([#1497](https://github.com/ChartinoLabs/Muninn/pull/1497))


## 0.8.0 - 2026-10-25

### Added Parsers

- Added parser support for `show dhcp ipv4 proxy binding` and `show dhcp ipv4 proxy binding interface <interface>` on Cisco IOS-XR. ([#941](https://github.com/ChartinoLabs/Muninn/pull/941))
- Added parser support for `show ip mroute` (including `vrf <vrf>` and `vrf <vrf> <group>` forms) on Cisco IOS-XE. ([#1409](https://github.com/ChartinoLabs/Muninn/pull/1409))
- Added parser support for `show mpls forwarding-table` (including `vrf <vrf>`, `<prefix>` and `<prefix> <mask> algo <n>` variants) on Cisco IOS-XE. ([#1410](https://github.com/ChartinoLabs/Muninn/pull/1410))
- Added parser support for `show ip nat translations` (including `vrf <vrf>` and `verbose` variants) on Cisco IOS-XE. ([#1411](https://github.com/ChartinoLabs/Muninn/pull/1411))
- Added parser support for `show ip nat statistics` on Cisco IOS and IOS-XE. ([#1412](https://github.com/ChartinoLabs/Muninn/pull/1412))
- Added parser support for `show ip protocols` on Cisco IOS-XE. ([#1413](https://github.com/ChartinoLabs/Muninn/pull/1413))
- Added parser support for `show ipv6 interface` on Cisco IOS-XE. ([#1414](https://github.com/ChartinoLabs/Muninn/pull/1414))
- Added parser support for `show interfaces switchport` on Cisco IOS-XE. ([#1415](https://github.com/ChartinoLabs/Muninn/pull/1415))
- Added parser support for `show ip dhcp binding` and `show ip dhcp binding vrf <vrf>` on Cisco IOS-XE (re-using the Cisco IOS parser), and extended the parser to capture the `Interface` column, the VRF pool name, wrapped client IDs and header-only (no bindings) output. ([#1417](https://github.com/ChartinoLabs/Muninn/pull/1417))
- Added parser support for `show policy-map` and `show policy-map <policy-name>` on Cisco IOS-XE. ([#1418](https://github.com/ChartinoLabs/Muninn/pull/1418))
- Added parser support for `show mpls ldp neighbor` and `show mpls ldp neighbor vrf <vrf>` on Cisco IOS-XE. ([#1419](https://github.com/ChartinoLabs/Muninn/pull/1419))
- Added parser support for `show mpls ldp neighbor detail` and `show mpls ldp neighbor vrf <vrf> detail` on Cisco IOS-XE, and targeted-hello discovery sources to `show mpls ldp neighbor`. ([#1420](https://github.com/ChartinoLabs/Muninn/pull/1420))
- Added parser support for `show route ipv4` (plus `show route vrf <vrf> ipv4`, `show route vrf all ipv4` and `show route [vrf <vrf>] ipv4 <prefix> [detail]`) on Cisco IOS-XR. ([#1421](https://github.com/ChartinoLabs/Muninn/pull/1421))
- Added parser support for `show route ipv6` (plus `show route vrf <vrf> ipv6`, `show route ipv6 local-srv6` and `show route [vrf <vrf>] ipv6 <prefix> [detail]`) on Cisco IOS-XR. ([#1422](https://github.com/ChartinoLabs/Muninn/pull/1422))
- Added parser support for `show l2vpn xconnect` on Cisco IOS-XR. ([#1423](https://github.com/ChartinoLabs/Muninn/pull/1423))
- Added parser support for `show l2vpn xconnect detail` on Cisco IOS-XR. ([#1424](https://github.com/ChartinoLabs/Muninn/pull/1424))
- Added parser support for `show l2vpn bridge-domain detail` on Cisco IOS-XR. ([#1425](https://github.com/ChartinoLabs/Muninn/pull/1425))
- Added parser support for `show ospf interface` and `show ospf <process-id> interface <interface>` on Cisco IOS-XR. ([#1426](https://github.com/ChartinoLabs/Muninn/pull/1426))
- Added parser support for `show bundle` and `show bundle bundle-ether <n>` on Cisco IOS-XR. ([#1427](https://github.com/ChartinoLabs/Muninn/pull/1427))
- Added parser support for `show hsrp detail` on Cisco IOS-XR. ([#1428](https://github.com/ChartinoLabs/Muninn/pull/1428))
- Added parser support for `show mpls ldp neighbor detail` and `show mpls ldp neighbor <interface> detail` on Cisco IOS-XR. ([#1429](https://github.com/ChartinoLabs/Muninn/pull/1429))
- Added parser support for `show ntp associations` on Cisco IOS-XR. ([#1430](https://github.com/ChartinoLabs/Muninn/pull/1430))
- Added parser support for `show ntp status` on Cisco IOS-XR. ([#1431](https://github.com/ChartinoLabs/Muninn/pull/1431))

### Updated Parsers

- Registered `show lldp neighbors detail` on Cisco IOS-XE against the existing Cisco IOS parser, which now also captures auto-negotiation support/state, physical media capabilities, MAU type and VLAN ID. ([#1416](https://github.com/ChartinoLabs/Muninn/pull/1416))
- Registered interface-scoped `show interfaces <interface>` and `show ip interface <interface>` on Cisco IOS-XE, and extended `show ip interface` to capture multi-line `Helper addresses are` lists, wrapped `Multicast reserved groups joined` lists, and the `Output features` line. ([#1432](https://github.com/ChartinoLabs/Muninn/pull/1432))
- Registered `show bfd session` on Cisco IOS-XR against the existing `show bfd sessions` parser. `show interfaces` now tolerates indented interface header lines, and `show bfd sessions` now parses rows whose timer columns are `n/a` or a bare detect time and whose state spans multiple words. ([#1433](https://github.com/ChartinoLabs/Muninn/pull/1433))
- The Cisco IOS / IOS-XE `show lldp neighbors detail` parser now parses the LLDP-MED block into an optional `med` key: capabilities, device type, inventory, network policies and power requirements. ([#1462](https://github.com/ChartinoLabs/Muninn/pull/1462))

### Fixed Parsers

- Fixed IOS-XR interface name canonicalization to expand the `BE`, `BV`, and `PE` abbreviations. IOS-XR parsers such as `show interface brief`, `show interfaces description`, `show ospf vrf all interface brief`, and `show l2vpn xconnect` now emit `Bundle-Ether`, `BVI`, and `PW-Ether` interface names instead of `BE`, `BV`, and `PE`. ([#1463](https://github.com/ChartinoLabs/Muninn/pull/1463))

### Core Fixes

- `ParseError` raised when every parser candidate fails now lists each attempted candidate (source and parser class, in order) along with why it failed, instead of a generic "no parser candidates produced a valid result" message. ([#1395](https://github.com/ChartinoLabs/Muninn/pull/1395))
- Built-in parsers are now registered once per process and shared read-only by every `Muninn` runtime instead of being copied into each one, so creating many runtimes (for example one per test job) no longer costs about 0.4 MB and 70 ms each. Concurrent first calls to `load_builtin_parsers()` are serialized by a lock, and parsers registered on one runtime still never reach another. ([#1479](https://github.com/ChartinoLabs/Muninn/pull/1479))

### Internal

- Bump ty from 0.0.75 to 0.0.82; fix new redundant-condition diagnostics by removing always-true TypedDict checks and returning None instead of casting empty dicts to TypedDicts.
- Normalise trailing whitespace, final newlines, and JSON indentation in existing parser test fixtures so the repository passes all pre-commit hooks.
- Run the repository pre-commit hooks (whitespace, end-of-file, JSON formatting, and related checks) in CI.


## 0.7.0 - 2026-08-18

### Core Features

- Lowered minimum Python version from 3.11 to 3.10. ([#1391](https://github.com/ChartinoLabs/Muninn/pull/1391))


## 0.6.0 - 2026-08-14

### Added Parsers

- Added parser support for `show arp` on Cisco FTD.
- Added parser support for `show asp drop` on Cisco FTD.
- Added parser support for `show bgp all evpn summary` on Cisco IOS-XR.
- Added parser support for `show bgp l2vpn evpn neighbors` on Cisco IOS-XR.
- Added parser support for `show bgp l2vpn evpn` on Cisco IOS-XR.
- Added parser support for `show bgp neighbors <ip> advertised-routes` on Cisco FTD.
- Added parser support for `show bgp neighbors <ip> routes` on Cisco FTD.
- Added parser support for `show bgp neighbors` on Cisco FTD.
- Added parser support for `show bgp summary` on Cisco FTD.
- Added parser support for `show bgp vpnv4 unicast summary` on Cisco IOS-XR.
- Added parser support for `show bgp vrf summary` on Cisco IOS-XR.
- Added parser support for `show bgp vrf` on Cisco IOS-XR.
- Added parser support for `show configuration rollback changes last` on Cisco IOS-XR.
- Added parser support for `show conn count` on Cisco FTD.
- Added parser support for `show controllers <interface> stats` on Cisco IOS-XR.
- Added parser support for `show cpu core` on Cisco FTD.
- Added parser support for `show cpu usage` on Cisco FTD.
- Added parser support for `show disk` on Cisco FTD.
- Added parser support for `show evpn evi detail` on Cisco IOS-XR.
- Added parser support for `show evpn evi mac` on Cisco IOS-XR.
- Added parser support for `show evpn evi` on Cisco IOS-XR.
- Added parser support for `show failover state` on Cisco FTD.
- Added parser support for `show failover` on Cisco FTD.
- Added parser support for `show install inactive` on Cisco IOS-XR.
- Added parser support for `show install request` on Cisco IOS-XR.
- Added parser support for `show interface detail` on Cisco FTD.
- Added parser support for `show interface ip brief` on Cisco FTD.
- Added parser support for `show ip` on Cisco FTD.
- Added parser support for `show isis adjacency` on Cisco IOS-XR.
- Added parser support for `show isis database detail` on Cisco IOS-XE.
- Added parser support for `show isis database detail` on Cisco IOS-XR.
- Added parser support for `show isis database summary` on Cisco IOS-XR.
- Added parser support for `show isis database` on Cisco IOS-XE.
- Added parser support for `show isis flex-algo` on Cisco IOS-XE.
- Added parser support for `show isis hostname` on Cisco IOS-XE.
- Added parser support for `show isis hostname` on Cisco IOS-XR.
- Added parser support for `show isis interface brief` on Cisco IOS-XR.
- Added parser support for `show isis interface` on Cisco IOS-XR.
- Added parser support for `show isis neighbors detail` on Cisco IOS-XE.
- Added parser support for `show isis neighbors detail` on Cisco IOS-XR.
- Added parser support for `show isis neighbors` on Cisco IOS-XE (cross-registered from IOS).
- Added parser support for `show isis node summary` on Cisco IOS-XE.
- Added parser support for `show isis segment-routing label table` on Cisco IOS-XR.
- Added parser support for `show isis statistics` on Cisco IOS-XR.
- Added parser support for `show isis topology` on Cisco IOS-XE.
- Added parser support for `show isis topology` on Cisco IOS-XR.
- Added parser support for `show isis` on Cisco IOS-XR.
- Added parser support for `show l2vpn api statistics` on Cisco IOS-XR.
- Added parser support for `show l2vpn bridge-domain brief location` on Cisco IOS-XR.
- Added parser support for `show l2vpn capability` on Cisco IOS-XR.
- Added parser support for `show l2vpn forwarding capability location` on Cisco IOS-XR.
- Added parser support for `show l2vpn forwarding message counters private location` on Cisco IOS-XR.
- Added parser support for `show l2vpn forwarding resource detail location` on Cisco IOS-XR.
- Added parser support for `show l2vpn forwarding summary private location` on Cisco IOS-XR.
- Added parser support for `show l2vpn xconnect summary location` on Cisco IOS-XR.
- Added parser support for `show macsec mka session` on Cisco IOS-XR.
- Added parser support for `show macsec mka statistics interface` on Cisco IOS-XR.
- Added parser support for `show macsec mka statistics location` on Cisco IOS-XR.
- Added parser support for `show macsec mka summary` on Cisco IOS-XR.
- Added parser support for `show macsec policy` on Cisco IOS-XR.
- Added parser support for `show macsec statistics interface` on Cisco IOS-XE.
- Added parser support for `show macsec status interface` on Cisco IOS-XE.
- Added parser support for `show memory` on Cisco FTD.
- Added parser support for `show mpls forwarding interface detail` on Cisco IOS-XR.
- Added parser support for `show mpls forwarding interface` on Cisco IOS-XR.
- Added parser support for `show mpls interfaces` on Cisco IOS-XR.
- Added parser support for `show route bgp` on Cisco FTD.
- Added parser support for `show route ipv4 isis` on Cisco IOS-XR.
- Added parser support for `show route summary` on Cisco FTD.
- Added parser support for `show route` on Cisco FTD.
- Added parser support for `show sdr` on Cisco IOS-XR.
- Added parser support for `show version` on Cisco FTD.
- Added parser support for `show vrf all` on Cisco IOS-XR.
- Added parser support for `show xlate count` on Cisco FTD.

### Updated Parsers

- Added `show bgp summary wide terminal` parser for Cisco IOS-XR.
- Added `show interface brief` (singular) as an alias for the existing `show interfaces brief` parser on Cisco IOS-XR.

### Core Features

- Added Cisco FTD (Firewall Threat Defense) as a supported platform.

### Internal

- Switched PyPI publishing to OIDC trusted publishing (no API token required). ([#1285](https://github.com/ChartinoLabs/Muninn/pull/1285))
- Bump netutils from 1.17.2 to 1.17.3; update test fixtures for TenGigE canonicalization to TenGigabitEthernet.
- Bump ruff from 0.15.20 to 0.16.0 and reformat markdown code blocks to match new formatter rules.
- Bump ty from 0.0.50 to 0.0.63; remove unused ty suppression comment made redundant by improved type inference.
- Pin netutils to >=1.17.2,<1.17.3 to fix lowest-deps CI failures caused by interface canonicalization changes in both older and newer versions.
- Resolve all CI failures on main: fix ruff formatting, bandit assert suppressions, ty type errors, xenon complexity violations, and list-of-dicts test exemption.
- Small change to parser discovery code to improve loading performance and reduce memory footprint


## 0.5.0 - 2026-06-17

### Added Parsers

- Added parser support for `show license eventlog` on Cisco IOS-XE. ([#1162](https://github.com/ChartinoLabs/Muninn/pull/1162))
- Added parser support for `show ip ospf events` on Cisco IOS-XE. ([#1163](https://github.com/ChartinoLabs/Muninn/pull/1163))
- Added parser support for `show redundancy history reverse` on Cisco IOS-XE. ([#1164](https://github.com/ChartinoLabs/Muninn/pull/1164))
- Added parser support for `show ip ospf traffic` on Cisco IOS-XE. ([#1165](https://github.com/ChartinoLabs/Muninn/pull/1165))
- Added parser support for `show interfaces stats` on Cisco IOS-XE. ([#1166](https://github.com/ChartinoLabs/Muninn/pull/1166))
- Added parser support for `show crypto pki certificate verbose` on Cisco IOS-XE. ([#1168](https://github.com/ChartinoLabs/Muninn/pull/1168))
- Added parser support for `show crypto pki certificate pem` on Cisco IOS-XE. ([#1170](https://github.com/ChartinoLabs/Muninn/pull/1170))
- Added parser support for `show interfaces summary` on Cisco IOS-XE. ([#1172](https://github.com/ChartinoLabs/Muninn/pull/1172))
- Added parser support for `show ip ospf database database-summary detail` on Cisco IOS-XE. ([#1173](https://github.com/ChartinoLabs/Muninn/pull/1173))
- Added parser support for `show crypto key mypubkey all` on Cisco IOS-XE. ([#1174](https://github.com/ChartinoLabs/Muninn/pull/1174))
- Added parser support for `show crypto pki trustpoint status` on Cisco IOS-XE. ([#1175](https://github.com/ChartinoLabs/Muninn/pull/1175))
- Added parser support for `show ip ospf database database-summary` on Cisco IOS-XE. ([#1176](https://github.com/ChartinoLabs/Muninn/pull/1176))
- Added parser support for `show power inline police` on Cisco IOS-XE. ([#1177](https://github.com/ChartinoLabs/Muninn/pull/1177))
- Added parser support for `show ip ospf <process-id>` on Cisco IOS-XE. ([#1178](https://github.com/ChartinoLabs/Muninn/pull/1178))
- Added parser support for `show crypto pki trustpoint` on Cisco IOS-XE. ([#1179](https://github.com/ChartinoLabs/Muninn/pull/1179))
- Added parser support for `show crypto pki trustpoints` on Cisco IOS-XE. ([#1180](https://github.com/ChartinoLabs/Muninn/pull/1180))
- Added parser support for `show processes cpu history` on Cisco IOS-XE. ([#1181](https://github.com/ChartinoLabs/Muninn/pull/1181))
- Added parser support for `show ip ospf topology-info` on Cisco IOS-XE. ([#1182](https://github.com/ChartinoLabs/Muninn/pull/1182))
- Added parser support for `show crypto eli all` on Cisco IOS-XE. ([#1183](https://github.com/ChartinoLabs/Muninn/pull/1183))
- Added parser support for `show access-lists` on Cisco IOS-XE. ([#1184](https://github.com/ChartinoLabs/Muninn/pull/1184))
- Added parser support for `show crypto ikev2 stats` on Cisco IOS-XE. ([#1185](https://github.com/ChartinoLabs/Muninn/pull/1185))
- Added parser support for `show ip ospf nsf` on Cisco IOS-XE. ([#1186](https://github.com/ChartinoLabs/Muninn/pull/1186))
- Added parser support for `show ip route ospf` on Cisco IOS-XE. ([#1187](https://github.com/ChartinoLabs/Muninn/pull/1187))
- Added parser support for `show ip ospf request-list` on Cisco IOS-XE. ([#1188](https://github.com/ChartinoLabs/Muninn/pull/1188))
- Added parser support for `show etherchannel auto` on Cisco IOS-XE. ([#1189](https://github.com/ChartinoLabs/Muninn/pull/1189))
- Added parser support for `show ip ospf nsr` on Cisco IOS-XE. ([#1190](https://github.com/ChartinoLabs/Muninn/pull/1190))
- Added parser support for `show redundancy state` on Cisco IOS-XE. ([#1191](https://github.com/ChartinoLabs/Muninn/pull/1191))
- Added parser support for `show crypto pki counters` on Cisco IOS-XE. ([#1192](https://github.com/ChartinoLabs/Muninn/pull/1192))
- Added parser support for `show ip ospf flood-list` on Cisco IOS-XE. ([#1193](https://github.com/ChartinoLabs/Muninn/pull/1193))
- Added parser support for `show ip ospf max-metric` on Cisco IOS-XE. ([#1194](https://github.com/ChartinoLabs/Muninn/pull/1194))
- Added parser support for `show crypto pki certificate storage` on Cisco IOS-XE. ([#1195](https://github.com/ChartinoLabs/Muninn/pull/1195))
- Added parser support for `show dot1x statistics` on Cisco IOS-XE. ([#1196](https://github.com/ChartinoLabs/Muninn/pull/1196))
- Added parser support for `show ip ospf retransmission-list` on Cisco IOS-XE. ([#1197](https://github.com/ChartinoLabs/Muninn/pull/1197))
- Added parser support for `show ip bgp labels` on Cisco IOS-XE. ([#1198](https://github.com/ChartinoLabs/Muninn/pull/1198))
- Added parser support for `show crypto pki timers detail` on Cisco IOS-XE. ([#1199](https://github.com/ChartinoLabs/Muninn/pull/1199))
- Added parser support for `show etherchannel load-balance` on Cisco IOS-XE. ([#1200](https://github.com/ChartinoLabs/Muninn/pull/1200))
- Added parser support for `show ip ospf fast-reroute` on Cisco IOS-XE. ([#1201](https://github.com/ChartinoLabs/Muninn/pull/1201))
- Added parser support for `show ip ospf ls-distribution` on Cisco IOS-XE. ([#1202](https://github.com/ChartinoLabs/Muninn/pull/1202))
- Added parser support for `show ip ospf summary-address` on Cisco IOS-XE. ([#1203](https://github.com/ChartinoLabs/Muninn/pull/1203))
- Added parser support for `show interfaces summary vlan` on Cisco IOS-XE. ([#1204](https://github.com/ChartinoLabs/Muninn/pull/1204))
- Added parser support for `show ip ospf database asbr-summary` on Cisco IOS-XE. ([#1205](https://github.com/ChartinoLabs/Muninn/pull/1205))
- Added parser support for `show ip ospf database dist-ls-pending` on Cisco IOS-XE. ([#1206](https://github.com/ChartinoLabs/Muninn/pull/1206))
- Added parser support for `show ip ospf database external` on Cisco IOS-XE. ([#1207](https://github.com/ChartinoLabs/Muninn/pull/1207))
- Added parser support for `show ip ospf database nssa-external` on Cisco IOS-XE. ([#1208](https://github.com/ChartinoLabs/Muninn/pull/1208))
- Added parser support for `show ip ospf database opaque-area` on Cisco IOS-XE. ([#1209](https://github.com/ChartinoLabs/Muninn/pull/1209))
- Added parser support for `show ip ospf database opaque-as` on Cisco IOS-XE. ([#1210](https://github.com/ChartinoLabs/Muninn/pull/1210))
- Added parser support for `show ip ospf database opaque-link` on Cisco IOS-XE. ([#1211](https://github.com/ChartinoLabs/Muninn/pull/1211))
- Added parser support for `show ip ospf database summary` on Cisco IOS-XE. ([#1212](https://github.com/ChartinoLabs/Muninn/pull/1212))
- Added parser support for `show vlan mtu` on Cisco IOS-XE. ([#1213](https://github.com/ChartinoLabs/Muninn/pull/1213))
- Added parser support for `show vlan summary` on Cisco IOS-XE. ([#1214](https://github.com/ChartinoLabs/Muninn/pull/1214))

### Internal

- Bumped ty from 0.0.37 to 0.0.49 and resolved stricter TypedDict key checking errors. ([#1159](https://github.com/ChartinoLabs/Muninn/pull/1159))


## 0.4.0 - 2026-06-17

### Added Parsers

- Added parser support for `show boot system` on Cisco IOS-XE. ([#985](https://github.com/ChartinoLabs/Muninn/pull/985))
- Added parser support for `show cdp interface` on Cisco IOS-XE. ([#986](https://github.com/ChartinoLabs/Muninn/pull/986))
- Added parser support for `show crypto ipsec profile` on Cisco IOS-XE. ([#987](https://github.com/ChartinoLabs/Muninn/pull/987))
- Added parser support for `show crypto ipsec sa count` on Cisco IOS-XE. ([#988](https://github.com/ChartinoLabs/Muninn/pull/988))
- Added parser support for `show crypto isakmp key` on Cisco IOS-XE. ([#989](https://github.com/ChartinoLabs/Muninn/pull/989))
- Added parser support for `show crypto isakmp policy` on Cisco IOS-XE. ([#990](https://github.com/ChartinoLabs/Muninn/pull/990))
- Added parser support for `show crypto isakmp sa` on Cisco IOS-XE. ([#991](https://github.com/ChartinoLabs/Muninn/pull/991))
- Added parser support for `show crypto isakmp sa count` on Cisco IOS-XE. ([#992](https://github.com/ChartinoLabs/Muninn/pull/992))
- Added parser support for `show crypto key mypubkey rsa` on Cisco IOS-XE. ([#993](https://github.com/ChartinoLabs/Muninn/pull/993))
- Added parser support for `show errdisable detect` on Cisco IOS-XE. ([#994](https://github.com/ChartinoLabs/Muninn/pull/994))
- Added parser support for `show etherchannel summary` on Cisco IOS-XE. ([#995](https://github.com/ChartinoLabs/Muninn/pull/995))
- Added parser support for `show hosts summary` on Cisco IOS-XE. ([#996](https://github.com/ChartinoLabs/Muninn/pull/996))
- Added parser support for `show interfaces counters` on Cisco IOS-XE. ([#997](https://github.com/ChartinoLabs/Muninn/pull/997))
- Added parser support for `show interfaces status` on Cisco IOS-XE. ([#998](https://github.com/ChartinoLabs/Muninn/pull/998))
- Added parser support for `show ip http server status` on Cisco IOS-XE. ([#999](https://github.com/ChartinoLabs/Muninn/pull/999))
- Added parser support for `show ip route summary` on Cisco IOS-XE. ([#1000](https://github.com/ChartinoLabs/Muninn/pull/1000))
- Added parser support for `show ip route vrf * summary` on Cisco IOS-XE. ([#1001](https://github.com/ChartinoLabs/Muninn/pull/1001))
- Added parser support for `show ip sla authentication` on Cisco IOS-XE. ([#1002](https://github.com/ChartinoLabs/Muninn/pull/1002))
- Added parser support for `show ip sla responder` on Cisco IOS-XE. ([#1003](https://github.com/ChartinoLabs/Muninn/pull/1003))
- Added parser support for `show ip sla statistics` on Cisco IOS-XE. ([#1004](https://github.com/ChartinoLabs/Muninn/pull/1004))
- Added parser support for `show ip sla summary` on Cisco IOS-XE. ([#1005](https://github.com/ChartinoLabs/Muninn/pull/1005))
- Added parser support for `show ip ssh` on Cisco IOS-XE. ([#1006](https://github.com/ChartinoLabs/Muninn/pull/1006))
- Added parser support for `show license summary` on Cisco IOS-XE. ([#1007](https://github.com/ChartinoLabs/Muninn/pull/1007))
- Added parser support for `show line` on Cisco IOS-XE. ([#1008](https://github.com/ChartinoLabs/Muninn/pull/1008))
- Added parser support for `show lldp` on Cisco IOS-XE. ([#1009](https://github.com/ChartinoLabs/Muninn/pull/1009))
- Added parser support for `show lldp interface` on Cisco IOS-XE. ([#1010](https://github.com/ChartinoLabs/Muninn/pull/1010))
- Added parser support for `show mac address-table count` on Cisco IOS-XE. ([#1011](https://github.com/ChartinoLabs/Muninn/pull/1011))
- Added parser support for `show macdb summary` on Cisco IOS-XE. ([#1012](https://github.com/ChartinoLabs/Muninn/pull/1012))
- Added parser support for `show memory platform` on Cisco IOS-XE. ([#1013](https://github.com/ChartinoLabs/Muninn/pull/1013))
- Added parser support for `show mka policy` on Cisco IOS-XE. ([#1014](https://github.com/ChartinoLabs/Muninn/pull/1014))
- Added parser support for `show mka sessions` on Cisco IOS-XE. ([#1015](https://github.com/ChartinoLabs/Muninn/pull/1015))
- Added parser support for `show mka statistics` on Cisco IOS-XE. ([#1016](https://github.com/ChartinoLabs/Muninn/pull/1016))
- Added parser support for `show ntp associations` on Cisco IOS-XE. ([#1017](https://github.com/ChartinoLabs/Muninn/pull/1017))
- Added parser support for `show platform hardware qfp active datapath utilization summary` on Cisco IOS-XE. ([#1018](https://github.com/ChartinoLabs/Muninn/pull/1018))
- Added parser support for `show processes memory platform sorted` on Cisco IOS-XE. ([#1019](https://github.com/ChartinoLabs/Muninn/pull/1019))
- Added parser support for `show spanning-tree detail` on Cisco IOS-XE. ([#1020](https://github.com/ChartinoLabs/Muninn/pull/1020))
- Added parser support for `show spanning-tree summary` on Cisco IOS-XE. ([#1021](https://github.com/ChartinoLabs/Muninn/pull/1021))
- Added parser support for `show users` on Cisco IOS-XE. ([#1022](https://github.com/ChartinoLabs/Muninn/pull/1022))
- Added parser support for `show users wide` on Cisco IOS-XE. ([#1023](https://github.com/ChartinoLabs/Muninn/pull/1023))
- Added parser support for `show vlan brief` on Cisco IOS-XE. ([#1024](https://github.com/ChartinoLabs/Muninn/pull/1024))
- Added parser support for `show vlans` on Cisco IOS-XE. ([#1025](https://github.com/ChartinoLabs/Muninn/pull/1025))
- Added parser support for `show vtp counters` on Cisco IOS-XE. ([#1026](https://github.com/ChartinoLabs/Muninn/pull/1026))
- Added parser support for `show vtp status` on Cisco IOS-XE. ([#1027](https://github.com/ChartinoLabs/Muninn/pull/1027))
- Added parser support for `show controllers ethernet-controller` on Cisco IOS-XE. ([#1028](https://github.com/ChartinoLabs/Muninn/pull/1028))
- Added parser support for `show processes cpu sorted` on Cisco IOS-XE. ([#1029](https://github.com/ChartinoLabs/Muninn/pull/1029))
- Added parser support for `dir` and `dir <filesystem>` on Cisco IOS. ([#1030](https://github.com/ChartinoLabs/Muninn/pull/1030))
- Added parser support for `dir flash:` on Cisco IOS (covered by stacked `dir <filesystem>` registration). ([#1031](https://github.com/ChartinoLabs/Muninn/pull/1031))
- Added parser support for `show aaa method-lists accounting` on Cisco IOS. ([#1032](https://github.com/ChartinoLabs/Muninn/pull/1032))
- Added parser support for `show aaa method-lists authentication` on Cisco IOS. ([#1033](https://github.com/ChartinoLabs/Muninn/pull/1033))
- Added parser support for `show aaa method-lists authorization` on Cisco IOS. ([#1034](https://github.com/ChartinoLabs/Muninn/pull/1034))
- Added parser support for `show boot` on Cisco IOS. ([#1035](https://github.com/ChartinoLabs/Muninn/pull/1035))
- Added parser support for `show cdp` on Cisco IOS. ([#1036](https://github.com/ChartinoLabs/Muninn/pull/1036))
- Added parser support for `show cdp interface` on Cisco IOS. ([#1037](https://github.com/ChartinoLabs/Muninn/pull/1037))
- Added parser support for `show class-map` on Cisco IOS. ([#1038](https://github.com/ChartinoLabs/Muninn/pull/1038))
- Added parser support for `show crypto key mypubkey rsa` on Cisco IOS. ([#1039](https://github.com/ChartinoLabs/Muninn/pull/1039))
- Added parser support for `show debug condition` on Cisco IOS. ([#1040](https://github.com/ChartinoLabs/Muninn/pull/1040))
- Added parser support for `show errdisable detect` on Cisco IOS. ([#1041](https://github.com/ChartinoLabs/Muninn/pull/1041))
- Added parser support for `show errdisable flap-values` on Cisco IOS. ([#1042](https://github.com/ChartinoLabs/Muninn/pull/1042))
- Added parser support for `show errdisable recovery` on Cisco IOS. ([#1043](https://github.com/ChartinoLabs/Muninn/pull/1043))
- Added parser support for `show hosts` on Cisco IOS. ([#1044](https://github.com/ChartinoLabs/Muninn/pull/1044))
- Added parser support for `show interfaces status` on Cisco IOS. ([#1045](https://github.com/ChartinoLabs/Muninn/pull/1045))
- Added parser support for `show interfaces switchport` on Cisco IOS. ([#1046](https://github.com/ChartinoLabs/Muninn/pull/1046))
- Added parser support for `show ip default-gateway` on Cisco IOS. ([#1047](https://github.com/ChartinoLabs/Muninn/pull/1047))
- Added parser support for `show ip ssh` on Cisco IOS. ([#1048](https://github.com/ChartinoLabs/Muninn/pull/1048))
- Added parser support for `show line` on Cisco IOS. ([#1049](https://github.com/ChartinoLabs/Muninn/pull/1049))
- Added parser support for `show line console 0` on Cisco IOS. ([#1050](https://github.com/ChartinoLabs/Muninn/pull/1050))
- Added parser support for `show lldp` on Cisco IOS. ([#1051](https://github.com/ChartinoLabs/Muninn/pull/1051))
- Added parser support for `show lldp interface` on Cisco IOS. ([#1052](https://github.com/ChartinoLabs/Muninn/pull/1052))
- Added parser support for `show mac address-table count` on Cisco IOS. ([#1053](https://github.com/ChartinoLabs/Muninn/pull/1053))
- Added parser support for `show ntp associations` on Cisco IOS. ([#1054](https://github.com/ChartinoLabs/Muninn/pull/1054))
- Added parser support for `show processes cpu sorted` on Cisco IOS. ([#1055](https://github.com/ChartinoLabs/Muninn/pull/1055))
- Added parser support for `show snmp view` on Cisco IOS. ([#1056](https://github.com/ChartinoLabs/Muninn/pull/1056))
- Added parser support for `show spanning-tree inconsistentports` on Cisco IOS. ([#1058](https://github.com/ChartinoLabs/Muninn/pull/1058))
- Added parser support for `show spanning-tree summary` on Cisco IOS. ([#1059](https://github.com/ChartinoLabs/Muninn/pull/1059))
- Added parser support for `show users wide` on Cisco IOS. ([#1060](https://github.com/ChartinoLabs/Muninn/pull/1060))
- Added parser support for `show vtp counters` on Cisco IOS. ([#1061](https://github.com/ChartinoLabs/Muninn/pull/1061))
- Added parser support for `show vtp interface` on Cisco IOS. ([#1062](https://github.com/ChartinoLabs/Muninn/pull/1062))
- Added parser support for `show arp summary` on Cisco IOS-XE. ([#1144](https://github.com/ChartinoLabs/Muninn/pull/1144))

### Internal

- Relax mainline dependency version floors to true minimums, pin dev dependencies to exact versions, and add CI job to test lowest dependency bounds. ([#1161](https://github.com/ChartinoLabs/Muninn/pull/1161))
- Centralized user-facing OS display names on each `OperatingSystem` subclass via a new `display_name` ClassVar. The docs site catalog now sources display names from these declarations instead of a hardcoded JS map, ensuring new platforms render with proper names (e.g. "Palo Alto PAN-OS") rather than internal slugs.
- Parser library page now opens parser details in a modal dialog instead of an inline row expansion. Eliminates cursor-lag caused by table-layer recompositing on a 349-row table, and adds search input debouncing, batched row insertion, and a delegated click handler for additional responsiveness.
- Updated Supported Platforms table and parser library OS labels to include Arista EOS, Juniper Junos, Palo Alto PAN-OS, Nokia SR OS, and Linux.


## 0.3.0 - 2026-05-09

### Added Parsers

- Added parser for `show version` on Cisco IOS-XR. ([#698](https://github.com/ChartinoLabs/Muninn/pull/698))
- Added parser for `show version` on Arista EOS. ([#699](https://github.com/ChartinoLabs/Muninn/pull/699))
- Added parser for `show version` on Juniper Junos. ([#700](https://github.com/ChartinoLabs/Muninn/pull/700))
- Added parser for `show system info` on Palo Alto PAN-OS. ([#701](https://github.com/ChartinoLabs/Muninn/pull/701))
- Added parser for `show port` on Nokia SR OS. ([#702](https://github.com/ChartinoLabs/Muninn/pull/702))
- Added parser for `ip address show` on Linux. ([#703](https://github.com/ChartinoLabs/Muninn/pull/703))
- Added parser for `show interfaces brief` on Cisco IOS-XR. ([#710](https://github.com/ChartinoLabs/Muninn/pull/710))
- Added parser for `show ip route` on Cisco IOS-XR. ([#711](https://github.com/ChartinoLabs/Muninn/pull/711))
- Added parser for `show interfaces status` on Arista EOS. ([#712](https://github.com/ChartinoLabs/Muninn/pull/712))
- Added parser for `show ip route` on Arista EOS. ([#713](https://github.com/ChartinoLabs/Muninn/pull/713))
- Added parser for `show interfaces` on Juniper Junos. ([#714](https://github.com/ChartinoLabs/Muninn/pull/714))
- Added parser for `show bgp summary` on Juniper Junos. ([#715](https://github.com/ChartinoLabs/Muninn/pull/715))
- Added parser for `show interface hardware` on Palo Alto PAN-OS. ([#716](https://github.com/ChartinoLabs/Muninn/pull/716))
- Added parser for `show arp all` on Palo Alto PAN-OS. ([#717](https://github.com/ChartinoLabs/Muninn/pull/717))
- Added parser for `show router interface` on Nokia SR OS. ([#718](https://github.com/ChartinoLabs/Muninn/pull/718))
- Added parser for `show lag` on Nokia SR OS. ([#719](https://github.com/ChartinoLabs/Muninn/pull/719))
- Added parser for `ip route show` on Linux. ([#720](https://github.com/ChartinoLabs/Muninn/pull/720))
- Added parser for `ip link show` on Linux. ([#721](https://github.com/ChartinoLabs/Muninn/pull/721))
- Added parser for `show bgp summary` on Cisco IOS-XR. ([#734](https://github.com/ChartinoLabs/Muninn/pull/734))
- Added parser for `show ospf neighbor` on Cisco IOS-XR. ([#735](https://github.com/ChartinoLabs/Muninn/pull/735))
- Added parser for `show ip arp` on Arista EOS. ([#736](https://github.com/ChartinoLabs/Muninn/pull/736))
- Added parser for `show lldp neighbors` on Arista EOS. ([#737](https://github.com/ChartinoLabs/Muninn/pull/737))
- Added parser for `show arp no-resolve` on Juniper Junos. ([#738](https://github.com/ChartinoLabs/Muninn/pull/738))
- Added parser for `show ospf neighbor` on Juniper Junos. ([#739](https://github.com/ChartinoLabs/Muninn/pull/739))
- Added parser for `show routing route` on Palo Alto PAN-OS. ([#740](https://github.com/ChartinoLabs/Muninn/pull/740))
- Added parser for `show routing protocol bgp summary` on Palo Alto PAN-OS. ([#741](https://github.com/ChartinoLabs/Muninn/pull/741))
- Added parser for `show router bgp summary family` on Nokia SR OS. ([#742](https://github.com/ChartinoLabs/Muninn/pull/742))
- Added parser for `show service sap-using` on Nokia SR OS. ([#743](https://github.com/ChartinoLabs/Muninn/pull/743))
- Added parser for `arp -a` on Linux. ([#744](https://github.com/ChartinoLabs/Muninn/pull/744))
- Added parser for `show ip interface` on Cisco IOS and IOS-XE. ([#921](https://github.com/ChartinoLabs/Muninn/pull/921))
- Added ``show bgp instance all summary`` parser for Cisco IOS-XR. Parses BGP process information, speaker table, and neighbor summary across all configured BGP instances, address families, and VRFs.
- Added `cisco_iosxr` parser for `show cdp neighbors detail`.
- Added `show bgp vrf all ipv4 unicast summary` parser for Cisco IOS-XR.
- Added `show ip bgp summary` parser for Arista EOS.
- Added `show task replication` parser for Juniper Junos.
- Added parser for `admin show environment fan` on Cisco IOS-XR.
- Added parser for `admin show environment power` on Cisco IOS-XR.
- Added parser for `admin show inventory` on Cisco IOS-XR.
- Added parser for `admin show platform` on Cisco IOS-XR.
- Added parser for `admin show vm` on Cisco IOS-XR.
- Added parser for `debug swm status` on Palo Alto PAN-OS.
- Added parser for `dir` on Arista EOS.
- Added parser for `dir` on Cisco IOS-XR.
- Added parser for `dmidecode -t bios` on Linux.
- Added parser for `dmidecode -t memory` on Linux.
- Added parser for `dmidecode -t processor` on Linux.
- Added parser for `dmidecode -t system` on Linux.
- Added parser for `docker stats --no-stream` on Linux.
- Added parser for `ifconfig` on Linux.
- Added parser for `ip vrf show` on Linux.
- Added parser for `iwconfig` on Linux.
- Added parser for `nmcli connection show` on Linux.
- Added parser for `ping` on Cisco IOS-XR.
- Added parser for `request license info` on Palo Alto PAN-OS.
- Added parser for `route` on Linux.
- Added parser for `show arp` on Cisco IOS-XR.
- Added parser for `show asic-errors all location` on Cisco IOS-XR.
- Added parser for `show bfd sessions` on Cisco IOS-XR.
- Added parser for `show bgp neighbor` on Juniper Junos.
- Added parser for `show bgp neighbors` on Cisco IOS-XR.
- Added parser for `show bgp vrf all neighbors advertised-routes` on Cisco IOS-XR.
- Added parser for `show call-home` on Cisco IOS and IOS-XE.
- Added parser for `show cef drops location` on Cisco IOS-XR.
- Added parser for `show chassis cluster interfaces` on Juniper Junos.
- Added parser for `show chassis cluster status` on Juniper Junos.
- Added parser for `show chassis firmware` on Juniper Junos.
- Added parser for `show chassis hardware` on Juniper Junos.
- Added parser for `show clock` on Arista EOS.
- Added parser for `show configuration commit list` on Cisco IOS-XR.
- Added parser for `show controller fabric plane all` on Cisco IOS-XR.
- Added parser for `show controllers HundredGigabitEthernet` on Cisco IOS-XR.
- Added parser for `show controllers all phy` on Cisco IOS-XR.
- Added parser for `show controllers fabric fia drops egress location` on Cisco IOS-XR.
- Added parser for `show controllers fabric fia drops ingress location` on Cisco IOS-XR.
- Added parser for `show controllers fabric fia errors egress location` on Cisco IOS-XR.
- Added parser for `show controllers fabric fia errors ingress location` on Cisco IOS-XR.
- Added parser for `show counter global` on Palo Alto PAN-OS.
- Added parser for `show ddos-protection statistics` on Juniper Junos.
- Added parser for `show drops np all` on Cisco IOS-XR.
- Added parser for `show environment cooling` on Arista EOS.
- Added parser for `show environment power` on Arista EOS.
- Added parser for `show environment temperature` on Arista EOS.
- Added parser for `show high-availability all` on Palo Alto PAN-OS.
- Added parser for `show high-availability path-monitoring` on Palo Alto PAN-OS.
- Added parser for `show hostname` on Arista EOS.
- Added parser for `show hsrp` on Cisco IOS-XR.
- Added parser for `show install active` on Cisco IOS-XR.
- Added parser for `show interface logical` on Palo Alto PAN-OS.
- Added parser for `show interface management` on Palo Alto PAN-OS.
- Added parser for `show interfaces description` on Arista EOS.
- Added parser for `show interfaces description` on Cisco IOS-XR.
- Added parser for `show interfaces summary` on Cisco IOS-XR.
- Added parser for `show interfaces transceiver detail` on Arista EOS.
- Added parser for `show interfaces transceiver` on Arista EOS.
- Added parser for `show interfaces` on Arista EOS.
- Added parser for `show interfaces` on Cisco IOS-XR.
- Added parser for `show inventory` on Arista EOS.
- Added parser for `show inventory` on Cisco IOS-XR.
- Added parser for `show ip access-lists` on Arista EOS.
- Added parser for `show ip bgp detail` on Arista EOS.
- Added parser for `show ip bgp` on Arista EOS.
- Added parser for `show ip helper-address` on Arista EOS.
- Added parser for `show ip interface brief` on Arista EOS.
- Added parser for `show ip interface brief` on Cisco IOS-XR.
- Added parser for `show ip mroute vrf all detail` on Arista EOS.
- Added parser for `show ip ospf database` on Arista EOS.
- Added parser for `show ip ospf interface brief` on Arista EOS.
- Added parser for `show ip ospf neighbor` on Arista EOS.
- Added parser for `show ip ospf summary` on Arista EOS.
- Added parser for `show ip ospf` on IOS-XE.
- Added parser for `show ipv4 interface` on Cisco IOS-XR.
- Added parser for `show ipv4 vrf all interface brief` on Cisco IOS-XR.
- Added parser for `show ipv6 bgp summary` on Arista EOS.
- Added parser for `show ipv6 neighbors` on Cisco IOS-XR.
- Added parser for `show ipv6 neighbors` on Juniper Junos.
- Added parser for `show isis adjacency` on Juniper Junos.
- Added parser for `show isis neighbors` on Arista EOS.
- Added parser for `show isis neighbors` on Cisco IOS-XR.
- Added parser for `show jobs all` on Palo Alto PAN-OS.
- Added parser for `show krt queue` on Juniper Junos.
- Added parser for `show lacp interfaces` on Juniper Junos.
- Added parser for `show ldp neighbor` on Juniper Junos.
- Added parser for `show lldp neighbors detail` on Arista EOS.
- Added parser for `show lldp neighbors detail` on Cisco IOS-XR.
- Added parser for `show lldp neighbors` on Cisco IOS-XR.
- Added parser for `show lldp neighbors` on Juniper Junos.
- Added parser for `show logging` on Cisco IOS-XR. Parses syslog configuration (console, monitor, trap, buffer levels and counts) and log buffer entries.
- Added parser for `show lpts pifib hardware police location` on Cisco IOS-XR.
- Added parser for `show mac address-table` on Arista EOS.
- Added parser for `show mac all` on Palo Alto PAN-OS.
- Added parser for `show mac security interface` on Arista EOS.
- Added parser for `show mac security mka counters` on Arista EOS.
- Added parser for `show mac security participants detail` on Arista EOS.
- Added parser for `show mlag` on Arista EOS.
- Added parser for `show mpls ldp neighbor brief` on Cisco IOS-XR.
- Added parser for `show ntp associations` on Juniper Junos.
- Added parser for `show ntp status` on Juniper Junos.
- Added parser for `show ospf vrf all interface brief` on Cisco IOS-XR.
- Added parser for `show ospf vrf all neighbor` on Cisco IOS-XR.
- Added parser for `show ospf3 neighbor` on Juniper Junos.
- Added parser for `show pfe statistics traffic` on Juniper Junos.
- Added parser for `show pim ipv4 group-map` on Cisco IOS-XR.
- Added parser for `show pim ipv4 interface` on Arista EOS.
- Added parser for `show pim ipv4 interface` on Cisco IOS-XR.
- Added parser for `show pim ipv4 neighbor` on Arista EOS.
- Added parser for `show pim ipv4 neighbor` on Cisco IOS-XR.
- Added parser for `show platform` on Cisco IOS-XR.
- Added parser for `show port-channel summary` on Arista EOS.
- Added parser for `show ppm transmissions protocol bfd detail` on Juniper Junos.
- Added parser for `show processes cpu` on Cisco IOS-XR.
- Added parser for `show redundancy summary` on Cisco IOS-XR.
- Added parser for `show reload cause` on Arista EOS.
- Added parser for `show route summary` on Juniper Junos.
- Added parser for `show route` on Juniper Junos.
- Added parser for `show router arp dynamic` on Nokia SR OS.
- Added parser for `show router isis adjacency` on Nokia SR OS.
- Added parser for `show rsvp interface` on Juniper Junos.
- Added parser for `show rsvp neighbors` on Cisco IOS-XR.
- Added parser for `show running nat-policy` on Palo Alto PAN-OS.
- Added parser for `show running security-policy` on Palo Alto PAN-OS.
- Added parser for `show security policies hit-count` on Juniper Junos.
- Added parser for `show service sdp-using` on Nokia SR OS.
- Added parser for `show snmp community` on Arista EOS.
- Added parser for `show system configuration database usage` on Juniper Junos.
- Added parser for `show system ntp all` on Nokia SR OS.
- Added parser for `show system processes brief` on Juniper Junos.
- Added parser for `show system processes summary` on Juniper Junos.
- Added parser for `show system uptime` on Juniper Junos.
- Added parser for `show ted database extensive` on Juniper Junos.
- Added parser for `show version brief` on Cisco IOS-XR.
- Added parser for `show vlan` on Arista EOS.
- Added parser for `show vlans` on Juniper Junos.
- Added parser for `show vrf all detail` on Cisco IOS-XR.
- Added parser for `show vrf` on Arista EOS.
- Added parser for `test security-policy-match` on Palo Alto PAN-OS.
- Added parser for `top` on Linux.

### Updated Parsers

- Added pattern registration `ping <destination>` for IOS and IOS-XE ping parser to support parameterized commands.
- Cross-registered `ping` parser for IOS-XE (previously IOS-only).
- ``show bgp all`` / ``show ip bgp all`` (IOS-XE): ``as_path`` and ``path_type`` fields in BGP path entries are now omitted when empty instead of being set to ``""``.
- ``show cdp neighbors detail`` (IOS/IOS-XE): ``vtp_management_domain`` field is now omitted when the device reports an empty VTP domain instead of being set to ``""``.
- ``show interfaces`` (IOS/IOS-XE): ``duplex`` and ``speed`` fields in port-channel member entries are now omitted when unavailable instead of being set to ``""``.
- ``show inventory`` (IOS/IOS-XE/NX-OS): ``description`` field is now omitted when the device reports an empty description instead of being set to ``""``.
- ``show ip bgp neighbors advertised-routes`` (IOS): ``path`` field in route entries is now omitted when empty instead of being set to ``""``.
- ``show ip bgp`` / ``show bgp vrf all all`` (NX-OS): ``status_codes``, ``as_path``, and ``path_type`` fields in BGP path entries are now omitted when empty instead of being set to ``""``.
- ``show ip bgp`` / ``show ip bgp regexp`` (IOS-XE): ``as_path`` and ``path_type`` fields in BGP path entries are now omitted when empty instead of being set to ``""``.
- ``show port`` (Nokia SR OS): ``link_state`` field is now omitted for connector ports instead of being set to ``""``.
- ``show stackwise-virtual neighbors`` (IOS-XE): ``remote_port`` field is now omitted when the remote port is not reported instead of being set to ``""``.
- ``show vlan`` (IOS/IOS-XE): ``type`` field in VLAN entries is now omitted when not present in the extended table instead of being set to ``""``.

### Fixed Parsers

- Fixed `show lldp neighbors` parser and `canonical_interface_name` to correctly handle FiveGigabitEthernet (`Fi`) interfaces on Catalyst 9000 series switches. ([#928](https://github.com/ChartinoLabs/Muninn/pull/928))
- Fixed `show ip ospf interface` parser to extract `transmit_delay`, `state`, `priority`, and `bfd_enabled` when `, BFD enabled` is appended to the state line on IOS-XE devices.
- Fixed `show version` parser to extract license fields (level, type, next reload level) from C9300, ISR4451, C3945, and C1900 platforms, and `image_type` from C9300 switches.

### Core Features

- Added OS definitions and parser scaffolding for Arista EOS, Juniper Junos, Palo Alto PAN-OS, Nokia SR OS, and Linux platforms.
- Parser library now displays TypedDict schema and test fixture examples (CLI input and parsed output) for each parser, loaded on demand when a row is expanded.

### Core Fixes

- Fixed parser library page not rendering on first visit when using MkDocs Material instant navigation. ([#670](https://github.com/ChartinoLabs/Muninn/pull/670))

### Internal

- Bump ty from 0.0.24 to 0.0.25 and resolve all 229 newly-enforced type-checking violations across the parser codebase. ([#667](https://github.com/ChartinoLabs/Muninn/pull/667))
- Added CI, package, and license badges to the README. ([#689](https://github.com/ChartinoLabs/Muninn/pull/689))
- Bumped the `ty` type checker dev dependency from 0.0.29 to 0.0.34. ([#932](https://github.com/ChartinoLabs/Muninn/pull/932))
- Added Acknowledgments section to README recognizing Cisco GenieParser and NTC Templates projects.
- Added fixture guardrail test that rejects empty string values in ``expected.json`` files, with legacy exemptions for existing fixtures.
- Expanded interface canonicalization guardrail to cover all vendor OS directories and added IOS-XR prefix support (MgmtEth, Null, tunnel-te).
- Removed 13 unused ``type: ignore`` comments flagged by newer ``ty`` releases.


## 0.2.0 - 2026-03-25

### Added Parsers

- Added parser support for `show controller ethernet-controller` on Cisco IOS-XE. ([#282](https://github.com/ChartinoLabs/Muninn/pull/282))
- Added parser support for `show crypto ipsec sa detail` on Cisco IOS. ([#283](https://github.com/ChartinoLabs/Muninn/pull/283))
- Added parser support for `show diagnostic status` on Cisco IOS-XE. ([#284](https://github.com/ChartinoLabs/Muninn/pull/284))
- Added parser support for `show dlep clients` on Cisco IOS-XE. ([#285](https://github.com/ChartinoLabs/Muninn/pull/285))
- Added parser support for `show dlep counters` on Cisco IOS-XE. ([#286](https://github.com/ChartinoLabs/Muninn/pull/286))
- Added parser support for `show dlep neighbor` on Cisco IOS-XE. ([#287](https://github.com/ChartinoLabs/Muninn/pull/287))
- Added parser support for `show dns-lookup cache` on Cisco IOS-XE. ([#288](https://github.com/ChartinoLabs/Muninn/pull/288))
- Added parser support for `show endpoint-tracker records` on Cisco IOS-XE. ([#289](https://github.com/ChartinoLabs/Muninn/pull/289))
- Added parser support for `show endpoint-tracker static-route` on Cisco IOS-XE. ([#290](https://github.com/ChartinoLabs/Muninn/pull/290))
- Added parser support for `show esmc detail` on Cisco IOS-XE. ([#291](https://github.com/ChartinoLabs/Muninn/pull/291))
- Added parser support for `show gnxi state` on Cisco IOS-XE. ([#292](https://github.com/ChartinoLabs/Muninn/pull/292))
- Registered `show ip dhcp snooping binding` for Cisco IOS (shared parser with IOS-XE). ([#293](https://github.com/ChartinoLabs/Muninn/pull/293))
- Added parser support for `show meraki connect` on Cisco IOS-XE. ([#294](https://github.com/ChartinoLabs/Muninn/pull/294))
- Added parser support for `show meraki migration` on Cisco IOS-XE. ([#295](https://github.com/ChartinoLabs/Muninn/pull/295))
- Added IOS-XE parser for `show netconf session`. ([#296](https://github.com/ChartinoLabs/Muninn/pull/296))
- Added IOS-XE parser for `show netconf-yang datastores`. ([#297](https://github.com/ChartinoLabs/Muninn/pull/297))
- Added IOS-XE parser for `show netconf-yang sessions`. ([#298](https://github.com/ChartinoLabs/Muninn/pull/298))
- Added parser support for `show network-clocks synchronization` on Cisco IOS-XE. ([#299](https://github.com/ChartinoLabs/Muninn/pull/299))
- Added parser support for `show ppp all` on Cisco IOS-XE. ([#300](https://github.com/ChartinoLabs/Muninn/pull/300))
- Added IOS-XE parser for `show ppp statistics`. ([#301](https://github.com/ChartinoLabs/Muninn/pull/301))
- Added parser support for `show pppatm session` on Cisco IOS-XE. ([#302](https://github.com/ChartinoLabs/Muninn/pull/302))
- Added parser support for `show pppoe statistics` on Cisco IOS-XE. ([#303](https://github.com/ChartinoLabs/Muninn/pull/303))
- Added parser support for `show radius statistics` on Cisco IOS-XE. ([#304](https://github.com/ChartinoLabs/Muninn/pull/304))
- Added parser support for `show sdwan security-info` on Cisco IOS-XE. ([#309](https://github.com/ChartinoLabs/Muninn/pull/309))
- Added parser support for `show sdwan software` on Cisco IOS-XE. ([#310](https://github.com/ChartinoLabs/Muninn/pull/310))
- Added parser support for `show sdwan tenant-summary` on Cisco IOS-XE. ([#311](https://github.com/ChartinoLabs/Muninn/pull/311))
- Added parser support for `show sdwan version` on Cisco IOS-XE. ([#312](https://github.com/ChartinoLabs/Muninn/pull/312))
- Added IOS-XE parser for `show stack-power budgeting`. ([#313](https://github.com/ChartinoLabs/Muninn/pull/313))
- Added IOS-XE parser for `show stack-power detail`. ([#314](https://github.com/ChartinoLabs/Muninn/pull/314))
- Added IOS-XE parser for `show stackwise-virtual bandwidth`. ([#315](https://github.com/ChartinoLabs/Muninn/pull/315))
- Added IOS-XE parser for `show stackwise-virtual dual-active-detection`. ([#316](https://github.com/ChartinoLabs/Muninn/pull/316))
- Added IOS-XE parser for `show stackwise-virtual link`. ([#317](https://github.com/ChartinoLabs/Muninn/pull/317))
- Added IOS-XE parser for `show stackwise-virtual neighbors`. ([#318](https://github.com/ChartinoLabs/Muninn/pull/318))
- Added parser support for `show subscriber lite-session` on Cisco IOS-XE. ([#319](https://github.com/ChartinoLabs/Muninn/pull/319))
- Added parser support for `show subscriber session` on Cisco IOS-XE. ([#320](https://github.com/ChartinoLabs/Muninn/pull/320))
- Added parser support for `show subscriber statistics` on Cisco IOS-XE. ([#321](https://github.com/ChartinoLabs/Muninn/pull/321))

### Updated Parsers

- IOS-XE ``show ppp all`` now emits canonical interface names for each session row and dict key. ([#573](https://github.com/ChartinoLabs/Muninn/pull/573))
- IOS-XE ``show pppatm session`` now emits canonical interface names for the ATM, VT, and VA columns. ([#574](https://github.com/ChartinoLabs/Muninn/pull/574))
- Omit hyphen placeholder values for privacy protocol (and access-list) in IOS `show snmp user` output. ([#623](https://github.com/ChartinoLabs/Muninn/pull/623))
- Omit `interface` on IOS-XE `show vpdn` sessions when the CLI prints `-` (no interface). ([#624](https://github.com/ChartinoLabs/Muninn/pull/624))
- NX-OS ``show ip arp detail vrf all`` omits ``physical_interface`` when the CLI prints ``-`` (no resolved L2 interface). ([#625](https://github.com/ChartinoLabs/Muninn/pull/625))
- Omit `up_time` on NX-OS `show ip ospf neighbor` when the CLI prints a hyphen placeholder. ([#626](https://github.com/ChartinoLabs/Muninn/pull/626))
- IOS/IOS-XE ``show platform``: omit ``state`` when the device reports ``N/A`` for an empty module bay (unknown or blank slot type). ([#633](https://github.com/ChartinoLabs/Muninn/pull/633))
- IOS-XE `show power inline priority`: omit `admin_priority` when the CLI prints `NA` / `N/A` / `n/a` (unset), instead of passing those strings through. ([#635](https://github.com/ChartinoLabs/Muninn/pull/635))
- IOS-XE ``show pppatm session`` omits ``uniq_id`` and other columns when the CLI used NA-like placeholders with no semantic value. ([#636](https://github.com/ChartinoLabs/Muninn/pull/636))
- IOS-XE `show radius statistics`: omit `auth` / `acct` keys when the device prints `NA` for non-applicable counters (see #637). ([#637](https://github.com/ChartinoLabs/Muninn/pull/637))
- Omit VLAN field in IOS/IOS-XE `show mac address-table` output when the CLI uses dash placeholders instead of a VLAN id.

### Fixed Parsers

- NX-OS ``show vpc`` omits ``dual_active_excluded_vlans`` when the device prints ``-`` (no VLANs excluded). ([#627](https://github.com/ChartinoLabs/Muninn/pull/627))
- IOS ``show authentication sessions`` and ``show access-session`` omit the ``method`` field when the CLI prints ``NA`` / ``N/A`` / ``n/a`` as an empty placeholder (instead of echoing those strings). ([#629](https://github.com/ChartinoLabs/Muninn/pull/629))
- IOS / IOS-XE NAT translation parsers omit ``outside_local`` / ``outside_global`` when the CLI prints ``---`` instead of emitting ``N/A`` string values; hierarchical keys still use ``N/A`` for missing outside-global addressing. ([#630](https://github.com/ChartinoLabs/Muninn/pull/630))
- IOS-XE ``show endpoint-tracker records`` omits ``endpoint_type``, ``threshold_ms``, ``multiplier``, and ``interval_s`` when the CLI prints ``NA`` / ``N/A`` / ``n/a`` as empty placeholders (e.g. tracker-group rows). ([#631](https://github.com/ChartinoLabs/Muninn/pull/631))
- IOS-XE ``show network-clocks synchronization`` omits ``sig_type`` as well as ``esmc_tx`` / ``esmc_rx`` when the CLI prints ``NA`` / ``N/A`` / ``n/a`` as empty placeholders (in addition to ``-``). ([#655](https://github.com/ChartinoLabs/Muninn/pull/655))

### Breaking Changes

- IOS `show lldp neighbors detail` now nests `neighbors` as outer key (canonical local interface, or port id when absent) → chassis id → port id → entry, replacing the prior list-of-dicts shape. ([#587](https://github.com/ChartinoLabs/Muninn/pull/587))
- IOS/IOS-XE ``show interfaces`` parser: ``port_channel.members`` is now a dict keyed by canonical interface name; each value holds ``duplex`` and ``speed`` only (the redundant ``interface`` field is removed). ([#588](https://github.com/ChartinoLabs/Muninn/pull/588))
- IOS `show object-group` replaces flat `entries` lists with nested structures: network groups use `hosts`, `ranges`, `ipv4_networks` (CIDR keys), `ipv6_prefixes`, and `nested_groups`; service groups use a `protocols` tree plus `nested_groups` for `group-object` references. ([#589](https://github.com/ChartinoLabs/Muninn/pull/589))
- IOS `show standby` now returns each group's `tracks` as nested mappings (`track_type` → `track_name` → track details) instead of a list of track objects. ([#590](https://github.com/ChartinoLabs/Muninn/pull/590))
- `show standby brief` on IOS/IOS-XE now returns `interfaces` as a mapping of canonical interface name to `{ "groups": { group_number: HsrpGroupEntry, ... } }`, replacing the prior list of entries. ([#591](https://github.com/ChartinoLabs/Muninn/pull/591))
- `show vlan` on IOS/IOS-XE now returns `private_vlans` as a mapping of secondary VLAN ID (string) to association details instead of a list. ([#592](https://github.com/ChartinoLabs/Muninn/pull/592))
- `show interfaces` on IOS/IOS-XE now returns each port-channel's `members` as a mapping of interface name to duplex/speed details instead of a list. ([#593](https://github.com/ChartinoLabs/Muninn/pull/593))
- IOS and IOS-XE `show mac address-table` now return `mac_table` as `vlan_key -> mac_address -> row`, with each row carrying `kind` (`unicast` or `multicast`) and no top-level `entries` / `multicast_entries` lists. ([#600](https://github.com/ChartinoLabs/Muninn/pull/600))
- NX-OS `show mac address-table` now returns `mac_table` as `vlan_key -> mac_address -> row` (with `kind: unicast` on each row) instead of a flat list of entries. ([#601](https://github.com/ChartinoLabs/Muninn/pull/601))
- IOS `show dot1x all` now maps `clients` by `session_id` (dict) instead of a list; `session_id` is not duplicated inside each client row. ([#602](https://github.com/ChartinoLabs/Muninn/pull/602))
- IOS-XE `show netconf-yang sessions` now returns `sessions` as a dict keyed by session id; `session_id` is not repeated inside each session value. ([#603](https://github.com/ChartinoLabs/Muninn/pull/603))
- IOS-XE `show policy-map interface` now nests `qos_set` as `type -> value -> { table?, packets_marked? }` instead of a list of QoS-set objects. ([#604](https://github.com/ChartinoLabs/Muninn/pull/604))
- IOS-XE `show platform packet-trace statistics` now maps `punt_causes` and `drop_causes` by cause code (string keys); `code` is not repeated inside each cause value. ([#605](https://github.com/ChartinoLabs/Muninn/pull/605))
- IOS-XE `show stackwise-virtual neighbors` parser now returns per-switch `ports` as a mapping of local interface name to `{ "remote_port": ... }` instead of a `port_pairs` list.
- IOS-XE `show track` now nests `tracked_by` as protocol name → group id → interface → entry (replacing the prior list-of-dicts shape).
- IOS/IOS-XE `show cdp neighbors detail` now nests `neighbors` as local interface → CDP device_id → outgoing port_id → entry (replacing both the prior list shape and a flat per-local-interface map). Each neighbor entry no longer repeats `local_interface`; use the top-level key path instead.
- NX-OS `show cdp neighbors detail` now returns per-local-interface neighbors as a mapping keyed by `device_id` (with a `device_id|port_id` suffix when the same device appears twice on one interface) instead of a list.
- NX-OS `show ipv6 interface brief` (including `vrf` variants) now returns per-interface global IPv6 addresses as a mapping of address string to optional metadata (e.g. `flags`) instead of a list of objects.
- `show stackwise-virtual link` parser now returns per-switch `ports` as a mapping of interface name to status instead of a list.

### Internal

- Fixture interface-name checks now include Virtual-Access and Virtual-Template (``Vi``/``Vt`` abbreviations and full names). ([#582](https://github.com/ChartinoLabs/Muninn/pull/582))
- Document nested dict preference for composite keys; CI rejects `|` in parser `expected.json` object keys. ([#620](https://github.com/ChartinoLabs/Muninn/pull/620))
- Add CI tests that discourage placeholder strings (`-`, `---`, `NA`/`N/A`) in parser `expected.json` fixtures, with legacy exemptions. ([#621](https://github.com/ChartinoLabs/Muninn/pull/621))
- Add MkDocs Material documentation site with interactive parser library, design philosophy, and CI/CD integration. ([#668](https://github.com/ChartinoLabs/Muninn/pull/668))
- Link README to the documentation site. ([#669](https://github.com/ChartinoLabs/Muninn/pull/669))
- Added a convention test for ``expected.json`` fixtures (keyed dicts vs list-of-dicts) with full-file exemptions listed in the test module.
- Remove stale list-of-dicts exemption for `show standby brief` (fixture already nested dicts).


## 0.1.0 - 2026-03-19

### Added Parsers

- Added parser support for IOS-XE `dir <filesystem>` commands such as `dir crashinfo:`. ([#225](https://github.com/ChartinoLabs/Muninn/pull/225))
- Added parser support for `show vrf` on IOS-XE. ([#324](https://github.com/ChartinoLabs/Muninn/pull/324))
- Added parser for ``show boot`` on IOS-XE with support for variable and path-list output formats. ([#325](https://github.com/ChartinoLabs/Muninn/pull/325))
- Added parser support for `show module` on IOS-XE (Catalyst 9000 series). ([#326](https://github.com/ChartinoLabs/Muninn/pull/326))
- Added parser for ``show vrf detail`` on IOS-XE. ([#327](https://github.com/ChartinoLabs/Muninn/pull/327))
- Added IOS-XE parser for `show ip bgp` with support for multipath routes, continuation lines, and wrapped long network prefixes. ([#328](https://github.com/ChartinoLabs/Muninn/pull/328))
- Added parser support for 'show ip eigrp neighbors' on IOS-XE. ([#329](https://github.com/ChartinoLabs/Muninn/pull/329))
- Added parser support for 'show vrf' on NX-OS. ([#330](https://github.com/ChartinoLabs/Muninn/pull/330))
- Added parser support for 'show vrrp brief' on IOS-XE. ([#331](https://github.com/ChartinoLabs/Muninn/pull/331))
- Added parser support for 'show vrrp all' on IOS-XE. ([#332](https://github.com/ChartinoLabs/Muninn/pull/332))
- Added parser support for 'show ip bgp neighbors' on IOS-XE. ([#333](https://github.com/ChartinoLabs/Muninn/pull/333))
- Added parser support for 'dir' on IOS-XE. ([#334](https://github.com/ChartinoLabs/Muninn/pull/334))
- Added parser support for 'show ip eigrp neighbors detail' on IOS-XE. ([#335](https://github.com/ChartinoLabs/Muninn/pull/335))
- Added parser support for 'show redundancy' on IOS-XE. ([#336](https://github.com/ChartinoLabs/Muninn/pull/336))
- Added parser support for 'show switch detail' on IOS-XE. ([#337](https://github.com/ChartinoLabs/Muninn/pull/337))
- Added parser support for 'show ip eigrp interfaces detail' on IOS-XE. ([#338](https://github.com/ChartinoLabs/Muninn/pull/338))
- Added parser support for 'show endpoint-tracker tracker-group' on IOS-XE. ([#339](https://github.com/ChartinoLabs/Muninn/pull/339))
- Added parser support for 'show dhcp lease' on IOS-XE. ([#340](https://github.com/ChartinoLabs/Muninn/pull/340))
- Added parser support for 'show file systems' on IOS-XE. ([#341](https://github.com/ChartinoLabs/Muninn/pull/341))
- Added parser support for 'show dmvpn' on IOS-XE. ([#342](https://github.com/ChartinoLabs/Muninn/pull/342))
- Added parser support for 'show stack-power' on IOS-XE. ([#343](https://github.com/ChartinoLabs/Muninn/pull/343))
- Added parser support for 'show nve vni' on IOS-XE. ([#344](https://github.com/ChartinoLabs/Muninn/pull/344))
- Added parser support for 'show sdwan bfd summary' on IOS-XE. ([#345](https://github.com/ChartinoLabs/Muninn/pull/345))
- Added parser support for 'show feature' on NX-OS. ([#346](https://github.com/ChartinoLabs/Muninn/pull/346))
- Added parser support for 'show nve peers' on IOS-XE. ([#347](https://github.com/ChartinoLabs/Muninn/pull/347))
- Added parser support for 'show sdwan control connections' on IOS-XE. ([#348](https://github.com/ChartinoLabs/Muninn/pull/348))
- Added parser support for 'show arp' on IOS. ([#349](https://github.com/ChartinoLabs/Muninn/pull/349))
- Added parser support for 'show sdwan tunnel statistics table' on IOS-XE. ([#350](https://github.com/ChartinoLabs/Muninn/pull/350))
- Added parser support for 'show etherchannel summary' on IOS. ([#351](https://github.com/ChartinoLabs/Muninn/pull/351))
- Added parser support for 'show power' on IOS-XE. ([#352](https://github.com/ChartinoLabs/Muninn/pull/352))
- Added parser support for 'show sdwan omp peers' on IOS-XE. ([#353](https://github.com/ChartinoLabs/Muninn/pull/353))
- Added parser support for 'show clock' on IOS. ([#354](https://github.com/ChartinoLabs/Muninn/pull/354))
- Added parser support for 'show route-map' on IOS. ([#355](https://github.com/ChartinoLabs/Muninn/pull/355))
- Added parser support for 'show access-list' on IOS. ([#356](https://github.com/ChartinoLabs/Muninn/pull/356))
- Added parser support for 'show vrrp' on IOS-XE. ([#357](https://github.com/ChartinoLabs/Muninn/pull/357))
- Added parser support for 'show ip arp detail vrf all' on NX-OS. ([#358](https://github.com/ChartinoLabs/Muninn/pull/358))
- Added parser support for 'show bgp neighbors' on IOS-XE. ([#359](https://github.com/ChartinoLabs/Muninn/pull/359))
- Added parser support for 'show environment all' on IOS-XE. ([#360](https://github.com/ChartinoLabs/Muninn/pull/360))
- Added parser support for 'show bgp summary' on IOS-XE. ([#361](https://github.com/ChartinoLabs/Muninn/pull/361))
- Added parser support for 'show bgp all' on IOS-XE. ([#362](https://github.com/ChartinoLabs/Muninn/pull/362))
- Added parser support for 'show standby' on IOS. ([#363](https://github.com/ChartinoLabs/Muninn/pull/363))
- Added parser support for 'show power detail' on IOS-XE. ([#364](https://github.com/ChartinoLabs/Muninn/pull/364))
- Added parser support for 'show route-map all' on IOS-XE. ([#365](https://github.com/ChartinoLabs/Muninn/pull/365))
- Added parser support for 'show environment status' on IOS-XE. ([#366](https://github.com/ChartinoLabs/Muninn/pull/366))
- Added parser support for 'show standby internal' on IOS-XE. ([#367](https://github.com/ChartinoLabs/Muninn/pull/367))
- Added parser support for 'show standby all' on IOS-XE. ([#368](https://github.com/ChartinoLabs/Muninn/pull/368))
- Added parser support for 'show clock' on NX-OS. ([#369](https://github.com/ChartinoLabs/Muninn/pull/369))
- Added parser support for 'show processes' on NX-OS. ([#370](https://github.com/ChartinoLabs/Muninn/pull/370))
- Added parser support for 'show route-map' on NX-OS. ([#371](https://github.com/ChartinoLabs/Muninn/pull/371))
- Added parser support for 'show vrrp detail' on IOS-XE. ([#372](https://github.com/ChartinoLabs/Muninn/pull/372))
- Added parser support for 'show module' on NX-OS. ([#373](https://github.com/ChartinoLabs/Muninn/pull/373))
- Added parser support for 'show environment temperature' on IOS. ([#374](https://github.com/ChartinoLabs/Muninn/pull/374))
- Added parser support for 'show ip prefix-list' on IOS. ([#375](https://github.com/ChartinoLabs/Muninn/pull/375))
- Added parser support for 'show power available' on IOS. ([#376](https://github.com/ChartinoLabs/Muninn/pull/376))
- Added parser support for 'show module status' on IOS. ([#377](https://github.com/ChartinoLabs/Muninn/pull/377))
- Added parser support for 'show module submodule' on IOS. ([#378](https://github.com/ChartinoLabs/Muninn/pull/378))
- Added parser support for 'show power supplies' on IOS. ([#379](https://github.com/ChartinoLabs/Muninn/pull/379))
- Added parser support for 'show power used' on IOS. ([#380](https://github.com/ChartinoLabs/Muninn/pull/380))
- Added parser support for 'show power status' on IOS. ([#381](https://github.com/ChartinoLabs/Muninn/pull/381))
- Added parser support for 'show snmp community' on IOS. ([#382](https://github.com/ChartinoLabs/Muninn/pull/382))
- Added parser support for 'show snmp group' on IOS. ([#383](https://github.com/ChartinoLabs/Muninn/pull/383))
- Added parser support for 'show snmp user' on IOS. ([#384](https://github.com/ChartinoLabs/Muninn/pull/384))
- Added parser support for 'show ip bgp all' on IOS-XE. ([#385](https://github.com/ChartinoLabs/Muninn/pull/385))
- Added parser support for 'show bgp all neighbors' on IOS-XE. ([#386](https://github.com/ChartinoLabs/Muninn/pull/386))
- Added parser support for 'show bgp all summary' on IOS-XE. ([#387](https://github.com/ChartinoLabs/Muninn/pull/387))
- Added parser support for 'show bgp all detail' on IOS-XE. ([#388](https://github.com/ChartinoLabs/Muninn/pull/388))
- Added parser support for 'show power inline priority' on IOS-XE. ([#389](https://github.com/ChartinoLabs/Muninn/pull/389))
- Added parser support for 'show power inline consumption' on IOS-XE. ([#390](https://github.com/ChartinoLabs/Muninn/pull/390))
- Added parser support for 'show ip eigrp timers' on IOS-XE. ([#391](https://github.com/ChartinoLabs/Muninn/pull/391))
- Added parser support for 'show power inline upoe-plus' on IOS-XE. ([#392](https://github.com/ChartinoLabs/Muninn/pull/392))
- Added parser support for 'show ip eigrp interfaces' on IOS-XE. ([#393](https://github.com/ChartinoLabs/Muninn/pull/393))
- Added parser support for 'show vrrp brief all' on IOS-XE. ([#395](https://github.com/ChartinoLabs/Muninn/pull/395))
- Added parser support for 'show environment temperature' on NX-OS. ([#396](https://github.com/ChartinoLabs/Muninn/pull/396))
- Added parser support for 'show bgp peer-template' on NX-OS. ([#397](https://github.com/ChartinoLabs/Muninn/pull/397))
- Added parser support for 'show hsrp summary' on NX-OS. ([#398](https://github.com/ChartinoLabs/Muninn/pull/398))
- Added parser support for 'show bgp sessions' on NX-OS. ([#399](https://github.com/ChartinoLabs/Muninn/pull/399))
- Added parser support for 'show processes cpu' on NX-OS. ([#400](https://github.com/ChartinoLabs/Muninn/pull/400))
- Added parser support for 'show vrf interface' on NX-OS. ([#401](https://github.com/ChartinoLabs/Muninn/pull/401))
- Added parser support for 'show environment power all' on IOS. ([#402](https://github.com/ChartinoLabs/Muninn/pull/402))
- Added parser support for 'show vrf detail' on NX-OS. ([#403](https://github.com/ChartinoLabs/Muninn/pull/403))
- Added parser support for 'show ip eigrp topology' on IOS. ([#404](https://github.com/ChartinoLabs/Muninn/pull/404))
- Added parser support for 'show module online diag' on IOS. ([#405](https://github.com/ChartinoLabs/Muninn/pull/405))
- Added parser support for 'show ip vrf interfaces' on IOS. ([#406](https://github.com/ChartinoLabs/Muninn/pull/406))
- Added 'show processes memory sorted' as an alias for the existing 'show processes memory' parser on IOS and IOS-XE. ([#407](https://github.com/ChartinoLabs/Muninn/pull/407))
- Added parser support for 'show ip route summary' on IOS. ([#408](https://github.com/ChartinoLabs/Muninn/pull/408))
- Added parser support for 'show ip ospf database' on IOS. ([#409](https://github.com/ChartinoLabs/Muninn/pull/409))
- Added parser support for 'show switch' on IOS-XE. ([#410](https://github.com/ChartinoLabs/Muninn/pull/410))
- Added parser support for 'show ip bgp all summary' on IOS-XE. ([#411](https://github.com/ChartinoLabs/Muninn/pull/411))
- Added parser support for 'show ip bgp all neighbors' on IOS-XE. ([#412](https://github.com/ChartinoLabs/Muninn/pull/412))
- Added parser support for 'show track' on IOS-XE. ([#413](https://github.com/ChartinoLabs/Muninn/pull/413))
- Added parser support for 'show ip bgp all detail' on IOS-XE. ([#414](https://github.com/ChartinoLabs/Muninn/pull/414))
- Added parser support for 'show ip bgp regexp ^$' on Cisco IOS-XE. ([#415](https://github.com/ChartinoLabs/Muninn/pull/415))
- Added parser support for 'show ip eigrp neighbors' on Cisco NX-OS. ([#416](https://github.com/ChartinoLabs/Muninn/pull/416))
- Added parser support for 'show ip ospf neighbor' on Cisco NX-OS. ([#417](https://github.com/ChartinoLabs/Muninn/pull/417))
- Added parser support for 'show bgp all nexthop-database' on Cisco NX-OS. ([#418](https://github.com/ChartinoLabs/Muninn/pull/418))
- Added parser support for 'show ip ospf database' on Cisco NX-OS. ([#419](https://github.com/ChartinoLabs/Muninn/pull/419))
- Added parser support for 'show license' on Cisco IOS. ([#420](https://github.com/ChartinoLabs/Muninn/pull/420))
- Added parser support for 'show ip ospf database network' on Cisco IOS. ([#421](https://github.com/ChartinoLabs/Muninn/pull/421))
- Added parser support for 'show policy-map' on Cisco IOS. ([#422](https://github.com/ChartinoLabs/Muninn/pull/422))
- Added parser support for 'show ip ospf database router' on Cisco IOS. ([#423](https://github.com/ChartinoLabs/Muninn/pull/423))
- Added parser support for 'show ip bgp neighbors advertised-routes' on Cisco IOS. ([#424](https://github.com/ChartinoLabs/Muninn/pull/424))
- Added parser support for 'show ip ospf interface brief' on Cisco IOS. ([#425](https://github.com/ChartinoLabs/Muninn/pull/425))
- Added parser support for 'show platform resources' on Cisco IOS-XE. ([#426](https://github.com/ChartinoLabs/Muninn/pull/426))
- Added parser support for 'show ip ospf neighbor detail' on Cisco IOS. ([#427](https://github.com/ChartinoLabs/Muninn/pull/427))
- Added parser support for 'show policy-map control-plane' on Cisco IOS-XE. ([#428](https://github.com/ChartinoLabs/Muninn/pull/428))
- Added parser support for 'show policy-map interface' on Cisco IOS-XE. ([#429](https://github.com/ChartinoLabs/Muninn/pull/429))
- Added parser support for 'show udld neighbor' on Cisco IOS-XE. ([#430](https://github.com/ChartinoLabs/Muninn/pull/430))
- Added parser support for 'show policy-map multipoint' on Cisco IOS-XE. ([#431](https://github.com/ChartinoLabs/Muninn/pull/431))
- Added parser support for 'show authentication sessions' on Cisco IOS. ([#432](https://github.com/ChartinoLabs/Muninn/pull/432))
- Added parser support for 'show bgp all dampening flap-statistics' on Cisco NX-OS. ([#433](https://github.com/ChartinoLabs/Muninn/pull/433))
- Added parser support for 'show interface' on Cisco NX-OS. ([#434](https://github.com/ChartinoLabs/Muninn/pull/434))
- Added parser support for 'show bgp vrf all all' on Cisco NX-OS. ([#435](https://github.com/ChartinoLabs/Muninn/pull/435))
- Added 'show bgp l2vpn evpn summary' support on Cisco NX-OS by reusing the existing 'show ip bgp summary' parser. ([#436](https://github.com/ChartinoLabs/Muninn/pull/436))
- Added parser support for 'show dot1x all' on Cisco IOS. ([#437](https://github.com/ChartinoLabs/Muninn/pull/437))
- Added parser support for 'show interface link' on Cisco IOS. ([#438](https://github.com/ChartinoLabs/Muninn/pull/438))
- Added parser support for 'show bgp process vrf all' on Cisco NX-OS. ([#439](https://github.com/ChartinoLabs/Muninn/pull/439))
- Added parser support for 'show ip mroute' on Cisco IOS. ([#440](https://github.com/ChartinoLabs/Muninn/pull/440))
- Added parser support for 'show ipv6 neighbors' on Cisco IOS. ([#441](https://github.com/ChartinoLabs/Muninn/pull/441))
- Added parser support for 'show ipv6 access-lists' on Cisco IOS. ([#442](https://github.com/ChartinoLabs/Muninn/pull/442))
- Added parser support for 'show interface transceiver' on Cisco IOS. ([#443](https://github.com/ChartinoLabs/Muninn/pull/443))
- Added parser support for 'show ip ospf interface brief' on Cisco NX-OS. ([#444](https://github.com/ChartinoLabs/Muninn/pull/444))
- Added parser support for 'show isis neighbors' on Cisco IOS. ([#445](https://github.com/ChartinoLabs/Muninn/pull/445))
- Added parser support for `show mpls interfaces` on Cisco IOS. ([#446](https://github.com/ChartinoLabs/Muninn/pull/446))
- Added parser support for 'show license status' on Cisco IOS. ([#447](https://github.com/ChartinoLabs/Muninn/pull/447))
- Added parser support for 'show platform diag' on Cisco IOS. ([#448](https://github.com/ChartinoLabs/Muninn/pull/448))
- Added parser support for 'show spanning-tree root' on Cisco IOS. ([#449](https://github.com/ChartinoLabs/Muninn/pull/449))
- Added parser support for 'show ipv6 eigrp interfaces' on Cisco IOS-XE. ([#450](https://github.com/ChartinoLabs/Muninn/pull/450))
- Added parser support for 'show switch virtual' on Cisco IOS. ([#451](https://github.com/ChartinoLabs/Muninn/pull/451))
- Added parser support for 'show vtp status' on Cisco IOS. ([#452](https://github.com/ChartinoLabs/Muninn/pull/452))
- Added parser support for 'show ipv6 dhcp interface' on Cisco IOS-XE. ([#453](https://github.com/ChartinoLabs/Muninn/pull/453))
- Added parser support for 'show ip bgp vpnv4 all neighbors' on Cisco IOS. ([#454](https://github.com/ChartinoLabs/Muninn/pull/454))
- Added parser support for 'show ipv6 eigrp neighbors' on Cisco IOS-XE. ([#455](https://github.com/ChartinoLabs/Muninn/pull/455))
- Added parser support for 'show platform packet-trace summary' on Cisco IOS-XE. ([#456](https://github.com/ChartinoLabs/Muninn/pull/456))
- Added parser support for 'show platform integrity sign' on Cisco IOS-XE. ([#457](https://github.com/ChartinoLabs/Muninn/pull/457))
- Added parser support for `show platform packet-trace all` on Cisco IOS-XE. ([#458](https://github.com/ChartinoLabs/Muninn/pull/458))
- Added parser support for `show platform packet-trace statistics` on Cisco IOS-XE. ([#459](https://github.com/ChartinoLabs/Muninn/pull/459))
- Added parser support for 'show platform sudi pki' on Cisco IOS-XE. ([#460](https://github.com/ChartinoLabs/Muninn/pull/460))
- Added parser support for 'ping' on Cisco IOS. ([#461](https://github.com/ChartinoLabs/Muninn/pull/461))
- Added parser support for 'show platform software meraki-service' on Cisco IOS-XE. ([#462](https://github.com/ChartinoLabs/Muninn/pull/462))
- Added parser support for 'show bfd neighbors' on Cisco NX-OS. ([#463](https://github.com/ChartinoLabs/Muninn/pull/463))
- Added parser support for 'show interface brief' on Cisco NX-OS. ([#464](https://github.com/ChartinoLabs/Muninn/pull/464))
- Added parser support for 'show interface snmp-ifindex' on Cisco NX-OS. ([#465](https://github.com/ChartinoLabs/Muninn/pull/465))
- Added parser support for 'show interface switchport' on Cisco NX-OS. ([#466](https://github.com/ChartinoLabs/Muninn/pull/466))
- Added parser support for 'show interface capabilities' on Cisco NX-OS. ([#467](https://github.com/ChartinoLabs/Muninn/pull/467))
- Added parser support for 'show interface transceiver' on Cisco NX-OS. ([#468](https://github.com/ChartinoLabs/Muninn/pull/468))
- Added parser support for 'show interface description' on Cisco NX-OS. ([#469](https://github.com/ChartinoLabs/Muninn/pull/469))
- Added parser support for 'show logging onboard rp active message detail' on Cisco IOS-XE. ([#470](https://github.com/ChartinoLabs/Muninn/pull/470))
- Added parser support for 'show license usage' on Cisco NX-OS. ([#471](https://github.com/ChartinoLabs/Muninn/pull/471))
- Added parser support for 'show logging onboard rp active counter detail' on Cisco IOS-XE. ([#472](https://github.com/ChartinoLabs/Muninn/pull/472))
- Added parser support for 'show logging onboard rp active clilog detail' on Cisco IOS-XE. ([#473](https://github.com/ChartinoLabs/Muninn/pull/473))
- Added parser support for 'show logging onboard rp active environment detail' on Cisco IOS-XE. ([#474](https://github.com/ChartinoLabs/Muninn/pull/474))
- Added parser support for 'show spanning-tree root' on Cisco NX-OS. ([#475](https://github.com/ChartinoLabs/Muninn/pull/475))
- Added parser support for 'show bgp vrf all all neighbors' on Cisco NX-OS. ([#477](https://github.com/ChartinoLabs/Muninn/pull/477))
- Added parser support for 'traceroute' on Cisco IOS. ([#478](https://github.com/ChartinoLabs/Muninn/pull/478))
- Added parser support for 'show bfd neighbors details' on Cisco IOS. ([#479](https://github.com/ChartinoLabs/Muninn/pull/479))
- Added parser support for 'show bootvar' on Cisco IOS-XE. ([#480](https://github.com/ChartinoLabs/Muninn/pull/480))
- Added parser support for 'show cdp' on Cisco IOS-XE. ([#481](https://github.com/ChartinoLabs/Muninn/pull/481))
- Added parser support for 'show cloud-mgmt' on Cisco IOS-XE. ([#482](https://github.com/ChartinoLabs/Muninn/pull/482))
- Added parser support for 'show bgp vrf all all nexthop-database' on Cisco NX-OS. ([#483](https://github.com/ChartinoLabs/Muninn/pull/483))
- Added parser support for 'show crypto pki certificates' on Cisco IOS. ([#484](https://github.com/ChartinoLabs/Muninn/pull/484))
- Added parser support for 'show esmc' on Cisco IOS-XE. ([#485](https://github.com/ChartinoLabs/Muninn/pull/485))
- Added parser support for 'show graceful-reload' on Cisco IOS-XE. ([#486](https://github.com/ChartinoLabs/Muninn/pull/486))
- Added parser support for 'show ip nat translations' on Cisco IOS. ([#487](https://github.com/ChartinoLabs/Muninn/pull/487))
- Added parser support for 'show ip dhcp binding' on Cisco IOS. ([#488](https://github.com/ChartinoLabs/Muninn/pull/488))
- Added parser support for 'show crypto session detail' on Cisco IOS. ([#489](https://github.com/ChartinoLabs/Muninn/pull/489))
- Added parser support for 'show mpls l2transport vc' on Cisco IOS. ([#490](https://github.com/ChartinoLabs/Muninn/pull/490))
- Added parser support for 'show ipv6 interface brief' on Cisco IOS. ([#491](https://github.com/ChartinoLabs/Muninn/pull/491))
- Added parser support for 'show meraki' on Cisco IOS-XE. ([#492](https://github.com/ChartinoLabs/Muninn/pull/492))
- Added parser support for 'show port-security interface' on Cisco IOS. ([#493](https://github.com/ChartinoLabs/Muninn/pull/493))
- Added parser support for 'show stackwise-virtual' on Cisco IOS-XE. ([#494](https://github.com/ChartinoLabs/Muninn/pull/494))
- Added parser support for 'show vtemplate' on Cisco IOS-XE. ([#495](https://github.com/ChartinoLabs/Muninn/pull/495))
- Added parser support for 'dir' on Cisco NX-OS. ([#496](https://github.com/ChartinoLabs/Muninn/pull/496))
- Added parser support for 'show vpdn' on Cisco IOS-XE. ([#497](https://github.com/ChartinoLabs/Muninn/pull/497))
- Added parser support for 'show table-map' on Cisco IOS-XE. ([#498](https://github.com/ChartinoLabs/Muninn/pull/498))
- Added parser support for 'show ip dhcp snooping statistics' on Cisco IOS-XE. ([#499](https://github.com/ChartinoLabs/Muninn/pull/499))
- Added parser support for 'show ipv6 eigrp interfaces detail' on Cisco IOS-XE (reuses existing IPv4 EIGRP interfaces detail parser). ([#500](https://github.com/ChartinoLabs/Muninn/pull/500))
- Added parser support for 'show platform hardware throughput level' on Cisco IOS-XE. ([#501](https://github.com/ChartinoLabs/Muninn/pull/501))
- Added parser support for 'show platform hardware authentication status' on Cisco IOS-XE. ([#502](https://github.com/ChartinoLabs/Muninn/pull/502))
- Added parser support for 'show ipv6 eigrp neighbors detail' on Cisco IOS-XE. ([#503](https://github.com/ChartinoLabs/Muninn/pull/503))
- Added parser support for 'show platform hardware throughput crypto' on Cisco IOS-XE. ([#504](https://github.com/ChartinoLabs/Muninn/pull/504))
- Added parser support for 'show platform software dns-umbrella statistics' on Cisco IOS-XE. ([#505](https://github.com/ChartinoLabs/Muninn/pull/505))
- Added parser support for 'show platform software dpidb index' on Cisco IOS-XE. ([#506](https://github.com/ChartinoLabs/Muninn/pull/506))
- Added parser support for 'show platform nat translations active' on Cisco IOS-XE. ([#507](https://github.com/ChartinoLabs/Muninn/pull/507))
- Added parser support for 'show platform software audit ruleset' on Cisco IOS-XE. ([#508](https://github.com/ChartinoLabs/Muninn/pull/508))
- Added parser support for 'show platform software nat ipalias' on Cisco IOS-XE. ([#511](https://github.com/ChartinoLabs/Muninn/pull/511))
- Added parser support for 'show platform software audit summary' on Cisco IOS-XE. ([#512](https://github.com/ChartinoLabs/Muninn/pull/512))
- Added parser support for 'show platform software infractructure inject' on Cisco IOS-XE. ([#513](https://github.com/ChartinoLabs/Muninn/pull/513))
- Added parser support for 'show platform software yang-management process' on Cisco IOS-XE. ([#514](https://github.com/ChartinoLabs/Muninn/pull/514))
- Added parser support for 'show platform software multicast stats' on Cisco IOS-XE. ([#515](https://github.com/ChartinoLabs/Muninn/pull/515))
- Added parser support for `show aliases` on IOS. ([#516](https://github.com/ChartinoLabs/Muninn/pull/516))
- Added parser for `show redundancy config-sync failures mcl` on IOS-XE. ([#517](https://github.com/ChartinoLabs/Muninn/pull/517))
- [#518](https://github.com/ChartinoLabs/Muninn/pull/518), [#531](https://github.com/ChartinoLabs/Muninn/pull/531), [#534](https://github.com/ChartinoLabs/Muninn/pull/534)
- Added parser support for `show access-session` on IOS. ([#519](https://github.com/ChartinoLabs/Muninn/pull/519))
- Added parser support for 'show platform sudi certificate sign' on Cisco IOS-XE. ([#520](https://github.com/ChartinoLabs/Muninn/pull/520))
- Added parser support for `show endpoint-tracker` on IOS with results grouped by interface and tracker. ([#521](https://github.com/ChartinoLabs/Muninn/pull/521))
- Added parser for `show ipv6 interface brief` on NX-OS. ([#522](https://github.com/ChartinoLabs/Muninn/pull/522))
- Added parser support for `show archive` on IOS. ([#523](https://github.com/ChartinoLabs/Muninn/pull/523))
- Added `show mac-address-table` command alias for IOS and IOS-XE. ([#524](https://github.com/ChartinoLabs/Muninn/pull/524))
- Added parser for `show interface transceiver details` on NX-OS with transceiver identification and DOM diagnostic readings. ([#525](https://github.com/ChartinoLabs/Muninn/pull/525))
- Added parser support for `show tacacs` on IOS. ([#526](https://github.com/ChartinoLabs/Muninn/pull/526))
- Added parser support for 'show users' on Cisco IOS. ([#527](https://github.com/ChartinoLabs/Muninn/pull/527))
- Added parser support for 'show object-group' on Cisco IOS. ([#528](https://github.com/ChartinoLabs/Muninn/pull/528))
- Added parser support for IOS `show authentication sessions method details`. ([#529](https://github.com/ChartinoLabs/Muninn/pull/529))
- Added parser support for `show vlans` on IOS. ([#530](https://github.com/ChartinoLabs/Muninn/pull/530))
- Added parser support for 'show caller summary' on Cisco IOS-XE. ([#532](https://github.com/ChartinoLabs/Muninn/pull/532))
- Added parser for `show avb domain` on IOS-XE. ([#533](https://github.com/ChartinoLabs/Muninn/pull/533))
- Added parser for `show bgp vrf all ipv4 unicast detail` on NX-OS. ([#535](https://github.com/ChartinoLabs/Muninn/pull/535))
- Added parser for `show interface status` on IOS-XE and IOS. ([#539](https://github.com/ChartinoLabs/Muninn/pull/539))
- Added parser support for IOS-XE `show ip ospf database`. ([#540](https://github.com/ChartinoLabs/Muninn/pull/540))
- Added IOS-XE parser coverage for control-plane, access-layer, and hardware telemetry workflows, including `show ip interface brief`, `show ip vrf`, `show ip ospf neighbor`, `show ip dhcp snooping binding`, `show mac address-table dynamic`, `show macsec summary`, `show mpls forwarding-table summary`, and platform-focused commands such as `show platform software fed ip mfib count`, `show platform usb status`, `show standby delay`, and `show privilege`.
- Added broad NX-OS parser coverage across L2/L3 operations, neighbor discovery, and data-center feature sets, including `show ip route`, `show ipv6 route`, `show ip arp`, `show ip bgp`, `show ip bgp summary`, `show ip bgp neighbors`, `show cdp neighbors`, `show lldp neighbors`, `show interface status`, `show port-channel summary`, `show vpc`, `show hsrp all`, and additional operational commands such as `show environment`, `show version`, `show track`, and `show vlan` variants.
- Added foundational IOS parser coverage for switching, routing, and platform visibility commands, including `show interfaces`, `show ip route`, `show ip arp`, `show ip ospf interface`, `show ipv6 route`, `show mac address-table`, `show spanning-tree`, `show cdp neighbors`, `show lldp neighbors`, and core operational outputs such as `show version`, `show inventory`, `show logging`, and `show platform`.

### Fixed Parsers

- Fixed duplicate registration of 'show bgp vrf all all nexthop-database' on Cisco NX-OS that caused test collection to fail. ([#538](https://github.com/ChartinoLabs/Muninn/pull/538))
- Fixed 'show ip vrf' parser on IOS-XE failing on live device output due to leading whitespace in VRF name column. ([#542](https://github.com/ChartinoLabs/Muninn/pull/542))

### Core Features

- Added local parser overlays with configurable execution policy and fallback behavior, including local-first, centralized-first, and local-only modes. ([#1](https://github.com/ChartinoLabs/Muninn/pull/1))
- Added a centralized configuration system that loads from API overrides, environment variables, and `pyproject.toml` with deterministic source precedence. ([#68](https://github.com/ChartinoLabs/Muninn/pull/68))
- Added pattern-aware parser routing with literal-first lookup, regex command matching, and ambiguity reporting for overlapping same-source patterns. ([#322](https://github.com/ChartinoLabs/Muninn/pull/322))
- Added metadata tags to parsers via `BaseParser.tags` for feature-based filtering and documentation. Built-in parsers must declare tags; local parsers may omit them. New `ParserInfo` dataclass and `RuntimeRegistry.list_parser_catalog()` method for aggregating parser metadata. ([#537](https://github.com/ChartinoLabs/Muninn/pull/537))

### Breaking Changes

- Replaced module-level parsing and configuration globals with an explicit `MuninnRuntime` API; consumers should instantiate `MuninnRuntime` and call `runtime.parse(...)`. ([#1](https://github.com/ChartinoLabs/Muninn/pull/1))

### Internal

- Added Towncrier-based changelog management with typed change fragments and release build instructions. ([#64](https://github.com/ChartinoLabs/Muninn/pull/64))
- Improved parser typing compatibility with newer `ty` releases. ([#71](https://github.com/ChartinoLabs/Muninn/pull/71))
- Extracted common regex patterns (IPv4 address, MAC address, table separators) into shared ``muninn.patterns`` module and refactored 44 parsers to use them. ([#536](https://github.com/ChartinoLabs/Muninn/pull/536))
- Aligned pre-commit xenon thresholds with CI (``--max-absolute B --max-average A``) and scoped to ``src/``. ([#541](https://github.com/ChartinoLabs/Muninn/pull/541))
- Add tag-based PyPI publishing workflow with dynamic versioning (hatch-vcs) and rename PyPI package to ``muninn-parsers``. ([#543](https://github.com/ChartinoLabs/Muninn/pull/543))
- Documented parser registration rules for literal commands, named-group regex routing, template generation, and regex testing guidance.
