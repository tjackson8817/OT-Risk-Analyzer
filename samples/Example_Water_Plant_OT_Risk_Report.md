# OT Network Risk Assessment Report

*Generated: 2026-11-22T22:21:06Z*

**Inputs analyzed:**
- PCAP: `/home/claude/ra_src/run/example_water_plant.pcap`
- Nmap XML: `/home/claude/ra_src/run/example_water_plant_nmap.xml`

> This report is a fast-triage tool, not a certified ICS security assessment. Validate every finding before acting on it, especially before restricting or changing anything on a live production OT network.

## Executive Summary

This assessment analyzed a packet capture of 50 packets and an Nmap scan of 8 host(s) from an OT/ICS network and identified 38 distinct risk finding(s): 8 Critical, 25 High, 5 Medium, and 0 Low severity. The most represented impact categories are Integrity, Availability, Confidentiality, indicating the findings skew toward risks that could directly affect physical process safety and availability rather than purely IT-style confidentiality concerns.

Specifically, the capture contains 6 write/control command(s) observed on the wire; 1 device restart/stop command(s) observed; 2 instance(s) of an OT-associated host reaching an external/internet address; 5 IEC 61850 GOOSE (protection/trip) frame(s).

The Nmap scan found 6 host(s) exposing both OT protocols and general-purpose IT services on the same device -- these converged hosts represent the highest-value targets for an attacker moving from IT to OT and should be segmented as a priority.

Priority should go to the 33 Critical/High severity item(s) in the risk register below, particularly any involving Safety or Availability impact, before addressing Medium/Low findings. This report is a fast-triage tool and does not replace a certified ICS security assessment; validate each finding against your asset inventory and change records before acting.

## Summary

- Total risks identified: **38**
  - Critical: 8
  - High: 25
  - Medium: 5

### PCAP Overview
- Packets analyzed: 50
- OT protocol traffic observed: {'Modbus/TCP': 33, 'DNP3': 2, 'EtherNet/IP (CIP explicit messaging)': 2, 'BACnet/IP': 2, 'OPC UA': 1, 'SNMP': 1, 'S7comm / ISO-TSAP (Siemens S7, or ICCP/TASE.2 / IEC 61850 MMS)': 1}
- Ethertype-based OT protocols observed: {'PROFINET frames': 1, 'IEC 61850 GOOSE frames': 5}
- External/internet egress events from OT hosts: 2

### Nmap Overview
- Hosts scanned: 8
  - 10.10.20.10 (Rockwell Automation embedded): 44818/EtherNet-IP-2, 80/http, 4840/opcua-tcp
  - 10.10.20.11 (Siemens SIMATIC embedded): 102/iso-tsap, 80/http
  - 10.10.20.12 (Linux 4.x (embedded)): 502/modbus, 23/telnet, 80/http
  - 10.10.20.20 (embedded): 20000/dnp, 161/snmp
  - 10.10.20.30 (embedded): 47808/bacnet, 23/telnet
  - 10.10.20.6 (Microsoft Windows 10): 3389/ms-wbt-server, 445/microsoft-ds, 44818/EtherNet-IP-2
  - 10.10.20.40 (Microsoft Windows Server 2016): 4840/opcua-tcp, 445/microsoft-ds, 3389/ms-wbt-server, 21/ftp
  - 10.10.20.5 (Microsoft Windows 10): 3389/ms-wbt-server, 5900/vnc

## Prioritized Risk Register

| # | Risk | Severity | OT Impact | Likelihood | MITRE ATT&CK (ICS) |
|---|------|----------|-----------|------------|---------------------|
| OT-006 | Device restart / STOP / cold-restart commands observed | Critical | Safety, Availability | Medium | T0816 |
| OT-012 | Converged IT/OT host: 10.10.20.10 exposes both OT protocol(s) and general IT services | Critical | Safety, Availability, Integrity, Confidentiality | Medium | T0866, T0886 |
| OT-015 | Converged IT/OT host: 10.10.20.11 exposes both OT protocol(s) and general IT services | Critical | Safety, Availability, Integrity, Confidentiality | Medium | T0866, T0886 |
| OT-018 | Converged IT/OT host: 10.10.20.12 exposes both OT protocol(s) and general IT services | Critical | Safety, Availability, Integrity, Confidentiality | Medium | T0866, T0886 |
| OT-023 | Converged IT/OT host: 10.10.20.30 exposes both OT protocol(s) and general IT services | Critical | Safety, Availability, Integrity, Confidentiality | Medium | T0866, T0886 |
| OT-026 | Converged IT/OT host: 10.10.20.6 exposes both OT protocol(s) and general IT services | Critical | Safety, Availability, Integrity, Confidentiality | Medium | T0866, T0886 |
| OT-028 | Converged IT/OT host: 10.10.20.40 exposes both OT protocol(s) and general IT services | Critical | Safety, Availability, Integrity, Confidentiality | Medium | T0866, T0886 |
| OT-031 | Potential known vulnerability match on 10.10.20.10:44818 -- CVE-2022-1161 | Critical | Integrity, Availability | Low | -- |
| OT-002 | IEC 61850 GOOSE traffic observed (substation protection/interlocking messaging) | High | Safety, Availability | High | T1692.001 |
| OT-004 | Write/control commands observed on the wire (changes to coils, registers, tags, or setpoints) | High | Safety, Availability, Integrity | High | T1692.001 |
| OT-008 | OPC UA session negotiated with SecurityPolicy = None (no signing or encryption) | High | Confidentiality, Integrity | High | T0842 |
| OT-009 | SNMP with default/well-known community strings observed (public) | High | Confidentiality, Integrity | High | T1694.001 |
| OT-011 | OT/ICS service(s) directly reachable via network scan on 10.10.20.10 | High | Availability, Integrity | High | T0846.001 |
| OT-013 | Cleartext management protocol(s) open on 10.10.20.10 | High | Confidentiality, Integrity | High | T0842 |
| OT-014 | OT/ICS service(s) directly reachable via network scan on 10.10.20.11 | High | Availability, Integrity | High | T0846.001 |
| OT-016 | Cleartext management protocol(s) open on 10.10.20.11 | High | Confidentiality, Integrity | High | T0842 |
| OT-017 | OT/ICS service(s) directly reachable via network scan on 10.10.20.12 | High | Availability, Integrity | High | T0846.001 |
| OT-019 | Cleartext management protocol(s) open on 10.10.20.12 | High | Confidentiality, Integrity | High | T0842 |
| OT-020 | OT/ICS service(s) directly reachable via network scan on 10.10.20.20 | High | Availability, Integrity | High | T0846.001 |
| OT-022 | OT/ICS service(s) directly reachable via network scan on 10.10.20.30 | High | Availability, Integrity | High | T0846.001 |
| OT-024 | Cleartext management protocol(s) open on 10.10.20.30 | High | Confidentiality, Integrity | High | T0842 |
| OT-025 | OT/ICS service(s) directly reachable via network scan on 10.10.20.6 | High | Availability, Integrity | High | T0846.001 |
| OT-027 | OT/ICS service(s) directly reachable via network scan on 10.10.20.40 | High | Availability, Integrity | High | T0846.001 |
| OT-029 | Cleartext management protocol(s) open on 10.10.20.40 | High | Confidentiality, Integrity | High | T0842 |
| OT-005 | Write/control or restart commands observed outside the configured maintenance window (UTC) | High | Safety, Availability, Integrity | Medium | T1692.001, T0816 |
| OT-010 | OT-associated host communicating with external/internet address(es) | High | Confidentiality, Integrity, Availability | Medium | T0885 |
| OT-032 | Potential known vulnerability match on 10.10.20.11:102 -- CVE-2021-37172 | High | Integrity, Availability | Low | -- |
| OT-033 | Potential known vulnerability match on 10.10.20.11:102 -- CVE-2025-24811 | High | Integrity, Availability | Low | -- |
| OT-034 | Potential known vulnerability match on 10.10.20.11:102 -- CVE-2025-24812 | High | Integrity, Availability | Low | -- |
| OT-035 | Potential known vulnerability match on 10.10.20.11:80 -- CVE-2021-37172 | High | Integrity, Availability | Low | -- |
| OT-036 | Potential known vulnerability match on 10.10.20.11:80 -- CVE-2025-24811 | High | Integrity, Availability | Low | -- |
| OT-037 | Potential known vulnerability match on 10.10.20.11:80 -- CVE-2025-24812 | High | Integrity, Availability | Low | -- |
| OT-038 | Potential known vulnerability match on 10.10.20.6:44818 -- CVE-2022-1159 | High | Integrity, Availability | Low | -- |
| OT-001 | Unauthenticated, cleartext OT protocol traffic observed (BACnet/IP, DNP3, EtherNet/IP (CIP), IEC 61850 GOOSE, Modbus/TCP, OPC UA, PROFINET, S7comm) | Medium | Confidentiality, Integrity | High | T0842 |
| OT-003 | PROFINET traffic observed (real-time fieldbus over raw Ethernet) | Medium | Availability, Integrity | Medium | T0842 |
| OT-007 | OT device discovery / broadcast enumeration traffic observed | Medium | Confidentiality | Medium | T0888 |
| OT-021 | SNMP service exposed on 10.10.20.20 | Medium | Confidentiality | Medium | T1694.001 |
| OT-030 | Active scanning risk to fragile OT/ICS devices | Medium | Availability, Safety | Low | T0846.001 |

## Risk Detail & Mitigations

### OT-006: Device restart / STOP / cold-restart commands observed
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability
- **Evidence:** 1 events: [{'protocol': 'DNP3', 'detail': 'Cold Restart', 'src': '10.10.10.77', 'dst': '10.10.20.20', 'time': '2026-11-14T02:13:30Z'}]
- **Mitigation:** Treat any unplanned STOP/restart command as a potential incident. Restrict which hosts may send CPU STOP/START, cold/warm restart, or diagnostic-restart requests; many PLCs support a physical RUN/STOP keyswitch or password lock -- enable it. Alert in real time on these function codes via an ICS-aware monitoring tool.
- **References:** IEC 62443-3-3 SR 3.x, NIST SP 800-82r3 §5, ICS-CERT alerts on unauthorized PLC stop
- **MITRE ATT&CK for ICS:** T0816 (Device Restart/Shutdown)

### OT-012: Converged IT/OT host: 10.10.20.10 exposes both OT protocol(s) and general IT services
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity, Confidentiality
- **Evidence:** OT ports: [44818, 4840]; IT-risk ports also open: ['80/http']
- **Mitigation:** A single host exposing both OT protocols and general-purpose IT services (RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the IT-facing service can lead directly to control of the OT function. Move IT-style remote access behind a jump host with MFA, disable unused services, and place this host in its own tightly scoped zone rather than a flat OT/IT network.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §5.4/§6, Purdue Model segmentation
- **MITRE ATT&CK for ICS:** T0866 (Exploitation of Remote Services), T0886 (Remote Services)

### OT-015: Converged IT/OT host: 10.10.20.11 exposes both OT protocol(s) and general IT services
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity, Confidentiality
- **Evidence:** OT ports: [102]; IT-risk ports also open: ['80/http']
- **Mitigation:** A single host exposing both OT protocols and general-purpose IT services (RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the IT-facing service can lead directly to control of the OT function. Move IT-style remote access behind a jump host with MFA, disable unused services, and place this host in its own tightly scoped zone rather than a flat OT/IT network.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §5.4/§6, Purdue Model segmentation
- **MITRE ATT&CK for ICS:** T0866 (Exploitation of Remote Services), T0886 (Remote Services)

### OT-018: Converged IT/OT host: 10.10.20.12 exposes both OT protocol(s) and general IT services
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity, Confidentiality
- **Evidence:** OT ports: [502]; IT-risk ports also open: ['23/telnet', '80/http']
- **Mitigation:** A single host exposing both OT protocols and general-purpose IT services (RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the IT-facing service can lead directly to control of the OT function. Move IT-style remote access behind a jump host with MFA, disable unused services, and place this host in its own tightly scoped zone rather than a flat OT/IT network.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §5.4/§6, Purdue Model segmentation
- **MITRE ATT&CK for ICS:** T0866 (Exploitation of Remote Services), T0886 (Remote Services)

### OT-023: Converged IT/OT host: 10.10.20.30 exposes both OT protocol(s) and general IT services
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity, Confidentiality
- **Evidence:** OT ports: [47808]; IT-risk ports also open: ['23/telnet']
- **Mitigation:** A single host exposing both OT protocols and general-purpose IT services (RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the IT-facing service can lead directly to control of the OT function. Move IT-style remote access behind a jump host with MFA, disable unused services, and place this host in its own tightly scoped zone rather than a flat OT/IT network.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §5.4/§6, Purdue Model segmentation
- **MITRE ATT&CK for ICS:** T0866 (Exploitation of Remote Services), T0886 (Remote Services)

### OT-026: Converged IT/OT host: 10.10.20.6 exposes both OT protocol(s) and general IT services
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity, Confidentiality
- **Evidence:** OT ports: [44818]; IT-risk ports also open: ['3389/ms-wbt-server', '445/microsoft-ds']
- **Mitigation:** A single host exposing both OT protocols and general-purpose IT services (RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the IT-facing service can lead directly to control of the OT function. Move IT-style remote access behind a jump host with MFA, disable unused services, and place this host in its own tightly scoped zone rather than a flat OT/IT network.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §5.4/§6, Purdue Model segmentation
- **MITRE ATT&CK for ICS:** T0866 (Exploitation of Remote Services), T0886 (Remote Services)

### OT-028: Converged IT/OT host: 10.10.20.40 exposes both OT protocol(s) and general IT services
- **Severity:** Critical  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity, Confidentiality
- **Evidence:** OT ports: [4840]; IT-risk ports also open: ['445/microsoft-ds', '3389/ms-wbt-server', '21/ftp']
- **Mitigation:** A single host exposing both OT protocols and general-purpose IT services (RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the IT-facing service can lead directly to control of the OT function. Move IT-style remote access behind a jump host with MFA, disable unused services, and place this host in its own tightly scoped zone rather than a flat OT/IT network.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §5.4/§6, Purdue Model segmentation
- **MITRE ATT&CK for ICS:** T0866 (Exploitation of Remote Services), T0886 (Remote Services)

### OT-031: Potential known vulnerability match on 10.10.20.10:44818 -- CVE-2022-1161
- **Severity:** Critical  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Rockwell Automation ControlLogix 5580 33.011' matched CVE database keyword(s) for CVE-2022-1161 (CVSS 10.0). Affected Logix controller firmware writes user-readable program code to a separate memory location from the executed compiled code, allowing an attacker to modify one without the other, so an operator sees only normal-looking code. Source: CISA ICSA-22-090-05
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-22-090-05, CVE-2022-1161

### OT-002: IEC 61850 GOOSE traffic observed (substation protection/interlocking messaging)
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Safety, Availability
- **Evidence:** 5 GOOSE frames observed
- **Mitigation:** GOOSE is unauthenticated by default and directly drives protection relay tripping and interlocking logic -- a forged or replayed GOOSE message can cause a mis-trip or prevent a required trip. Isolate GOOSE/SV traffic to its own VLAN restricted to the substation LAN, disable unused subscribers, and where supported adopt IEC 62351-6 GOOSE authentication.
- **References:** IEC 62351-6, IEC 61850-8-1, NIST SP 800-82r3 §6
- **MITRE ATT&CK for ICS:** T1692.001 (Unauthorized Message: Command Message)

### OT-004: Write/control commands observed on the wire (changes to coils, registers, tags, or setpoints)
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Safety, Availability, Integrity
- **Evidence:** 6 write/control events, by protocol: {'Modbus/TCP': 3, 'DNP3': 1, 'BACnet/IP': 1, 'EtherNet/IP (CIP)': 1}. Sample: [{'protocol': 'Modbus/TCP', 'detail': 'Write Single Register', 'src': '10.10.20.5', 'dst': '10.10.20.12', 'time': '2026-11-12T14:01:10Z'}, {'protocol': 'DNP3', 'detail': 'Direct Operate', 'src': '10.10.20.5', 'dst': '10.10.20.20', 'time': '2026-11-12T14:02:00Z'}, {'protocol': 'BACnet/IP', 'src': '10.10.20.5', 'dst': '10.10.20.30', 'time': '2026-11-12T14:05:20Z', 'detail': 'WriteProperty'}, {'protocol': 'Modbus/TCP', 'detail': 'Write Single Register', 'src': '10.10.10.77', 'dst': '10.10.20.12', 'time': '2026-11-14T02:13:00Z'}, {'protocol': 'Modbus/TCP', 'detail': 'Write Multiple Coils', 'src': '10.10.10.77', 'dst': '10.10.20.12', 'time': '2026-11-14T02:13:04Z'}, {'protocol': 'EtherNet/IP (CIP)', 'detail': "Write Tag Service (Rockwell/Logix) -- Tag: 'PumpSpeed_SP'", 'src': '10.10.20.6', 'dst': '10.10.20.10', 'time': '2026-11-14T02:14:30Z'}]
- **Mitigation:** Confirm every write/control source is an authorized engineering workstation or control system, on an approved change window. Implement an allow-list so only specific hosts can send write function codes/services to specific PLCs/RTUs (protocol-aware firewall or ICS IDS enforcement). Log and alert on all control-direction commands; require dual-authorization / change-management approval for production writes.
- **References:** IEC 62443-3-3 SR 2.x (Use Control), NIST SP 800-82r3 §5.6, ISA-62443-2-1
- **MITRE ATT&CK for ICS:** T1692.001 (Unauthorized Message: Command Message)

### OT-008: OPC UA session negotiated with SecurityPolicy = None (no signing or encryption)
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** OPC UA Hello/OpenSecureChannel referencing SecurityPolicy#None observed in capture
- **Mitigation:** Configure the OPC UA server to require Sign or SignAndEncrypt security modes and disable the None security policy entirely. Use certificate-based mutual authentication between clients and the server.
- **References:** OPC 10000-2 (OPC UA Security), NIST SP 800-82r3 §6
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-009: SNMP with default/well-known community strings observed (public)
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** Community strings seen in cleartext: ['public']. Requests (src -> dst, community, PDU): [('10.10.20.5', '10.10.20.20', 'public', 'get')]
- **Mitigation:** Default SNMP v1/v2c community strings allow read (and sometimes write) access to device configuration with no real authentication. Change to unique, non-default strings at minimum, and migrate to SNMPv3 with authentication and encryption.
- **References:** CIS Controls v8 §4, NIST SP 800-82r3 §6
- **MITRE ATT&CK for ICS:** T1694.001 (Insecure Credentials: Default Credentials)

### OT-011: OT/ICS service(s) directly reachable via network scan on 10.10.20.10
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.10: ['44818/EtherNet/IP (CIP explicit messaging)', '4840/OPC UA']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-013: Cleartext management protocol(s) open on 10.10.20.10
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** ['80/http']
- **Mitigation:** Telnet/FTP/plain HTTP transmit credentials and commands in cleartext. Disable these in favor of SSH/SFTP/HTTPS where the device supports it; where legacy equipment cannot be changed, isolate it behind a dedicated firewall and restrict source IPs to a jump host.
- **References:** NIST SP 800-82r3 §6, CIS Controls v8 §4
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-014: OT/ICS service(s) directly reachable via network scan on 10.10.20.11
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.11: ['102/S7comm / ISO-TSAP (Siemens S7, or ICCP/TASE.2 / IEC 61850 MMS)']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-016: Cleartext management protocol(s) open on 10.10.20.11
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** ['80/http']
- **Mitigation:** Telnet/FTP/plain HTTP transmit credentials and commands in cleartext. Disable these in favor of SSH/SFTP/HTTPS where the device supports it; where legacy equipment cannot be changed, isolate it behind a dedicated firewall and restrict source IPs to a jump host.
- **References:** NIST SP 800-82r3 §6, CIS Controls v8 §4
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-017: OT/ICS service(s) directly reachable via network scan on 10.10.20.12
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.12: ['502/Modbus/TCP']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-019: Cleartext management protocol(s) open on 10.10.20.12
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** ['23/telnet', '80/http']
- **Mitigation:** Telnet/FTP/plain HTTP transmit credentials and commands in cleartext. Disable these in favor of SSH/SFTP/HTTPS where the device supports it; where legacy equipment cannot be changed, isolate it behind a dedicated firewall and restrict source IPs to a jump host.
- **References:** NIST SP 800-82r3 §6, CIS Controls v8 §4
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-020: OT/ICS service(s) directly reachable via network scan on 10.10.20.20
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.20: ['20000/DNP3', '161/SNMP']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-022: OT/ICS service(s) directly reachable via network scan on 10.10.20.30
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.30: ['47808/BACnet/IP']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-024: Cleartext management protocol(s) open on 10.10.20.30
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** ['23/telnet']
- **Mitigation:** Telnet/FTP/plain HTTP transmit credentials and commands in cleartext. Disable these in favor of SSH/SFTP/HTTPS where the device supports it; where legacy equipment cannot be changed, isolate it behind a dedicated firewall and restrict source IPs to a jump host.
- **References:** NIST SP 800-82r3 §6, CIS Controls v8 §4
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-025: OT/ICS service(s) directly reachable via network scan on 10.10.20.6
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.6: ['44818/EtherNet/IP (CIP explicit messaging)']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-027: OT/ICS service(s) directly reachable via network scan on 10.10.20.40
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Availability, Integrity
- **Evidence:** Open OT ports on 10.10.20.40: ['4840/OPC UA']
- **Mitigation:** Confirm this host should be reachable from wherever the scan originated. OT protocol ports should generally not be reachable from IT networks or the internet. Apply firewall rules restricting access to known engineering workstations/SCADA servers only, per IEC 62443 zone/conduit design.
- **References:** IEC 62443-3-2/3-3, NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)

### OT-029: Cleartext management protocol(s) open on 10.10.20.40
- **Severity:** High  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** ['21/ftp']
- **Mitigation:** Telnet/FTP/plain HTTP transmit credentials and commands in cleartext. Disable these in favor of SSH/SFTP/HTTPS where the device supports it; where legacy equipment cannot be changed, isolate it behind a dedicated firewall and restrict source IPs to a jump host.
- **References:** NIST SP 800-82r3 §6, CIS Controls v8 §4
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-005: Write/control or restart commands observed outside the configured maintenance window (UTC)
- **Severity:** High  |  **Likelihood:** Medium  |  **OT Impact:** Safety, Availability, Integrity
- **Evidence:** 4 event(s) outside window (start_hour=18, end_hour=6 UTC, flag_weekends=True). Sample: [{'protocol': 'Modbus/TCP', 'detail': 'Write Single Register', 'src': '10.10.10.77', 'dst': '10.10.20.12', 'time': '2026-11-14T02:13:00Z'}, {'protocol': 'Modbus/TCP', 'detail': 'Write Multiple Coils', 'src': '10.10.10.77', 'dst': '10.10.20.12', 'time': '2026-11-14T02:13:04Z'}, {'protocol': 'EtherNet/IP (CIP)', 'detail': "Write Tag Service (Rockwell/Logix) -- Tag: 'PumpSpeed_SP'", 'src': '10.10.20.6', 'dst': '10.10.20.10', 'time': '2026-11-14T02:14:30Z'}, {'protocol': 'DNP3', 'detail': 'Cold Restart', 'src': '10.10.10.77', 'dst': '10.10.20.20', 'time': '2026-11-14T02:13:30Z'}]
- **Mitigation:** Control changes outside a defined maintenance window are a strong indicator of either an emergency response, an unauthorized change, or a compromised source. Cross-reference against the change-management log; if unexplained, treat as a potential incident. Adjust the off_hours window in the tool's config to match your actual maintenance schedule (values are UTC).
- **References:** IEC 62443-2-1 (change management), NIST SP 800-82r3 §5.6
- **MITRE ATT&CK for ICS:** T1692.001 (Unauthorized Message: Command Message), T0816 (Device Restart/Shutdown)

### OT-010: OT-associated host communicating with external/internet address(es)
- **Severity:** High  |  **Likelihood:** Medium  |  **OT Impact:** Confidentiality, Integrity, Availability
- **Evidence:** [{'ot_host': '10.10.20.40', 'external_ip': '8.8.8.8', 'protocol': 'DNS'}, {'ot_host': '10.10.20.40', 'external_ip': '52.14.88.201', 'protocol': 'HTTPS'}]
- **Mitigation:** OT devices and their directly-communicating hosts generally should not need direct internet access. Verify each destination is expected (e.g. an approved NTP pool); unexplained DNS/HTTP/HTTPS egress from an OT-adjacent host can indicate malware callback (C2), unauthorized software, or a misconfigured firewall rule. Restrict outbound access from the OT zone to an explicit allow-list via an OT-DMZ firewall.
- **References:** IEC 62443-3-2 (zones/conduits), NIST SP 800-82r3 §6.2
- **MITRE ATT&CK for ICS:** T0885 (Commonly Used Port)

### OT-032: Potential known vulnerability match on 10.10.20.11:102 -- CVE-2021-37172
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Siemens SIMATIC S7-1200 V4.5' matched CVE database keyword(s) for CVE-2021-37172 (CVSS 8.1). Affected S7-1200 CPU family devices fail to authenticate against configured passwords when provisioned using TIA Portal v13, allowing an attacker using TIA Portal v13+ to bypass authentication and download arbitrary programs to the PLC. Source: CISA ICSA-21-222-09 (Update A)
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-21-222-09 (Update A), CVE-2021-37172

### OT-033: Potential known vulnerability match on 10.10.20.11:102 -- CVE-2025-24811
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Siemens SIMATIC S7-1200 V4.5' matched CVE database keyword(s) for CVE-2025-24811 (CVSS 7.5). Affected S7-1200 CPU 1214C devices do not correctly process certain specially crafted packets sent to Port 80/TCP, allowing an unauthenticated attacker to cause a denial of service. Source: CISA ICSA-25-044-01
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-25-044-01, CVE-2025-24811

### OT-034: Potential known vulnerability match on 10.10.20.11:102 -- CVE-2025-24812
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Siemens SIMATIC S7-1200 V4.5' matched CVE database keyword(s) for CVE-2025-24812 (CVSS 7.5). Affected S7-1200 CPU 1214C devices do not correctly process certain specially crafted packets sent to Port 102/TCP, allowing an attacker to cause a denial of service. Source: CISA ICSA-25-044-01
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-25-044-01, CVE-2025-24812

### OT-035: Potential known vulnerability match on 10.10.20.11:80 -- CVE-2021-37172
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Siemens S7-1200 web server' matched CVE database keyword(s) for CVE-2021-37172 (CVSS 8.1). Affected S7-1200 CPU family devices fail to authenticate against configured passwords when provisioned using TIA Portal v13, allowing an attacker using TIA Portal v13+ to bypass authentication and download arbitrary programs to the PLC. Source: CISA ICSA-21-222-09 (Update A)
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-21-222-09 (Update A), CVE-2021-37172

### OT-036: Potential known vulnerability match on 10.10.20.11:80 -- CVE-2025-24811
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Siemens S7-1200 web server' matched CVE database keyword(s) for CVE-2025-24811 (CVSS 7.5). Affected S7-1200 CPU 1214C devices do not correctly process certain specially crafted packets sent to Port 80/TCP, allowing an unauthenticated attacker to cause a denial of service. Source: CISA ICSA-25-044-01
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-25-044-01, CVE-2025-24811

### OT-037: Potential known vulnerability match on 10.10.20.11:80 -- CVE-2025-24812
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Siemens S7-1200 web server' matched CVE database keyword(s) for CVE-2025-24812 (CVSS 7.5). Affected S7-1200 CPU 1214C devices do not correctly process certain specially crafted packets sent to Port 102/TCP, allowing an attacker to cause a denial of service. Source: CISA ICSA-25-044-01
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-25-044-01, CVE-2025-24812

### OT-038: Potential known vulnerability match on 10.10.20.6:44818 -- CVE-2022-1159
- **Severity:** High  |  **Likelihood:** Low  |  **OT Impact:** Integrity, Availability
- **Evidence:** Nmap-reported service/version 'Studio 5000 Logix Designer 32.00' matched CVE database keyword(s) for CVE-2022-1159 (CVSS 7.7). An attacker with administrator access on a workstation running Studio 5000 Logix Designer could inject controller code undetectable to a user. Source: CISA ICSA-22-090-07
- **Mitigation:** This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify the exact affected version range against the source advisory before acting. If confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, and prioritize based on exploitability and exposure (is this port reachable beyond the engineering LAN?).
- **References:** CISA ICSA-22-090-07, CVE-2022-1159

### OT-001: Unauthenticated, cleartext OT protocol traffic observed (BACnet/IP, DNP3, EtherNet/IP (CIP), IEC 61850 GOOSE, Modbus/TCP, OPC UA, PROFINET, S7comm)
- **Severity:** Medium  |  **Likelihood:** High  |  **OT Impact:** Confidentiality, Integrity
- **Evidence:** 42 packets across protocols: {'Modbus/TCP': 33, 'DNP3': 2, 'EtherNet/IP (CIP explicit messaging)': 2, 'BACnet/IP': 2, 'OPC UA': 1, 'SNMP': 1, 'S7comm / ISO-TSAP (Siemens S7, or ICCP/TASE.2 / IEC 61850 MMS)': 1}
- **Mitigation:** These protocols have no built-in authentication or encryption by design. Segment OT traffic behind protocol-aware firewalls (IEC 62443 zones/conduits), restrict which hosts may originate traffic to these ports via ACLs, and where supported migrate to secured variants (DNP3 Secure Authentication, OPC UA with signing+encryption, S7 with TLS on newer CPUs, BACnet/SC, IEC 62351-6 secure GOOSE).
- **References:** IEC 62443-3-3, NIST SP 800-82r3 §6, NSA/CISA ICS/OT security advisories
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-003: PROFINET traffic observed (real-time fieldbus over raw Ethernet)
- **Severity:** Medium  |  **Likelihood:** Medium  |  **OT Impact:** Availability, Integrity
- **Evidence:** 1 PROFINET frames observed
- **Mitigation:** PROFINET RT/DCP has no built-in authentication and runs directly over Ethernet (bypassing IP-layer ACLs). Enforce segmentation at the switch/VLAN level, disable DCP set/response on ports facing untrusted segments, and use PROFINET Security Class 3 devices where available.
- **References:** PI PROFINET Security Guideline, NIST SP 800-82r3 §6
- **MITRE ATT&CK for ICS:** T0842 (Network Sniffing)

### OT-007: OT device discovery / broadcast enumeration traffic observed
- **Severity:** Medium  |  **Likelihood:** Medium  |  **OT Impact:** Confidentiality
- **Evidence:** {'EtherNet/IP ListIdentity': 1, 'BACnet/IP Who-Is/Who-Has': 1, 'PROFINET DCP': 1}
- **Mitigation:** Broadcast discovery is normal for engineering tools but is also the first step of reconnaissance. Confirm the source is an authorized engineering/BAS workstation. Restrict discovery broadcasts to a management VLAN and monitor discovery volume for spikes.
- **References:** IEC 62443-3-3, BACnet Secure Connect (BACnet/SC) guidance
- **MITRE ATT&CK for ICS:** T0888 (Remote System Information Discovery)

### OT-021: SNMP service exposed on 10.10.20.20
- **Severity:** Medium  |  **Likelihood:** Medium  |  **OT Impact:** Confidentiality
- **Evidence:** SNMP open on 10.10.20.20 (product/version: net-snmp v2c)
- **Mitigation:** Verify SNMP version and community strings (cross-reference with PCAP findings if available). Restrict SNMP to a management VLAN and migrate to SNMPv3.
- **References:** NIST SP 800-82r3 §6
- **MITRE ATT&CK for ICS:** T1694.001 (Insecure Credentials: Default Credentials)

### OT-030: Active scanning risk to fragile OT/ICS devices
- **Severity:** Medium  |  **Likelihood:** Low  |  **OT Impact:** Availability, Safety
- **Evidence:** General methodology caveat -- applies whenever intrusive Nmap scans (service/version detection, OS fingerprinting, scripts) are run against live OT devices.
- **Mitigation:** Many PLCs/RTUs run minimal TCP/IP stacks and have crashed or entered fail states from routine scans (SYN floods, malformed probes, aggressive -sV/-A). Prefer passive PCAP-based asset discovery for production OT networks; if active scanning is required, use ICS-aware tools/rate-limited scans, get change-management approval, scan during a maintenance window, and have rollback/restart procedures ready.
- **References:** NIST SP 800-82r3 §5.4, SANS ICS security guidance on active scanning
- **MITRE ATT&CK for ICS:** T0846.001 (Remote System Discovery: Port Scan)
