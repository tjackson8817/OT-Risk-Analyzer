# OT Risk Analyzer (v3.1)

Analyzes a PCAP (the kind you'd capture/open in Wireshark) and/or an Nmap XML
scan of an OT/ICS network, then produces a **prioritized risk register with
mitigations** — as Markdown, JSON, CSV, and a shareable PDF — plus an
executive summary, MITRE ATT&CK for ICS mappings, and optional CVE
correlation.

## What's new in v3.1 (November 2026)

Fixes found by testing against realistic multi-vendor plant captures:

- **S7 PLC STOP is now detected.** The S7comm parser now walks the TPKT/COTP headers properly, so STOP commands in real captures are reported. It also reports PLC START (PI-Service `P_PROGRAM`), program/block download and block insert/delete.
- **SNMP community strings are now reported.** Previously they were never seen in real captures, because scapy decodes SNMP itself. Any v1/v2c community string is now read from the packet. Defaults (public, private and similar) raise the severity, and SNMP SET requests are called out.
- **No more double counting.** Modbus write and diagnostic replies, DNP3 outstation responses, and IEC 104 confirmations (ActCon/ActTerm) are no longer counted as extra commands. Only the request counts.
- **Fewer false "multiple masters" alerts.** Devices that only reply, such as EtherNet/IP I/O adapters, BACnet devices answering or announcing themselves, and UDP peers using the same port, are no longer counted as masters.
- **New detections:** BACnet ReinitializeDevice and DeviceCommunicationControl, IEC 104 reset-process commands, IEC 104 commands with time tags (types 58-64), and the BACnet WritePropertyMultiple service code (corrected from 24 to 16).
- **Per-port talker thresholds:** safety-system engineering traffic (Triconex TriStation, UDP 1502) is flagged as soon as a second host talks to it. Other ports can be tuned with `multi_talker_threshold_by_port`.

## Setup

```bash
pip install scapy --break-system-packages
pip install cryptography --break-system-packages   # optional: OPC UA cert expiry/self-signed checks
pip install reportlab --break-system-packages       # optional: PDF report
```
(On Windows, drop `--break-system-packages`: just `pip install scapy` etc.)

## Usage

```bash
# Both inputs, all four output formats (md/json/csv/pdf)
python3 ot_risk_analyzer.py --pcap capture.pcap --nmap-xml scan.xml --out-prefix ot_risk_report

# Correlate Nmap product/version strings against a CVE database
python3 ot_risk_analyzer.py --nmap-xml scan.xml --cve-db example_cve_db.json

# Extend ports/thresholds without touching the source
python3 ot_risk_analyzer.py --pcap capture.pcap --config myconfig.json

# Save today's traffic/assets as a baseline, then compare a later run against it
python3 ot_risk_analyzer.py --pcap normal_day.pcap --nmap-xml scan.xml --baseline-out baseline.json
python3 ot_risk_analyzer.py --pcap this_week.pcap --nmap-xml new_scan.xml --baseline-in baseline.json

# Skip PDF generation (e.g. reportlab not installed, or you just don't want it)
python3 ot_risk_analyzer.py --pcap capture.pcap --no-pdf
```

Outputs, all sharing `--out-prefix`:
- **`<out-prefix>.md`** — readable report with an executive summary up top
- **`<out-prefix>.json`** — machine-parseable risk register
- **`<out-prefix>.csv`** — spreadsheet-friendly table, with blank **Status /
  Owner / Due Date** columns you can fill in to track remediation
- **`<out-prefix>.pdf`** — formatted, shareable version with a color-coded
  severity table (needs `reportlab`; skipped with a note if not installed)

## Config file (`--config`, optional JSON)

```json
{
  "extra_ot_ports": {"20547": "My Vendor Protocol"},
  "extra_it_risk_ports": {"3306": "MySQL", "5432": "PostgreSQL"},
  "multi_talker_threshold": 2,
  "multi_talker_threshold_by_port": {"1502": 1, "20000": 1},
  "broadcast_threshold": 200,
  "off_hours": {"start_hour": 18, "end_hour": 6, "flag_weekends": true}
}
```
All fields optional; anything omitted falls back to the built-in default.
- `extra_ot_ports` / `extra_it_risk_ports`: add vendor- or site-specific ports.
- `multi_talker_threshold`: distinct source IPs on one OT port before it's
  flagged as a master/slave-pattern violation.
- `multi_talker_threshold_by_port`: the same limit for specific ports, for
  example `{"20000": 1}` if DNP3 should only ever have one master. TriStation
  (1502) defaults to 1.
- `broadcast_threshold`: broadcast packet count before flagging as excessive.
- `off_hours`: maintenance window in **UTC** — writes/restarts outside it
  get flagged.

## CVE database (`--cve-db`, optional JSON, see `example_cve_db.json`)

```json
[
  {
    "product_keywords": ["logix designer", "studio 5000"],
    "cve": "CVE-2022-1159",
    "cvss": 7.7,
    "severity": "High",
    "summary": "Short, factual description.",
    "source": "CISA ICSA-22-090-07"
  }
]
```
Matching is a **case-insensitive substring match** against each open port's
Nmap `product`/`version` string — not a full CPE/version-range matcher.
Treat matches as leads to verify against the source advisory, not confirmed
findings (the tool says this in every CVE-matched risk's mitigation text
too). The shipped `example_cve_db.json` has a handful of real, verified
entries (Rockwell Logix/Studio 5000, Siemens SIMATIC S7-1200) pulled from
CISA ICS advisories, to demonstrate the format — extend it yourself from
CISA (`cisa.gov/news-events/cybersecurity-advisories`), NVD, or vendor PSIRT
bulletins for your actual asset inventory. This tool does not query the
internet for CVE data; it only matches against what you supply.

## What it looks for

**From the PCAP:**
- Cleartext/unauthenticated OT protocol traffic (Modbus/TCP, DNP3, S7comm,
  BACnet/IP, IEC 60870-5-104, EtherNet/IP, OPC UA, PROFINET, EtherCAT,
  IEC 61850 GOOSE/Sampled Values)
- Write/control commands — Modbus write coil/register, DNP3 Select/Operate/
  Direct Operate, BACnet WriteProperty/WritePropertyMultiple, IEC 104 command
  ASDUs (with and without time tags), S7 program/block download, and
  EtherNet/IP CIP writes (Rockwell/Logix Write Tag Service, generic
  Set_Attribute services) — **now with CIP EPATH decoding**, so a Logix
  write shows the actual tag name (e.g. `Tag: 'MotorSpeed'`) or
  class/instance/attribute for generic CIP objects, not just the service name
- PLC/RTU restart or STOP commands — S7 STOP/START, DNP3 cold/warm restart,
  Modbus Restart Communications, BACnet ReinitializeDevice /
  DeviceCommunicationControl, IEC 104 reset process
- Off-hours control activity outside your configured maintenance window
- Discovery/broadcast enumeration (BACnet Who-Is, EtherNet/IP ListIdentity,
  PROFINET DCP identify)
- More than N distinct hosts talking to the same OT device/port
- OPC UA sessions with no security policy, plus certificate inspection
  (expired/self-signed, when `cryptography` is installed)
- SNMP v1/v2c community strings sent in cleartext (default strings and SET
  requests called out)
- IEC 61850 GOOSE (safety-relevant trip/interlock messaging) and Sampled
  Values streaming
- PROFINET and EtherCAT raw-Ethernet fieldbus traffic
- External/internet egress from OT-associated hosts

**From the Nmap XML:**
- OT/ICS ports directly reachable
- Converged IT/OT hosts (OT protocol + RDP/SMB/HTTP/FTP/Telnet/VNC on the
  same device)
- Cleartext management protocols, SNMP exposure
- A standing reminder about active-scanning risk to fragile OT devices
- **CVE keyword matches** against your supplied `--cve-db`

**Baseline / drift mode (`--baseline-in`):** new OT talkers, new protocols,
new open ports relative to a saved baseline — turns this into a repeatable
"what changed" check rather than a one-off snapshot.

## MITRE ATT&CK for ICS mapping

Each risk that has a reasonably clear match carries one or more MITRE
ATT&CK for ICS technique IDs (shown in the risk register table and detail
sections of the MD/PDF, and in the `mitre_attack` field of the JSON/CSV).
Technique IDs are verified against `attack.mitre.org` at the time of
writing; the *mapping* from a given risk to a technique is an approximate
triage aid, not a formal, certified technique-detection engine — e.g. write
commands map to **T1692.001 Unauthorized Message: Command Message**, restart/STOP
commands to **T0816 Device Restart/Shutdown**, OT ports found via scanning
to **T0846.001 Remote System Discovery: Port Scan**, default SNMP strings to
**T1694.001 Insecure Credentials: Default Credentials**, and so on.

## Output format

Each risk includes: severity (Critical/High/Medium/Low), likelihood, OT
impact category (Safety/Availability/Integrity/Confidentiality — ICS
priority order, not IT's usual CIA order), the specific evidence found, a
concrete mitigation, references (IEC 62443, NIST SP 800-82r3, IEC
61850/62351, OPC UA security spec, MITRE ATT&CK for ICS, CVE IDs), sorted by
a severity×likelihood score, highest first. The executive summary at the
top of the MD/PDF gives a plain-English paragraph-level readout of severity
counts, dominant impact categories, and headline findings — written for
someone who won't read the full risk table.

## Limitations (read this before relying on it for a real assessment)

- **This is a fast triage tool, not a certified ICS security assessment.**
  Deepest parsing: Modbus/TCP, DNP3, EtherNet/IP CIP writes (incl. EPATH).
  Lighter heuristics: S7comm, BACnet, IEC 104, OPC UA, PROFINET, EtherCAT,
  IEC 61850. Not a substitute for a full ICS-aware IDS (Zeek+ICSNPP,
  Claroty, Dragos, Nozomi, etc.).
- **CVE matching is keyword-based, not version-range-aware.** A match means
  "the product/version string mentioned something in your CVE DB," not
  "this device is confirmed vulnerable." Always verify against the source
  advisory. The tool ships with only a handful of manually verified,
  real CVE entries — you're expected to grow this file yourself.
- **MITRE ATT&CK mappings are approximate triage aids**, assigned per risk
  category, not derived from a certified technique-detection engine.
- It cannot see traffic that isn't in the capture, and Nmap results are only
  as good as the scan that produced them.
- Some detections (BACnet APDU service scan, S7comm function offset, CIP
  item/EPATH parsing) are positional heuristics rather than full protocol
  dissectors and can misfire on unusual or fragmented frame layouts.
- The off-hours check assumes UTC timestamps; the egress "external IP"
  check uses simple RFC1918/loopback/link-local/multicast exclusion.
- The PDF requires `reportlab`; if it's not installed, the tool still
  produces MD/JSON/CSV and prints a note rather than failing.
- Validate every finding against your actual asset inventory before taking
  action, especially before blocking or restarting anything on a live
  production OT network.
