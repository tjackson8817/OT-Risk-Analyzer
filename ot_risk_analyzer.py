#!/usr/bin/env python3
"""
ot_risk_analyzer.py  (v3.1)

Ingests a PCAP (as you'd capture/open in Wireshark) and/or an Nmap XML scan
of an OT/ICS network, analyzes both for OT-specific security risks, and
produces a prioritized risk register with mitigations, an executive summary,
and MITRE ATT&CK for ICS / CVE cross-references.

USAGE
-----
    python3 ot_risk_analyzer.py --pcap capture.pcap --nmap-xml scan.xml \
        --out-prefix ot_risk_report

    # Extend ports/thresholds without editing source
    python3 ot_risk_analyzer.py --pcap capture.pcap --config myconfig.json

    # Correlate Nmap product/version fields against a local CVE database
    python3 ot_risk_analyzer.py --nmap-xml scan.xml --cve-db example_cve_db.json

    # Save / compare a baseline of "normal" assets and protocols
    python3 ot_risk_analyzer.py --pcap normal_day.pcap --nmap-xml scan.xml --baseline-out baseline.json
    python3 ot_risk_analyzer.py --pcap today.pcap --nmap-xml new_scan.xml --baseline-in baseline.json

Produces (all written next to each other using --out-prefix):
    <out-prefix>.md     human-readable prioritized risk report (with executive summary)
    <out-prefix>.json   machine-readable risk register
    <out-prefix>.csv     risk register as a spreadsheet-friendly table
    <out-prefix>.pdf     shareable PDF version of the report (requires reportlab)

REQUIREMENTS
------------
    pip install scapy --break-system-packages
    pip install cryptography --break-system-packages   # optional: OPC UA cert checks
    pip install reportlab --break-system-packages       # optional: PDF report

    For the Nmap side: run your scan with XML output, e.g.
        nmap -sV -O -oX scan.xml <targets>
    (Use -sV/-O sparingly and with caution against fragile OT devices --
     see the "Scanning Safety" note this tool always includes in output.)

CONFIG FILE (--config, optional JSON)
--------------------------------------
    {
      "extra_ot_ports": {"20547": "My Vendor Protocol"},
      "extra_it_risk_ports": {"3306": "MySQL"},
      "multi_talker_threshold": 2,
      "multi_talker_threshold_by_port": {"1502": 1, "20000": 1},
      "broadcast_threshold": 200,
      "off_hours": {"start_hour": 18, "end_hour": 6, "flag_weekends": true}
    }

CVE DATABASE (--cve-db, optional JSON, see example_cve_db.json)
------------------------------------------------------------------
    A list of entries:
    [
      {
        "product_keywords": ["logix designer", "studio 5000"],
        "cve": "CVE-2022-1159",
        "cvss": 7.7,
        "severity": "High",
        "summary": "Short, factual description of the vulnerability.",
        "source": "CISA ICSA-22-090-07"
      }
    ]
    Matching is a simple case-insensitive substring match against each open
    port's Nmap `product`/`version` string -- it is NOT a full CPE/version-range
    matcher. Treat matches as leads to verify, not confirmed findings. Keep this
    file updated yourself from an authoritative source (CISA ICS advisories,
    NVD, vendor PSIRT bulletins) -- the tool ships only a handful of
    real, verified example entries to demonstrate the format.

NOTES ON SCOPE
--------------
This tool performs best-effort protocol parsing. Modbus/TCP and DNP3 get
fairly deep frame parsing (function codes, read vs. write vs. control).
EtherNet/IP gets CPF item parsing for common write services plus CIP EPATH
decoding (class/instance/attribute or symbolic tag name) for the write
target. S7comm, BACnet, IEC 60870-5-104, OPC UA, PROFINET, EtherCAT, and
IEC 61850 GOOSE/SV get header-level identification plus lightweight
heuristics. It is not a substitute for a full ICS-aware IDS (Zeek+ICSNPP,
Claroty, Dragos, Nozomi) -- treat this as a fast triage / first-pass and
ongoing-drift-detection tool. MITRE ATT&CK for ICS technique IDs attached to
each risk are approximate mappings to aid triage/reporting, not a formal
technique-detection engine.
"""

import argparse
import csv
import ipaddress
import json
import struct
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict, Counter
from datetime import datetime, timezone

try:
    from scapy.all import rdpcap, TCP, UDP, IP, Raw, Ether
except ImportError:
    print("ERROR: scapy is required. Install with:\n"
          "    pip install scapy --break-system-packages", file=sys.stderr)
    sys.exit(1)

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    HAVE_CRYPTOGRAPHY = True
except ImportError:
    HAVE_CRYPTOGRAPHY = False

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                     TableStyle, PageBreak, KeepTogether)
    HAVE_REPORTLAB = True
except ImportError:
    HAVE_REPORTLAB = False


# ---------------------------------------------------------------------------
# OT / ICS protocol port reference
# ---------------------------------------------------------------------------

OT_PORTS = {
    502:   "Modbus/TCP",
    20000: "DNP3",
    44818: "EtherNet/IP (CIP explicit messaging)",
    2222:  "EtherNet/IP (CIP I/O, UDP)",
    102:   "S7comm / ISO-TSAP (Siemens S7, or ICCP/TASE.2 / IEC 61850 MMS)",
    47808: "BACnet/IP",
    2404:  "IEC 60870-5-104",
    4840:  "OPC UA",
    1962:  "PCWorx (Phoenix Contact)",
    1911:  "Niagara Fox",
    4911:  "Niagara Fox (TLS)",
    789:   "Red Lion Crimson v3",
    5094:  "HART-IP",
    9600:  "Omron FINS",
    5006:  "Mitsubishi MELSOFT / MC Protocol",
    5007:  "Mitsubishi MELSOFT / MC Protocol",
    1200:  "CoDeSys",
    2455:  "CoDeSys",
    18245: "GE SRTP",
    18246: "GE SRTP",
    161:   "SNMP",
    623:   "IPMI",
    319:   "PTP (IEEE 1588) event messages",
    320:   "PTP (IEEE 1588) general messages",
}

IT_RISK_PORTS = {
    21:  "FTP (cleartext)",
    23:  "Telnet (cleartext)",
    80:  "HTTP (cleartext mgmt UI)",
    135: "MSRPC",
    139: "NetBIOS",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
}

ETHERTYPE_PROFINET = 0x8892
ETHERTYPE_ETHERCAT = 0x88A4
ETHERTYPE_GOOSE = 0x88B8
ETHERTYPE_SV = 0x88BA
ETHERTYPE_PTP = 0x88F7

PROFINET_DCP_FRAME_IDS = {0xFEFC, 0xFEFD, 0xFEFE, 0xFEFF}

EGRESS_PORTS = {53: "DNS", 80: "HTTP", 443: "HTTPS", 123: "NTP"}

MODBUS_FUNCTION_CODES = {
    1: ("Read Coils", "read"),
    2: ("Read Discrete Inputs", "read"),
    3: ("Read Holding Registers", "read"),
    4: ("Read Input Registers", "read"),
    5: ("Write Single Coil", "write"),
    6: ("Write Single Register", "write"),
    7: ("Read Exception Status", "diag"),
    8: ("Diagnostics", "diag"),
    15: ("Write Multiple Coils", "write"),
    16: ("Write Multiple Registers", "write"),
    22: ("Mask Write Register", "write"),
    23: ("Read/Write Multiple Registers", "write"),
    43: ("Encapsulated Interface Transport", "other"),
}

DNP3_FUNCTION_CODES = {
    1:  ("Read", "read"),
    2:  ("Write", "write"),
    3:  ("Select", "control"),
    4:  ("Operate", "control"),
    5:  ("Direct Operate", "control"),
    6:  ("Direct Operate No Ack", "control"),
    13: ("Cold Restart", "restart"),
    14: ("Warm Restart", "restart"),
    20: ("Enable Unsolicited Responses", "config"),
    21: ("Disable Unsolicited Responses", "config"),
    24: ("Freeze and Clear", "control"),
}

# Safety-system engineering protocols should only ever have one client (the SIS engineering workstation).
DEFAULT_TALKER_THRESHOLD_BY_PORT = {1502: 1}

S7_STOP_FUNC = 0x29
S7_START_FUNC = 0x28   # PI-Service; the service name says what it does
S7_DOWNLOAD_FUNCS = {0x1A: "Request download (program/block download)", 0x1B: "Download block", 0x1F: "End upload"}
S7_PI_SERVICES = {b"P_PROGRAM": "PLC START (P_PROGRAM)", b"_INSE": "Insert/activate block (_INSE)",
                  b"_DELE": "Delete block (_DELE)", b"_GARB": "Compress memory (_GARB)", b"_MODU": "Copy RAM to ROM (_MODU)"}

BACNET_WRITE_SERVICES = {15: "WriteProperty", 16: "WritePropertyMultiple"}
BACNET_RESTART_SERVICES = {20: "ReinitializeDevice", 17: "DeviceCommunicationControl"}

IEC104_COMMAND_TYPES = set(range(45, 52)) | set(range(58, 65))   # C_SC..C_BO, with and without CP56 time tag
IEC104_RESTART_TYPES = {105: "Reset process command (C_RP_NA_1)"}
IEC104_COT_ACTIVATION = 6

CIP_WRITE_SERVICES = {
    0x10: "Set_Attribute_Single",
    0x02: "Set_Attribute_All",
    0x04: "Set_Attribute_List",
    0x4D: "Write Tag Service (Rockwell/Logix)",
    0x53: "Write Tag Fragmented (Rockwell/Logix)",
}
ENIP_CMD_SEND_RR_DATA = 0x006F
ENIP_CMD_SEND_UNIT_DATA = 0x0070
ENIP_CMD_LIST_IDENTITY = 0x0063
CIP_ITEM_TYPES_WITH_DATA = (0x00A1, 0x00B1, 0x00B2)

# ---------------------------------------------------------------------------
# MITRE ATT&CK for ICS reference (technique IDs checked against the October 2026 ATT&CK for ICS release)
# Mappings from our risk categories to techniques are approximate triage aids,
# not a formal detection engine.
# ---------------------------------------------------------------------------

MITRE_ICS = {
    "T1692.001": "Unauthorized Message: Command Message",  # was T0855 (retired in ATT&CK for ICS, Oct 2026)
    "T0816": "Device Restart/Shutdown",
    "T0846": "Remote System Discovery",
    "T0846.001": "Remote System Discovery: Port Scan",
    "T0888": "Remote System Information Discovery",
    "T0842": "Network Sniffing",
    "T1694.001": "Insecure Credentials: Default Credentials",  # was T0812 (retired in ATT&CK for ICS, Oct 2026)
    "T0866": "Exploitation of Remote Services",
    "T0886": "Remote Services",
    "T0885": "Commonly Used Port",
}


def mitre(*ids):
    return [{"id": i, "name": MITRE_ICS.get(i, "")} for i in ids]


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = {
    "extra_ot_ports": {},
    "extra_it_risk_ports": {},
    "multi_talker_threshold": 2,
    "broadcast_threshold": 200,
    "off_hours": {"start_hour": 18, "end_hour": 6, "flag_weekends": True},
}


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if not path:
        return cfg
    with open(path) as f:
        user_cfg = json.load(f)
    for key in ("multi_talker_threshold", "broadcast_threshold"):
        if key in user_cfg:
            cfg[key] = user_cfg[key]
    if "extra_ot_ports" in user_cfg:
        cfg["extra_ot_ports"] = user_cfg["extra_ot_ports"]
    if "extra_it_risk_ports" in user_cfg:
        cfg["extra_it_risk_ports"] = user_cfg["extra_it_risk_ports"]
    if "off_hours" in user_cfg:
        cfg["off_hours"].update(user_cfg["off_hours"])
    if "multi_talker_threshold_by_port" in user_cfg:
        cfg["multi_talker_threshold_by_port"] = user_cfg["multi_talker_threshold_by_port"]
    return cfg


def apply_config_ports(cfg):
    for port_str, name in cfg["extra_ot_ports"].items():
        OT_PORTS[int(port_str)] = name
    for port_str, name in cfg["extra_it_risk_ports"].items():
        IT_RISK_PORTS[int(port_str)] = name


def load_cve_db(path):
    if not path:
        return []
    with open(path) as f:
        return json.load(f)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_from_epoch(ts):
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# CIP EPATH decoding (class/instance/attribute or symbolic tag name)
# ---------------------------------------------------------------------------

def parse_cip_epath(path_bytes):
    """Best-effort decode of a CIP request path (EPATH). Returns a short
    human-readable string, or None if it can't be interpreted."""
    if not path_bytes:
        return None
    try:
        i = 0
        segs = []
        while i < len(path_bytes):
            seg_type = path_bytes[i]
            if seg_type == 0x91:  # ANSI extended symbol segment (tag name)
                name_len = path_bytes[i + 1]
                name = path_bytes[i + 2:i + 2 + name_len].decode("ascii", errors="replace")
                segs.append(f"Tag: '{name}'")
                i += 2 + name_len
                if name_len % 2:
                    i += 1  # pad byte
            elif seg_type == 0x20:  # 8-bit class segment
                segs.append(f"Class 0x{path_bytes[i+1]:02X}")
                i += 2
            elif seg_type == 0x24:  # 8-bit instance segment
                segs.append(f"Instance {path_bytes[i+1]}")
                i += 2
            elif seg_type == 0x30:  # 8-bit attribute segment
                segs.append(f"Attribute {path_bytes[i+1]}")
                i += 2
            elif seg_type in (0x21, 0x25, 0x31) and i + 4 <= len(path_bytes):
                val = struct.unpack("<H", path_bytes[i + 2:i + 4])[0]
                label = {0x21: "Class", 0x25: "Instance", 0x31: "Attribute"}[seg_type]
                segs.append(f"{label} 0x{val:04X}")
                i += 4
            else:
                break
        return ", ".join(segs) if segs else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# PCAP analysis
# ---------------------------------------------------------------------------

class PcapFindings:
    def __init__(self):
        self.packet_count = 0
        self.ot_flows = Counter()
        self.ot_endpoints = defaultdict(set)
        self.write_events = []
        self.restart_stop_events = []
        self.discovery_broadcasts = Counter()
        self.opcua_no_security = False
        self.opcua_certs_seen = 0
        self.opcua_cert_issues = []
        self.snmp_community_strings = set()
        self.snmp_events = []
        self._udp_initiator = {}
        self.talkers_per_ot_port = defaultdict(set)
        self.destinations_per_ot_port = defaultdict(set)
        self.unencrypted_protocols_seen = set()
        self.arp_like_broadcast_count = 0
        self.profinet_frame_count = 0
        self.ethercat_frame_count = 0
        self.goose_frame_count = 0
        self.sv_frame_count = 0
        self.ptp_l2_frame_count = 0
        self.egress_candidates = []
        self.external_egress_events = []
        self.errors = []


def _ip_pair(pkt):
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    return None, None


def parse_modbus(payload, src, dst, ts, findings, is_request=True):
    if len(payload) < 8:
        return
    try:
        _txn, proto_id, _length, _unit = struct.unpack(">HHHB", payload[:7])
        if proto_id != 0:
            return
        fc = payload[7]
        base_fc = fc & 0x7F
        is_exception = bool(fc & 0x80)
        name, kind = MODBUS_FUNCTION_CODES.get(base_fc, (f"Function {base_fc}", "other"))
        findings.unencrypted_protocols_seen.add("Modbus/TCP")
        if is_exception or not is_request:
            # responses echo the request's function code; count each command once, on the request
            return
        if kind == "write":
            findings.write_events.append({
                "protocol": "Modbus/TCP", "detail": name, "src": src, "dst": dst,
                "time": iso_from_epoch(ts), "epoch": float(ts)
            })
        elif kind == "diag" and base_fc == 8 and len(payload) >= 10:
            sub_fc = struct.unpack(">H", payload[8:10])[0]
            if sub_fc in (0x0001,):
                findings.restart_stop_events.append({
                    "protocol": "Modbus/TCP", "detail": "Diagnostics: Restart Comms Option",
                    "src": src, "dst": dst, "time": iso_from_epoch(ts), "epoch": float(ts)
                })
    except Exception as e:
        findings.errors.append(f"modbus parse error: {e}")


def parse_dnp3(payload, src, dst, ts, findings):
    if len(payload) < 12 or payload[0] != 0x05 or payload[1] != 0x64:
        return
    findings.unencrypted_protocols_seen.add("DNP3")
    try:
        idx = 10
        if idx + 2 > len(payload):
            return
        if not (payload[3] & 0x80):
            # DIR bit clear = sent by the outstation; commands only come from a master
            return
        func_code = payload[idx + 2] if idx + 2 < len(payload) else None
        if func_code is None:
            return
        name, kind = DNP3_FUNCTION_CODES.get(func_code, (f"Function {func_code}", "other"))
        if kind == "control":
            findings.write_events.append({
                "protocol": "DNP3", "detail": name, "src": src, "dst": dst,
                "time": iso_from_epoch(ts), "epoch": float(ts)
            })
        elif kind == "restart":
            findings.restart_stop_events.append({
                "protocol": "DNP3", "detail": name, "src": src, "dst": dst,
                "time": iso_from_epoch(ts), "epoch": float(ts)
            })
    except Exception as e:
        findings.errors.append(f"dnp3 parse error: {e}")


def parse_s7comm(payload, src, dst, ts, findings, is_request=True):
    findings.unencrypted_protocols_seen.add("S7comm")
    # ISO-on-TCP: TPKT (4 bytes) + COTP (length byte + header) + S7 PDU starting with 0x32.
    # A segment can carry several TPKT frames, so walk them.
    off = 0
    while off + 7 <= len(payload):
        if payload[off] != 0x03:
            return
        tpkt_len = struct.unpack(">H", payload[off + 2:off + 4])[0]
        if tpkt_len < 7:
            return
        frame = payload[off:off + tpkt_len]
        off += tpkt_len
        cotp_len = frame[4]
        if len(frame) < 6 or frame[5] != 0xF0:          # only COTP Data (DT) frames carry S7
            continue
        s7 = frame[5 + cotp_len:]
        if len(s7) < 10 or s7[0] != 0x32:
            continue
        rosctr = s7[1]
        if rosctr != 1:                                # Job requests only; Ack-Data replies are not commands
            continue
        param_len = struct.unpack(">H", s7[6:8])[0]
        param = s7[10:10 + param_len]
        if not param:
            continue
        func = param[0]
        ev = {"protocol": "S7comm", "src": src, "dst": dst, "time": iso_from_epoch(ts), "epoch": float(ts)}
        try:
            if func == S7_STOP_FUNC:
                findings.restart_stop_events.append(dict(ev, detail="PLC STOP request"))
            elif func == S7_START_FUNC:
                name = next((v for k, v in S7_PI_SERVICES.items() if k in param), "PI-Service request")
                if b"P_PROGRAM" in param:
                    findings.restart_stop_events.append(dict(ev, detail=name))
                else:
                    findings.write_events.append(dict(ev, detail="S7 " + name))
            elif func in S7_DOWNLOAD_FUNCS:
                findings.write_events.append(dict(ev, detail="S7 " + S7_DOWNLOAD_FUNCS[func]))
        except Exception as e:
            findings.errors.append(f"s7comm parse error: {e}")


def bacnet_apdu(payload):
    """Return (pdu_type, service) for a BACnet/IP frame, or (None, None)."""
    if len(payload) < 6 or payload[0] != 0x81:
        return None, None
    i = 4
    if payload[i] != 0x01:                 # NPDU version
        return None, None
    ctrl = payload[i + 1]
    i += 2
    if ctrl & 0x80:                        # network-layer message, no APDU
        return None, None
    if ctrl & 0x20:                        # destination specifier
        dlen = payload[i + 2]
        i += 3 + dlen
    if ctrl & 0x08:                        # source specifier
        slen = payload[i + 2]
        i += 3 + slen
    if ctrl & 0x20:
        i += 1                             # hop count
    if i >= len(payload):
        return None, None
    pdu_type = payload[i] >> 4
    if pdu_type == 0:                      # confirmed request
        seg = payload[i] & 0x08
        j = i + 3 + (2 if seg else 0)
        return 0, payload[j] if j < len(payload) else None
    if pdu_type == 1:                      # unconfirmed request
        return 1, payload[i + 1] if i + 1 < len(payload) else None
    return pdu_type, None


def parse_bacnet(payload, src, dst, ts, findings):
    findings.unencrypted_protocols_seen.add("BACnet/IP")
    if len(payload) < 4 or payload[0] != 0x81:
        return
    try:
        pdu_type, service = bacnet_apdu(payload)
        if pdu_type == 1 and service in (7, 8):     # Who-Has / Who-Is
            findings.discovery_broadcasts["BACnet/IP Who-Is/Who-Has"] += 1
        elif payload[1] == 0x0B and pdu_type is None:
            findings.discovery_broadcasts["BACnet/IP broadcast"] += 1
        if pdu_type != 0:
            return
        ev = {"protocol": "BACnet/IP", "src": src, "dst": dst, "time": iso_from_epoch(ts), "epoch": float(ts)}
        if service in BACNET_WRITE_SERVICES:
            findings.write_events.append(dict(ev, detail=BACNET_WRITE_SERVICES[service]))
        elif service in BACNET_RESTART_SERVICES:
            findings.restart_stop_events.append(dict(ev, detail=BACNET_RESTART_SERVICES[service]))
    except Exception as e:
        findings.errors.append(f"bacnet parse error: {e}")


def parse_iec104(payload, src, dst, ts, findings):
    findings.unencrypted_protocols_seen.add("IEC 60870-5-104")
    off = 0
    try:
        while off + 6 <= len(payload) and payload[off] == 0x68:
            apdu_len = payload[off + 1]
            apdu = payload[off:off + 2 + apdu_len]
            off += 2 + apdu_len
            if len(apdu) < 12 or apdu[2] & 0x01:          # U- and S-frames carry no ASDU
                continue
            type_id, cot = apdu[6], apdu[8] & 0x3F
            if cot != IEC104_COT_ACTIVATION:               # skip ActCon / ActTerm / monitor direction
                continue
            ev = {"protocol": "IEC 60870-5-104", "src": src, "dst": dst, "time": iso_from_epoch(ts), "epoch": float(ts)}
            if type_id in IEC104_COMMAND_TYPES:
                findings.write_events.append(dict(ev, detail=f"Command ASDU type {type_id}"))
            elif type_id in IEC104_RESTART_TYPES:
                findings.restart_stop_events.append(dict(ev, detail=IEC104_RESTART_TYPES[type_id]))
    except Exception as e:
        findings.errors.append(f"iec104 parse error: {e}")

def parse_opcua(payload, src, dst, ts, findings):
    findings.unencrypted_protocols_seen.add("OPC UA")
    if b"SecurityPolicy#None" in payload:
        findings.opcua_no_security = True

    marker = b"http://opcfoundation.org/UA/SecurityPolicy#"
    idx = payload.find(marker)
    if idx == -1 or idx < 4:
        return
    try:
        uri_len = struct.unpack("<I", payload[idx - 4:idx])[0]
        cert_len_offset = idx + uri_len
        if cert_len_offset + 4 > len(payload):
            return
        cert_len = struct.unpack("<I", payload[cert_len_offset:cert_len_offset + 4])[0]
        if cert_len in (0, 0xFFFFFFFF) or cert_len > len(payload):
            return
        cert_bytes = payload[cert_len_offset + 4: cert_len_offset + 4 + cert_len]
        if len(cert_bytes) != cert_len:
            return
        findings.opcua_certs_seen += 1
        if HAVE_CRYPTOGRAPHY:
            cert = x509.load_der_x509_certificate(cert_bytes, default_backend())
            now = datetime.now(timezone.utc)
            not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
            if not_after < now:
                findings.opcua_cert_issues.append({
                    "src": src, "dst": dst, "issue": "expired certificate",
                    "not_after": str(not_after)
                })
            if cert.issuer == cert.subject:
                findings.opcua_cert_issues.append({
                    "src": src, "dst": dst, "issue": "self-signed certificate",
                    "subject": cert.subject.rfc4514_string()
                })
    except Exception as e:
        findings.errors.append(f"opcua cert parse error: {e}")


def parse_enip(payload, src, dst, ts, findings):
    findings.unencrypted_protocols_seen.add("EtherNet/IP (CIP)")
    if len(payload) < 4:
        return
    try:
        cmd, length = struct.unpack("<HH", payload[0:4])
    except Exception:
        return
    if cmd == ENIP_CMD_LIST_IDENTITY:
        findings.discovery_broadcasts["EtherNet/IP ListIdentity"] += 1
        return
    if cmd not in (ENIP_CMD_SEND_RR_DATA, ENIP_CMD_SEND_UNIT_DATA):
        return
    try:
        data = payload[24:24 + length] if length else payload[24:]
        offset = 6
        if offset + 2 > len(data):
            return
        item_count = struct.unpack("<H", data[offset:offset + 2])[0]
        offset += 2
        for _ in range(item_count):
            if offset + 4 > len(data):
                break
            item_type, item_len = struct.unpack("<HH", data[offset:offset + 4])
            offset += 4
            item_data = data[offset:offset + item_len]
            offset += item_len
            if item_type in CIP_ITEM_TYPES_WITH_DATA and item_data:
                first_byte = item_data[0]
                is_response = bool(first_byte & 0x80)
                service = first_byte & 0x7F
                if not is_response and service in CIP_WRITE_SERVICES:
                    detail = CIP_WRITE_SERVICES[service]
                    # Try to decode the EPATH (request path) for the write target
                    if len(item_data) >= 2:
                        path_size_words = item_data[1]
                        path_bytes = item_data[2:2 + path_size_words * 2]
                        target = parse_cip_epath(path_bytes)
                        if target:
                            detail = f"{detail} -- {target}"
                    findings.write_events.append({
                        "protocol": "EtherNet/IP (CIP)",
                        "detail": detail,
                        "src": src, "dst": dst, "time": iso_from_epoch(ts), "epoch": float(ts)
                    })
    except Exception as e:
        findings.errors.append(f"enip/cip parse error: {e}")


SNMP_DEFAULT_COMMUNITIES = {"public", "private", "community", "admin", "manager", "secret", "cisco", "default"}
SNMP_PDU_NAMES = {0xA0: "get", 0xA1: "get-next", 0xA2: "response", 0xA3: "set", 0xA4: "trap", 0xA5: "get-bulk", 0xA6: "inform", 0xA7: "trap-v2", 0xA8: "report"}


def _ber_len(b, i):
    n = b[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k


def parse_snmp_community(payload, src, dst, findings):
    """SNMP v1/v2c: SEQUENCE { INTEGER version, OCTET STRING community, PDU }."""
    try:
        if len(payload) < 8 or payload[0] != 0x30:
            return
        _, i = _ber_len(payload, 1)
        if payload[i] != 0x02:
            return
        vlen, i = _ber_len(payload, i + 1)
        version = int.from_bytes(payload[i:i + vlen], "big")
        i += vlen
        if version not in (0, 1) or payload[i] != 0x04:          # v3 has no community string
            return
        clen, i = _ber_len(payload, i + 1)
        community = payload[i:i + clen].decode("utf-8", "replace")
        pdu = SNMP_PDU_NAMES.get(payload[i + clen], "pdu") if i + clen < len(payload) else "pdu"
        findings.snmp_community_strings.add(community)
        findings.snmp_events.append({"community": community, "pdu": pdu, "version": "v1" if version == 0 else "v2c", "src": src, "dst": dst})
    except Exception as e:
        findings.errors.append(f"snmp parse error: {e}")


def is_external_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)
    except ValueError:
        return False


def analyze_pcap(path):
    findings = PcapFindings()
    packets = rdpcap(path)
    findings.packet_count = len(packets)

    for pkt in packets:
        ts = float(pkt.time) if hasattr(pkt, "time") else None

        if Ether in pkt:
            ethertype = pkt[Ether].type
            if ethertype in (ETHERTYPE_PROFINET, ETHERTYPE_ETHERCAT, ETHERTYPE_GOOSE,
                              ETHERTYPE_SV, ETHERTYPE_PTP):
                raw_frame = bytes(pkt)
                frame_after_eth = raw_frame[14:]
                if ethertype == ETHERTYPE_PROFINET:
                    findings.profinet_frame_count += 1
                    findings.unencrypted_protocols_seen.add("PROFINET")
                    if len(frame_after_eth) >= 2:
                        frame_id = struct.unpack(">H", frame_after_eth[:2])[0]
                        if frame_id in PROFINET_DCP_FRAME_IDS:
                            findings.discovery_broadcasts["PROFINET DCP"] += 1
                elif ethertype == ETHERTYPE_ETHERCAT:
                    findings.ethercat_frame_count += 1
                    findings.unencrypted_protocols_seen.add("EtherCAT")
                elif ethertype == ETHERTYPE_GOOSE:
                    findings.goose_frame_count += 1
                    findings.unencrypted_protocols_seen.add("IEC 61850 GOOSE")
                elif ethertype == ETHERTYPE_SV:
                    findings.sv_frame_count += 1
                    findings.unencrypted_protocols_seen.add("IEC 61850 Sampled Values")
                elif ethertype == ETHERTYPE_PTP:
                    findings.ptp_l2_frame_count += 1

        src, dst = _ip_pair(pkt)
        if src is None:
            continue

        if dst and dst.endswith(".255"):
            findings.arp_like_broadcast_count += 1

        sport = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else None)
        dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else None)
        if sport is None and dport is None:
            continue

        for p, name in EGRESS_PORTS.items():
            if sport == p or dport == p:
                findings.egress_candidates.append({"src": src, "dst": dst, "protocol": name})
                break

        matched_port = None
        for p in (dport, sport):
            if p in OT_PORTS:
                matched_port = p
                break
        if matched_port is None and dport != 161 and sport != 161:
            continue

        proto_name = OT_PORTS.get(matched_port, "SNMP")
        # Read the application bytes from the transport layer. Scapy decodes some protocols
        # itself (SNMP, NTP, DNS...), in which case there is no Raw layer to read from.
        l4 = pkt[TCP] if TCP in pkt else pkt[UDP]
        payload = bytes(l4.payload)
        if not payload:
            if matched_port is not None:
                findings.ot_flows[proto_name] += 1
            continue

        is_request = True
        if matched_port is not None:
            findings.ot_flows[proto_name] += 1
            findings.ot_endpoints[proto_name].add((src, dst))
            if sport == dport:
                # Same port on both sides (BACnet 47808, EtherNet/IP I/O 2222, FINS 9600...): the
                # host that spoke first in this pair is the initiator; the other side only answers.
                pair = (matched_port, frozenset((src, dst)))
                first = findings._udp_initiator.setdefault(pair, src)
                client, server = (src, dst) if first == src else (dst, src)
                is_request = first == src
            else:
                client, server = (src, dst) if dport == matched_port else (dst, src)
                is_request = dport == matched_port
            bac = bacnet_apdu(payload) if matched_port == 47808 else None
            # BACnet: only confirmed requests and Who-Is/Who-Has come from a "client"; replies and
            # I-Am / COV notifications are devices answering or announcing themselves.
            if not bac or bac[0] == 0 or (bac[0] == 1 and bac[1] in (7, 8)):
                findings.talkers_per_ot_port[matched_port].add(client)
                findings.destinations_per_ot_port[matched_port].add(server)

        try:
            if matched_port == 502:
                parse_modbus(payload, src, dst, ts, findings, is_request)
            elif matched_port == 20000:
                parse_dnp3(payload, src, dst, ts, findings)
            elif matched_port == 102:
                parse_s7comm(payload, src, dst, ts, findings)
            elif matched_port == 47808:
                parse_bacnet(payload, src, dst, ts, findings)
            elif matched_port == 2404:
                parse_iec104(payload, src, dst, ts, findings)
            elif matched_port == 4840:
                parse_opcua(payload, src, dst, ts, findings)
            elif matched_port in (44818, 2222):
                parse_enip(payload, src, dst, ts, findings)
            elif dport == 161 or sport == 161:
                parse_snmp_community(payload, src, dst, findings)
        except Exception as e:
            findings.errors.append(f"unexpected parse error on port {matched_port}: {e}")

    ot_hosts = set()
    for eps in findings.ot_endpoints.values():
        for s, d in eps:
            ot_hosts.add(s)
            ot_hosts.add(d)
    for ips in findings.talkers_per_ot_port.values():
        ot_hosts |= ips
    for ips in findings.destinations_per_ot_port.values():
        ot_hosts |= ips

    seen = set()
    for c in findings.egress_candidates:
        s, d, p = c["src"], c["dst"], c["protocol"]
        if s in ot_hosts and is_external_ip(d):
            key = (s, d, p)
            if key not in seen:
                seen.add(key)
                findings.external_egress_events.append({"ot_host": s, "external_ip": d, "protocol": p})
        elif d in ot_hosts and is_external_ip(s):
            key = (d, s, p)
            if key not in seen:
                seen.add(key)
                findings.external_egress_events.append({"ot_host": d, "external_ip": s, "protocol": p})

    return findings


# ---------------------------------------------------------------------------
# Nmap XML analysis
# ---------------------------------------------------------------------------

class NmapFindings:
    def __init__(self):
        self.hosts = []
        self.errors = []


def analyze_nmap_xml(path):
    findings = NmapFindings()
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        findings.errors.append(f"XML parse error: {e}")
        return findings

    root = tree.getroot()
    for host in root.findall("host"):
        addr_el = host.find("address")
        ip = addr_el.get("addr") if addr_el is not None else "unknown"
        host_entry = {"ip": ip, "open_ports": [], "os": None}

        os_el = host.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None:
                host_entry["os"] = osmatch.get("name")

        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                portid = int(port_el.get("portid"))
                proto = port_el.get("protocol")
                service_el = port_el.find("service")
                service = service_el.get("name") if service_el is not None else None
                product = service_el.get("product") if service_el is not None else None
                version = service_el.get("version") if service_el is not None else None
                host_entry["open_ports"].append({
                    "port": portid, "proto": proto, "service": service,
                    "product": product, "version": version
                })
        findings.hosts.append(host_entry)

    return findings


def match_cves(nmap_findings, cve_db):
    """Case-insensitive substring match of Nmap product/version strings
    against a locally supplied CVE database. Returns a list of matches:
    {ip, port, product_version, cve, cvss, severity, summary, source}."""
    matches = []
    if not nmap_findings or not cve_db:
        return matches
    for host in nmap_findings.hosts:
        for p in host["open_ports"]:
            haystack = f"{p.get('service') or ''} {p.get('product') or ''} {p.get('version') or ''}".lower()
            if not haystack.strip():
                continue
            for entry in cve_db:
                keywords = [k.lower() for k in entry.get("product_keywords", [])]
                if any(k in haystack for k in keywords):
                    matches.append({
                        "ip": host["ip"], "port": p["port"],
                        "product_version": f"{p.get('product') or ''} {p.get('version') or ''}".strip(),
                        "cve": entry.get("cve"), "cvss": entry.get("cvss"),
                        "severity": entry.get("severity", "Medium"),
                        "summary": entry.get("summary"), "source": entry.get("source"),
                    })
    return matches


# ---------------------------------------------------------------------------
# Baseline / drift detection
# ---------------------------------------------------------------------------

def build_baseline(pf, nf):
    baseline = {"generated": now_iso(), "ot_talkers": {}, "protocols_seen": [], "nmap_open_ports": {}}
    if pf:
        baseline["ot_talkers"] = {str(port): sorted(ips) for port, ips in pf.talkers_per_ot_port.items()}
        baseline["protocols_seen"] = sorted(pf.unencrypted_protocols_seen)
    if nf:
        for h in nf.hosts:
            baseline["nmap_open_ports"][h["ip"]] = sorted(p["port"] for p in h["open_ports"])
    return baseline


def diff_baseline(baseline, pf, nf):
    diff = {"new_talkers": [], "new_protocols": [], "new_open_ports": []}
    if pf:
        old_talkers = {int(k): set(v) for k, v in baseline.get("ot_talkers", {}).items()}
        for port, ips in pf.talkers_per_ot_port.items():
            new_ips = ips - old_talkers.get(port, set())
            if new_ips:
                diff["new_talkers"].append({"port": port, "protocol": OT_PORTS.get(port, str(port)), "new_ips": sorted(new_ips)})
        old_protocols = set(baseline.get("protocols_seen", []))
        new_protocols = pf.unencrypted_protocols_seen - old_protocols
        if new_protocols:
            diff["new_protocols"] = sorted(new_protocols)
    if nf:
        old_ports = {ip: set(ports) for ip, ports in baseline.get("nmap_open_ports", {}).items()}
        for h in nf.hosts:
            cur_ports = set(p["port"] for p in h["open_ports"])
            new_ports = cur_ports - old_ports.get(h["ip"], set())
            if new_ports:
                diff["new_open_ports"].append({"ip": h["ip"], "new_ports": sorted(new_ports)})
    return diff


# ---------------------------------------------------------------------------
# Risk engine
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


class RiskRegister:
    def __init__(self):
        self.risks = []
        self._id_counter = 0

    def add(self, title, severity, ot_impact, likelihood, evidence, mitigation, references, mitre_attack=None, cve_refs=None):
        self._id_counter += 1
        self.risks.append({
            "id": f"OT-{self._id_counter:03d}",
            "title": title,
            "severity": severity,
            "score": SEVERITY_ORDER[severity] * 10 + (5 if likelihood == "High" else 3 if likelihood == "Medium" else 1),
            "ot_impact": ot_impact,
            "likelihood": likelihood,
            "evidence": evidence,
            "mitigation": mitigation,
            "references": references,
            "mitre_attack": mitre_attack or [],
            "cve_refs": cve_refs or [],
        })

    def sorted(self):
        return sorted(self.risks, key=lambda r: r["score"], reverse=True)


def check_off_hours(events, off_hours_cfg):
    start_h = off_hours_cfg.get("start_hour", 18)
    end_h = off_hours_cfg.get("end_hour", 6)
    flag_weekends = off_hours_cfg.get("flag_weekends", True)
    flagged = []
    for e in events:
        epoch = e.get("epoch")
        if epoch is None:
            continue
        dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        hour = dt.hour
        off = (hour >= start_h or hour < end_h) if start_h > end_h else (start_h <= hour < end_h)
        if flag_weekends and dt.weekday() >= 5:
            off = True
        if off:
            flagged.append(e)
    return flagged


def build_risk_register(pcap_findings=None, nmap_findings=None, config=None, baseline_diff=None, cve_matches=None):
    cfg = config or DEFAULT_CONFIG
    reg = RiskRegister()

    if pcap_findings:
        pf = pcap_findings

        if pf.unencrypted_protocols_seen:
            reg.add(
                title="Unauthenticated, cleartext OT protocol traffic observed ({})".format(
                    ", ".join(sorted(pf.unencrypted_protocols_seen))),
                severity="Medium", ot_impact=["Confidentiality", "Integrity"], likelihood="High",
                evidence=f"{sum(pf.ot_flows.values())} packets across protocols: {dict(pf.ot_flows)}",
                mitigation=("These protocols have no built-in authentication or encryption by design. "
                            "Segment OT traffic behind protocol-aware firewalls (IEC 62443 zones/conduits), "
                            "restrict which hosts may originate traffic to these ports via ACLs, and where "
                            "supported migrate to secured variants (DNP3 Secure Authentication, OPC UA with "
                            "signing+encryption, S7 with TLS on newer CPUs, BACnet/SC, IEC 62351-6 secure GOOSE)."),
                references=["IEC 62443-3-3", "NIST SP 800-82r3 §6", "NSA/CISA ICS/OT security advisories"],
                mitre_attack=mitre("T0842"),
            )

        if pf.goose_frame_count:
            reg.add(
                title="IEC 61850 GOOSE traffic observed (substation protection/interlocking messaging)",
                severity="High", ot_impact=["Safety", "Availability"], likelihood="High",
                evidence=f"{pf.goose_frame_count} GOOSE frames observed",
                mitigation=("GOOSE is unauthenticated by default and directly drives protection relay tripping "
                            "and interlocking logic -- a forged or replayed GOOSE message can cause a mis-trip or "
                            "prevent a required trip. Isolate GOOSE/SV traffic to its own VLAN restricted to the "
                            "substation LAN, disable unused subscribers, and where supported adopt IEC 62351-6 "
                            "GOOSE authentication."),
                references=["IEC 62351-6", "IEC 61850-8-1", "NIST SP 800-82r3 §6"],
                mitre_attack=mitre("T1692.001"),
            )

        if pf.sv_frame_count:
            reg.add(
                title="IEC 61850 Sampled Values (SV) traffic observed",
                severity="Medium", ot_impact=["Confidentiality", "Integrity"], likelihood="Medium",
                evidence=f"{pf.sv_frame_count} SV frames observed",
                mitigation=("Sampled Values stream live measurement data (current/voltage) with no default "
                            "authentication. Restrict SV multicast traffic to the process bus VLAN and monitor "
                            "for unexpected publishers."),
                references=["IEC 61850-9-2", "NIST SP 800-82r3 §6"],
                mitre_attack=mitre("T0842"),
            )

        if pf.profinet_frame_count:
            reg.add(
                title="PROFINET traffic observed (real-time fieldbus over raw Ethernet)",
                severity="Medium", ot_impact=["Availability", "Integrity"], likelihood="Medium",
                evidence=f"{pf.profinet_frame_count} PROFINET frames observed",
                mitigation=("PROFINET RT/DCP has no built-in authentication and runs directly over Ethernet "
                            "(bypassing IP-layer ACLs). Enforce segmentation at the switch/VLAN level, disable "
                            "DCP set/response on ports facing untrusted segments, and use PROFINET Security "
                            "Class 3 devices where available."),
                references=["PI PROFINET Security Guideline", "NIST SP 800-82r3 §6"],
                mitre_attack=mitre("T0842"),
            )

        if pf.ethercat_frame_count:
            reg.add(
                title="EtherCAT traffic observed (real-time machine-control fieldbus)",
                severity="Medium", ot_impact=["Availability", "Integrity"], likelihood="Medium",
                evidence=f"{pf.ethercat_frame_count} EtherCAT frames observed",
                mitigation=("EtherCAT has no native authentication and operates at raw Ethernet level. Keep "
                            "EtherCAT segments physically/logically isolated from general IT traffic and "
                            "restrict switch port access to known automation controllers."),
                references=["NIST SP 800-82r3 §6"],
                mitre_attack=mitre("T0842"),
            )

        if pf.write_events:
            by_proto = Counter(e["protocol"] for e in pf.write_events)
            sample = [{k: v for k, v in e.items() if k != "epoch"} for e in pf.write_events[:8]]
            reg.add(
                title="Write/control commands observed on the wire (changes to coils, registers, tags, or setpoints)",
                severity="High", ot_impact=["Safety", "Availability", "Integrity"], likelihood="High",
                evidence=f"{len(pf.write_events)} write/control events, by protocol: {dict(by_proto)}. Sample: {sample}",
                mitigation=("Confirm every write/control source is an authorized engineering workstation or "
                            "control system, on an approved change window. Implement an allow-list so only "
                            "specific hosts can send write function codes/services to specific PLCs/RTUs "
                            "(protocol-aware firewall or ICS IDS enforcement). Log and alert on all "
                            "control-direction commands; require dual-authorization / change-management approval "
                            "for production writes."),
                references=["IEC 62443-3-3 SR 2.x (Use Control)", "NIST SP 800-82r3 §5.6", "ISA-62443-2-1"],
                mitre_attack=mitre("T1692.001"),
            )

        off_hours_events = check_off_hours(pf.write_events + pf.restart_stop_events, cfg["off_hours"])
        if off_hours_events:
            sample = [{k: v for k, v in e.items() if k != "epoch"} for e in off_hours_events[:8]]
            reg.add(
                title="Write/control or restart commands observed outside the configured maintenance window (UTC)",
                severity="High", ot_impact=["Safety", "Availability", "Integrity"], likelihood="Medium",
                evidence=f"{len(off_hours_events)} event(s) outside window "
                         f"(start_hour={cfg['off_hours'].get('start_hour')}, end_hour={cfg['off_hours'].get('end_hour')} UTC, "
                         f"flag_weekends={cfg['off_hours'].get('flag_weekends')}). Sample: {sample}",
                mitigation=("Control changes outside a defined maintenance window are a strong indicator of "
                            "either an emergency response, an unauthorized change, or a compromised source. "
                            "Cross-reference against the change-management log; if unexplained, treat as a "
                            "potential incident. Adjust the off_hours window in the tool's config to match your "
                            "actual maintenance schedule (values are UTC)."),
                references=["IEC 62443-2-1 (change management)", "NIST SP 800-82r3 §5.6"],
                mitre_attack=mitre("T1692.001", "T0816"),
            )

        if pf.restart_stop_events:
            reg.add(
                title="Device restart / STOP / cold-restart commands observed",
                severity="Critical", ot_impact=["Safety", "Availability"], likelihood="Medium",
                evidence=f"{len(pf.restart_stop_events)} events: "
                         f"{[{k: v for k, v in e.items() if k != 'epoch'} for e in pf.restart_stop_events[:8]]}",
                mitigation=("Treat any unplanned STOP/restart command as a potential incident. Restrict which "
                            "hosts may send CPU STOP/START, cold/warm restart, or diagnostic-restart requests; "
                            "many PLCs support a physical RUN/STOP keyswitch or password lock -- enable it. "
                            "Alert in real time on these function codes via an ICS-aware monitoring tool."),
                references=["IEC 62443-3-3 SR 3.x", "NIST SP 800-82r3 §5", "ICS-CERT alerts on unauthorized PLC stop"],
                mitre_attack=mitre("T0816"),
            )

        if pf.discovery_broadcasts:
            reg.add(
                title="OT device discovery / broadcast enumeration traffic observed",
                severity="Medium", ot_impact=["Confidentiality"], likelihood="Medium",
                evidence=dict(pf.discovery_broadcasts),
                mitigation=("Broadcast discovery is normal for engineering tools but is also the first step of "
                            "reconnaissance. Confirm the source is an authorized engineering/BAS workstation. "
                            "Restrict discovery broadcasts to a management VLAN and monitor discovery volume "
                            "for spikes."),
                references=["IEC 62443-3-3", "BACnet Secure Connect (BACnet/SC) guidance"],
                mitre_attack=mitre("T0888"),
            )

        if pf.arp_like_broadcast_count > cfg["broadcast_threshold"]:
            reg.add(
                title="High volume of broadcast traffic on the OT segment",
                severity="Low", ot_impact=["Availability"], likelihood="Medium",
                evidence=f"{pf.arp_like_broadcast_count} broadcast packets observed (threshold: {cfg['broadcast_threshold']})",
                mitigation=("Excessive broadcast traffic can degrade fragile OT devices (many have small network "
                            "stacks). Review switch port configuration, broadcast storm control, and VLAN "
                            "segmentation to limit broadcast domain size."),
                references=["NIST SP 800-82r3 §6.2 (network segmentation)"],
            )

        per_port = {int(k): int(v) for k, v in cfg.get("multi_talker_threshold_by_port", {}).items()}
        for port, talkers in pf.talkers_per_ot_port.items():
            limit = per_port.get(port, DEFAULT_TALKER_THRESHOLD_BY_PORT.get(port, cfg["multi_talker_threshold"]))
            if len(talkers) > limit:
                proto = OT_PORTS.get(port, str(port))
                reg.add(
                    title=f"Multiple distinct source hosts communicating on {proto} (port {port}) -- master/slave pattern violation",
                    severity="High", ot_impact=["Integrity", "Availability"], likelihood="Medium",
                    evidence=f"{len(talkers)} distinct source IPs seen (threshold: {limit}): {sorted(talkers)}",
                    mitigation=("Classic OT protocols assume a single master polling one or more slaves. More "
                                "hosts originating traffic to the same OT device/port than expected is unusual "
                                "and may indicate an unauthorized engineering laptop, a rogue device, or lateral "
                                "movement. Verify each source against an asset inventory and lock down via "
                                "switch ACLs / port security to the known master(s) only."),
                    references=["IEC 62443-3-3 SR 1.x/2.x", "NIST SP 800-82r3 §5.4 (asset inventory)"],
                    mitre_attack=mitre("T0886"),
                )

        if pf.opcua_no_security:
            reg.add(
                title="OPC UA session negotiated with SecurityPolicy = None (no signing or encryption)",
                severity="High", ot_impact=["Confidentiality", "Integrity"], likelihood="High",
                evidence="OPC UA Hello/OpenSecureChannel referencing SecurityPolicy#None observed in capture",
                mitigation=("Configure the OPC UA server to require Sign or SignAndEncrypt security modes and "
                            "disable the None security policy entirely. Use certificate-based mutual authentication "
                            "between clients and the server."),
                references=["OPC 10000-2 (OPC UA Security)", "NIST SP 800-82r3 §6"],
                mitre_attack=mitre("T0842"),
            )

        if pf.opcua_cert_issues:
            reg.add(
                title="OPC UA certificate issue(s) detected (expired or self-signed)",
                severity="Medium", ot_impact=["Confidentiality", "Integrity"], likelihood="Medium",
                evidence=str(pf.opcua_cert_issues[:8]),
                mitigation=("Expired certificates will eventually break secure sessions (or get silently "
                            "trusted anyway on lax clients); self-signed certificates provide encryption but no "
                            "real identity assurance. Issue certificates from an internal CA with a managed "
                            "renewal process, and configure clients/servers to reject expired or untrusted certs."),
                references=["OPC 10000-2 (OPC UA Security)", "NIST SP 800-82r3 §6"],
            )
        elif pf.opcua_certs_seen and not HAVE_CRYPTOGRAPHY:
            reg.add(
                title="OPC UA certificate(s) observed but not validated (cryptography library not installed)",
                severity="Low", ot_impact=["Confidentiality"], likelihood="Low",
                evidence=f"{pf.opcua_certs_seen} certificate(s) seen in OPC UA secure channel setup; "
                         f"install 'cryptography' (pip install cryptography --break-system-packages) "
                         f"to check expiry/self-signed status automatically.",
                mitigation="Install the optional 'cryptography' dependency and re-run for automatic expiry/self-signed checks.",
                references=["OPC 10000-2 (OPC UA Security)"],
            )

        if pf.snmp_community_strings:
            defaults = sorted(c for c in pf.snmp_community_strings if c.lower() in SNMP_DEFAULT_COMMUNITIES)
            sets = [e for e in pf.snmp_events if e["pdu"] == "set"]
            pairs = sorted({(e["src"], e["dst"], e["community"], e["pdu"]) for e in pf.snmp_events if e["pdu"] != "response"})
            reg.add(
                title=("SNMP with default/well-known community strings observed ({})".format(", ".join(defaults)) if defaults
                       else "SNMP v1/v2c community strings sent in cleartext"),
                severity="High" if defaults or sets else "Medium", ot_impact=["Confidentiality", "Integrity"], likelihood="High",
                evidence=(f"Community strings seen in cleartext: {sorted(pf.snmp_community_strings)}. "
                          + (f"{len(sets)} SNMP SET request(s) (configuration writes). " if sets else "")
                          + f"Requests (src -> dst, community, PDU): {pairs[:10]}"),
                mitigation=("Default SNMP v1/v2c community strings allow read (and sometimes write) access to "
                            "device configuration with no real authentication. Change to unique, non-default "
                            "strings at minimum, and migrate to SNMPv3 with authentication and encryption."),
                references=["CIS Controls v8 §4", "NIST SP 800-82r3 §6"],
                mitre_attack=mitre("T1694.001"),
            )

        if pf.external_egress_events:
            protos = set(e["protocol"] for e in pf.external_egress_events)
            severity = "High" if protos & {"HTTP", "HTTPS"} else "Medium"
            reg.add(
                title="OT-associated host communicating with external/internet address(es)",
                severity=severity, ot_impact=["Confidentiality", "Integrity", "Availability"], likelihood="Medium",
                evidence=str(pf.external_egress_events[:10]),
                mitigation=("OT devices and their directly-communicating hosts generally should not need direct "
                            "internet access. Verify each destination is expected (e.g. an approved NTP pool); "
                            "unexplained DNS/HTTP/HTTPS egress from an OT-adjacent host can indicate malware "
                            "callback (C2), unauthorized software, or a misconfigured firewall rule. Restrict "
                            "outbound access from the OT zone to an explicit allow-list via an OT-DMZ firewall."),
                references=["IEC 62443-3-2 (zones/conduits)", "NIST SP 800-82r3 §6.2"],
                mitre_attack=mitre("T0885"),
            )

    if nmap_findings:
        for host in nmap_findings.hosts:
            ip = host["ip"]
            ot_ports_found = [p for p in host["open_ports"] if p["port"] in OT_PORTS]
            it_ports_found = [p for p in host["open_ports"] if p["port"] in IT_RISK_PORTS]

            if ot_ports_found:
                proto_list = [f"{p['port']}/{OT_PORTS[p['port']]}" for p in ot_ports_found]
                reg.add(
                    title=f"OT/ICS service(s) directly reachable via network scan on {ip}",
                    severity="High", ot_impact=["Availability", "Integrity"], likelihood="High",
                    evidence=f"Open OT ports on {ip}: {proto_list}",
                    mitigation=("Confirm this host should be reachable from wherever the scan originated. OT "
                                "protocol ports should generally not be reachable from IT networks or the "
                                "internet. Apply firewall rules restricting access to known engineering "
                                "workstations/SCADA servers only, per IEC 62443 zone/conduit design."),
                    references=["IEC 62443-3-2/3-3", "NIST SP 800-82r3 §6.2"],
                    mitre_attack=mitre("T0846.001"),
                )

            if ot_ports_found and it_ports_found:
                it_list = [f"{p['port']}/{p['service'] or IT_RISK_PORTS[p['port']]}" for p in it_ports_found]
                reg.add(
                    title=f"Converged IT/OT host: {ip} exposes both OT protocol(s) and general IT services",
                    severity="Critical", ot_impact=["Safety", "Availability", "Integrity", "Confidentiality"], likelihood="Medium",
                    evidence=f"OT ports: {[p['port'] for p in ot_ports_found]}; IT-risk ports also open: {it_list}",
                    mitigation=("A single host exposing both OT protocols and general-purpose IT services "
                                "(RDP/SMB/HTTP/FTP/Telnet/VNC) is a high-value pivot point: compromise via the "
                                "IT-facing service can lead directly to control of the OT function. Move IT-style "
                                "remote access behind a jump host with MFA, disable unused services, and place "
                                "this host in its own tightly scoped zone rather than a flat OT/IT network."),
                    references=["IEC 62443-3-2 (zones/conduits)", "NIST SP 800-82r3 §5.4/§6", "Purdue Model segmentation"],
                    mitre_attack=mitre("T0866", "T0886"),
                )

            cleartext_mgmt = [p for p in it_ports_found if p["port"] in (21, 23, 80)]
            if cleartext_mgmt:
                mgmt_list = [f"{p['port']}/{p['service']}" for p in cleartext_mgmt]
                reg.add(
                    title=f"Cleartext management protocol(s) open on {ip}",
                    severity="High", ot_impact=["Confidentiality", "Integrity"], likelihood="High",
                    evidence=f"{mgmt_list}",
                    mitigation=("Telnet/FTP/plain HTTP transmit credentials and commands in cleartext. Disable "
                                "these in favor of SSH/SFTP/HTTPS where the device supports it; where legacy "
                                "equipment cannot be changed, isolate it behind a dedicated firewall and restrict "
                                "source IPs to a jump host."),
                    references=["NIST SP 800-82r3 §6", "CIS Controls v8 §4"],
                    mitre_attack=mitre("T0842"),
                )

            for p in host["open_ports"]:
                if p["port"] == 161:
                    reg.add(
                        title=f"SNMP service exposed on {ip}",
                        severity="Medium", ot_impact=["Confidentiality"], likelihood="Medium",
                        evidence=f"SNMP open on {ip} (product/version: {p['product']} {p['version']})",
                        mitigation=("Verify SNMP version and community strings (cross-reference with PCAP "
                                    "findings if available). Restrict SNMP to a management VLAN and migrate to "
                                    "SNMPv3."),
                        references=["NIST SP 800-82r3 §6"],
                        mitre_attack=mitre("T1694.001"),
                    )

        reg.add(
            title="Active scanning risk to fragile OT/ICS devices",
            severity="Medium", ot_impact=["Availability", "Safety"], likelihood="Low",
            evidence="General methodology caveat -- applies whenever intrusive Nmap scans "
                     "(service/version detection, OS fingerprinting, scripts) are run against live OT devices.",
            mitigation=("Many PLCs/RTUs run minimal TCP/IP stacks and have crashed or entered fail states from "
                        "routine scans (SYN floods, malformed probes, aggressive -sV/-A). Prefer passive PCAP-based "
                        "asset discovery for production OT networks; if active scanning is required, use ICS-aware "
                        "tools/rate-limited scans, get change-management approval, scan during a maintenance window, "
                        "and have rollback/restart procedures ready."),
            references=["NIST SP 800-82r3 §5.4", "SANS ICS security guidance on active scanning"],
            mitre_attack=mitre("T0846.001"),
        )

    if cve_matches:
        for m in cve_matches:
            reg.add(
                title=f"Potential known vulnerability match on {m['ip']}:{m['port']} -- {m['cve']}",
                severity=m.get("severity", "Medium"),
                ot_impact=["Integrity", "Availability"], likelihood="Low",
                evidence=f"Nmap-reported service/version '{m['product_version']}' matched CVE database keyword(s) "
                         f"for {m['cve']} (CVSS {m.get('cvss', 'n/a')}). {m.get('summary', '')} Source: {m.get('source', 'n/a')}",
                mitigation=("This is a KEYWORD MATCH, not a confirmed vulnerable-version determination -- verify "
                            "the exact affected version range against the source advisory before acting. If "
                            "confirmed, apply the vendor patch/mitigation or the CISA advisory's workaround, "
                            "and prioritize based on exploitability and exposure (is this port reachable beyond "
                            "the engineering LAN?)."),
                references=[m.get("source", ""), m["cve"]],
            )

    if baseline_diff:
        if baseline_diff.get("new_talkers"):
            reg.add(
                title="New host(s) communicating on an OT protocol not seen in the baseline",
                severity="High", ot_impact=["Integrity", "Availability"], likelihood="Medium",
                evidence=str(baseline_diff["new_talkers"]),
                mitigation=("A new source talking to an OT device that wasn't present in the baseline capture "
                            "warrants investigation -- confirm it against your asset inventory and change records "
                            "before assuming it's benign (new engineering laptop, replaced HMI, etc.)."),
                references=["NIST SP 800-82r3 §5.4 (asset inventory)"],
                mitre_attack=mitre("T0846"),
            )
        if baseline_diff.get("new_protocols"):
            reg.add(
                title=f"New OT protocol(s) observed that were not present in the baseline: {', '.join(baseline_diff['new_protocols'])}",
                severity="Medium", ot_impact=["Confidentiality", "Integrity"], likelihood="Medium",
                evidence=str(baseline_diff["new_protocols"]),
                mitigation="A protocol appearing for the first time can indicate a new device, a repurposed network segment, or unauthorized equipment. Confirm against change records.",
                references=["NIST SP 800-82r3 §5.4"],
            )
        if baseline_diff.get("new_open_ports"):
            reg.add(
                title="New open port(s) detected relative to the baseline Nmap scan",
                severity="High", ot_impact=["Availability", "Integrity"], likelihood="Medium",
                evidence=str(baseline_diff["new_open_ports"]),
                mitigation=("New listening services since the baseline scan should be explained by a known "
                            "change (patch, upgrade, new device). If unexplained, treat as a potential "
                            "misconfiguration or compromise and investigate before the next maintenance window."),
                references=["NIST SP 800-82r3 §5.4", "CIS Controls v8 §4"],
                mitre_attack=mitre("T0846.001"),
            )

    return reg


# ---------------------------------------------------------------------------
# Executive summary
# ---------------------------------------------------------------------------

def generate_executive_summary(reg, pf, nf):
    sorted_risks = reg.sorted()
    sev_counts = Counter(r["severity"] for r in sorted_risks)
    total = len(sorted_risks)
    critical = sev_counts.get("Critical", 0)
    high = sev_counts.get("High", 0)
    medium = sev_counts.get("Medium", 0)
    low = sev_counts.get("Low", 0)

    impact_counter = Counter()
    for r in sorted_risks:
        for imp in r["ot_impact"]:
            impact_counter[imp] += 1
    top_impacts = [imp for imp, _ in impact_counter.most_common(3)]

    inputs_desc = []
    if pf:
        inputs_desc.append(f"a packet capture of {pf.packet_count} packets")
    if nf:
        inputs_desc.append(f"an Nmap scan of {len(nf.hosts)} host(s)")
    inputs_str = " and ".join(inputs_desc) if inputs_desc else "the provided inputs"

    paragraphs = []
    paragraphs.append(
        f"This assessment analyzed {inputs_str} from an OT/ICS network and identified {total} distinct "
        f"risk finding(s): {critical} Critical, {high} High, {medium} Medium, and {low} Low severity. "
        + (f"The most represented impact categories are {', '.join(top_impacts)}, indicating the findings "
           f"skew toward risks that could directly affect physical process safety and availability rather "
           f"than purely IT-style confidentiality concerns."
           if top_impacts and "Safety" in top_impacts or "Availability" in top_impacts
           else f"The most represented impact categories are {', '.join(top_impacts)}." if top_impacts else "")
    )

    if pf:
        detail_bits = []
        if pf.write_events:
            detail_bits.append(f"{len(pf.write_events)} write/control command(s) observed on the wire")
        if pf.restart_stop_events:
            detail_bits.append(f"{len(pf.restart_stop_events)} device restart/stop command(s) observed")
        if pf.external_egress_events:
            detail_bits.append(f"{len(pf.external_egress_events)} instance(s) of an OT-associated host reaching an external/internet address")
        if pf.goose_frame_count:
            detail_bits.append(f"{pf.goose_frame_count} IEC 61850 GOOSE (protection/trip) frame(s)")
        if detail_bits:
            paragraphs.append("Specifically, the capture contains " + "; ".join(detail_bits) + ".")

    if nf:
        converged = sum(
            1 for h in nf.hosts
            if any(p["port"] in OT_PORTS for p in h["open_ports"]) and any(p["port"] in IT_RISK_PORTS for p in h["open_ports"])
        )
        if converged:
            paragraphs.append(
                f"The Nmap scan found {converged} host(s) exposing both OT protocols and general-purpose IT "
                f"services on the same device -- these converged hosts represent the highest-value targets for "
                f"an attacker moving from IT to OT and should be segmented as a priority."
            )

    if critical or high:
        paragraphs.append(
            f"Priority should go to the {critical + high} Critical/High severity item(s) in the risk register "
            f"below, particularly any involving Safety or Availability impact, before addressing Medium/Low "
            f"findings. This report is a fast-triage tool and does not replace a certified ICS security "
            f"assessment; validate each finding against your asset inventory and change records before acting."
        )
    else:
        paragraphs.append(
            "No Critical or High severity findings were identified in this pass. This does not confirm the "
            "network is free of risk -- it reflects only what is visible in the provided capture/scan. Continue "
            "periodic passive monitoring and re-run this analysis against fresh captures."
        )

    return paragraphs


# ---------------------------------------------------------------------------
# Report rendering: Markdown / JSON / CSV / PDF
# ---------------------------------------------------------------------------

def render_markdown(reg, pcap_path, nmap_path, pf, nf, baseline_diff=None, exec_summary=None):
    lines = []
    lines.append("# OT Network Risk Assessment Report")
    lines.append("")
    lines.append(f"*Generated: {now_iso()}*")
    lines.append("")
    lines.append("**Inputs analyzed:**")
    lines.append(f"- PCAP: `{pcap_path}`" if pcap_path else "- PCAP: not provided")
    lines.append(f"- Nmap XML: `{nmap_path}`" if nmap_path else "- Nmap XML: not provided")
    lines.append("")
    lines.append("> This report is a fast-triage tool, not a certified ICS security assessment. "
                  "Validate every finding before acting on it, especially before restricting or "
                  "changing anything on a live production OT network.")
    lines.append("")

    if exec_summary:
        lines.append("## Executive Summary")
        lines.append("")
        for para in exec_summary:
            if para:
                lines.append(para)
                lines.append("")

    sorted_risks = reg.sorted()
    sev_counts = Counter(r["severity"] for r in sorted_risks)
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Total risks identified: **{len(sorted_risks)}**")
    for sev in ("Critical", "High", "Medium", "Low"):
        if sev_counts.get(sev):
            lines.append(f"  - {sev}: {sev_counts[sev]}")
    lines.append("")

    if pf:
        lines.append("### PCAP Overview")
        lines.append(f"- Packets analyzed: {pf.packet_count}")
        if pf.ot_flows:
            lines.append(f"- OT protocol traffic observed: {dict(pf.ot_flows)}")
        else:
            lines.append("- No traffic matched known OT protocol ports.")
        extra_proto_counts = {
            "PROFINET frames": pf.profinet_frame_count, "EtherCAT frames": pf.ethercat_frame_count,
            "IEC 61850 GOOSE frames": pf.goose_frame_count, "IEC 61850 SV frames": pf.sv_frame_count,
            "PTP (L2) frames": pf.ptp_l2_frame_count,
        }
        nonzero_extra = {k: v for k, v in extra_proto_counts.items() if v}
        if nonzero_extra:
            lines.append(f"- Ethertype-based OT protocols observed: {nonzero_extra}")
        if pf.external_egress_events:
            lines.append(f"- External/internet egress events from OT hosts: {len(pf.external_egress_events)}")
        lines.append("")

    if nf:
        lines.append("### Nmap Overview")
        lines.append(f"- Hosts scanned: {len(nf.hosts)}")
        for h in nf.hosts:
            open_summary = ", ".join(f"{p['port']}/{p['service'] or '?'}" for p in h["open_ports"]) or "none open"
            lines.append(f"  - {h['ip']} ({h['os'] or 'OS unknown'}): {open_summary}")
        lines.append("")

    if baseline_diff:
        lines.append("### Baseline Drift Summary")
        lines.append(f"- New OT talkers: {len(baseline_diff.get('new_talkers', []))}")
        lines.append(f"- New protocols: {baseline_diff.get('new_protocols', [])}")
        lines.append(f"- New open ports: {len(baseline_diff.get('new_open_ports', []))}")
        lines.append("")

    lines.append("## Prioritized Risk Register")
    lines.append("")
    lines.append("| # | Risk | Severity | OT Impact | Likelihood | MITRE ATT&CK (ICS) |")
    lines.append("|---|------|----------|-----------|------------|---------------------|")
    for r in sorted_risks:
        mitre_str = ", ".join(f"{m['id']}" for m in r["mitre_attack"]) or "--"
        lines.append(f"| {r['id']} | {r['title']} | {r['severity']} | {', '.join(r['ot_impact'])} | {r['likelihood']} | {mitre_str} |")
    lines.append("")

    lines.append("## Risk Detail & Mitigations")
    lines.append("")
    for r in sorted_risks:
        lines.append(f"### {r['id']}: {r['title']}")
        lines.append(f"- **Severity:** {r['severity']}  |  **Likelihood:** {r['likelihood']}  |  **OT Impact:** {', '.join(r['ot_impact'])}")
        lines.append(f"- **Evidence:** {r['evidence']}")
        lines.append(f"- **Mitigation:** {r['mitigation']}")
        lines.append(f"- **References:** {', '.join(x for x in r['references'] if x)}")
        if r["mitre_attack"]:
            mitre_detail = ", ".join("{} ({})".format(m["id"], m["name"]) for m in r["mitre_attack"])
            lines.append(f"- **MITRE ATT&CK for ICS:** {mitre_detail}")
        lines.append("")

    return "\n".join(lines)


def render_json(reg, pcap_path, nmap_path, pf, nf, baseline_diff=None, exec_summary=None, cve_matches=None):
    out = {
        "generated": now_iso(),
        "inputs": {"pcap": pcap_path, "nmap_xml": nmap_path},
        "executive_summary": exec_summary or [],
        "summary": {"total_risks": len(reg.risks), "by_severity": dict(Counter(r["severity"] for r in reg.risks))},
        "pcap_overview": None,
        "nmap_overview": None,
        "cve_matches": cve_matches or [],
        "baseline_diff": baseline_diff,
        "risks": reg.sorted(),
    }
    if pf:
        out["pcap_overview"] = {
            "packet_count": pf.packet_count, "ot_protocol_traffic": dict(pf.ot_flows),
            "write_event_count": len(pf.write_events), "restart_stop_event_count": len(pf.restart_stop_events),
            "discovery_broadcasts": dict(pf.discovery_broadcasts),
            "profinet_frame_count": pf.profinet_frame_count, "ethercat_frame_count": pf.ethercat_frame_count,
            "goose_frame_count": pf.goose_frame_count, "sv_frame_count": pf.sv_frame_count,
            "ptp_l2_frame_count": pf.ptp_l2_frame_count, "external_egress_events": pf.external_egress_events,
            "opcua_cert_issues": pf.opcua_cert_issues, "parse_errors": pf.errors[:20],
        }
    if nf:
        out["nmap_overview"] = {"host_count": len(nf.hosts), "hosts": nf.hosts, "parse_errors": nf.errors}
    return json.dumps(out, indent=2, default=str)


def render_csv(reg, path):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "ID", "Title", "Severity", "Likelihood", "OT Impact", "MITRE ATT&CK (ICS)",
            "Evidence", "Mitigation", "References", "Status", "Owner", "Due Date"
        ])
        for r in reg.sorted():
            writer.writerow([
                r["id"], r["title"], r["severity"], r["likelihood"],
                "; ".join(r["ot_impact"]),
                "; ".join(f"{m['id']} ({m['name']})" for m in r["mitre_attack"]),
                str(r["evidence"]), r["mitigation"], "; ".join(x for x in r["references"] if x),
                "", "", "",  # blank tracking columns for the user to fill in
            ])


def _severity_color(sev):
    return {
        "Critical": colors.HexColor("#b91c1c"),
        "High": colors.HexColor("#c2410c"),
        "Medium": colors.HexColor("#a16207"),
        "Low": colors.HexColor("#15803d"),
    }.get(sev, colors.grey)


def render_pdf(reg, pcap_path, nmap_path, pf, nf, path, baseline_diff=None, exec_summary=None):
    if not HAVE_REPORTLAB:
        return False

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallBody", parent=styles["Normal"], fontSize=8.5, leading=11))
    styles.add(ParagraphStyle(name="TitleSmall", parent=styles["Heading2"], fontSize=13, spaceAfter=6))
    styles.add(ParagraphStyle(name="Caveat", parent=styles["Normal"], fontSize=9, textColor=colors.grey, spaceAfter=10))

    doc = SimpleDocTemplate(path, pagesize=letter, topMargin=0.6 * inch, bottomMargin=0.6 * inch,
                             leftMargin=0.6 * inch, rightMargin=0.6 * inch)
    story = []

    story.append(Paragraph("OT Network Risk Assessment Report", styles["Title"]))
    story.append(Paragraph(f"Generated: {now_iso()}", styles["Normal"]))
    inputs_line = []
    if pcap_path:
        inputs_line.append(f"PCAP: {pcap_path}")
    if nmap_path:
        inputs_line.append(f"Nmap XML: {nmap_path}")
    story.append(Paragraph(" | ".join(inputs_line) if inputs_line else "No inputs recorded", styles["Normal"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "This report is a fast-triage tool, not a certified ICS security assessment. Validate every "
        "finding before acting on it, especially before restricting or changing anything on a live "
        "production OT network.", styles["Caveat"]))

    if exec_summary:
        story.append(Paragraph("Executive Summary", styles["TitleSmall"]))
        for para in exec_summary:
            if para:
                story.append(Paragraph(para, styles["Normal"]))
                story.append(Spacer(1, 6))
        story.append(Spacer(1, 8))

    sorted_risks = reg.sorted()
    sev_counts = Counter(r["severity"] for r in sorted_risks)
    story.append(Paragraph("Summary", styles["TitleSmall"]))
    summary_data = [["Severity", "Count"]]
    for sev in ("Critical", "High", "Medium", "Low"):
        if sev_counts.get(sev):
            summary_data.append([sev, str(sev_counts[sev])])
    summary_table = Table(summary_data, colWidths=[2 * inch, 1 * inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 14))

    story.append(Paragraph("Prioritized Risk Register", styles["TitleSmall"]))
    table_data = [["ID", "Risk", "Severity", "OT Impact", "Likelihood"]]
    for r in sorted_risks:
        table_data.append([
            r["id"],
            Paragraph(r["title"], styles["SmallBody"]),
            r["severity"],
            Paragraph(", ".join(r["ot_impact"]), styles["SmallBody"]),
            r["likelihood"],
        ])
    risk_table = Table(table_data, colWidths=[0.55 * inch, 2.9 * inch, 0.7 * inch, 1.55 * inch, 0.8 * inch], repeatRows=1)
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
    ]
    for row_i, r in enumerate(sorted_risks, start=1):
        style_cmds.append(("TEXTCOLOR", (2, row_i), (2, row_i), _severity_color(r["severity"])))
        style_cmds.append(("FONTNAME", (2, row_i), (2, row_i), "Helvetica-Bold"))
    risk_table.setStyle(TableStyle(style_cmds))
    story.append(risk_table)
    story.append(PageBreak())

    story.append(Paragraph("Risk Detail & Mitigations", styles["TitleSmall"]))
    for r in sorted_risks:
        block = []
        block.append(Paragraph(f"{r['id']}: {r['title']}", styles["Heading3"]))
        sev_hex = "#" + _severity_color(r["severity"]).hexval()[2:]
        block.append(Paragraph(
            f"<b>Severity:</b> <font color='{sev_hex}'>{r['severity']}</font> "
            f"&nbsp;|&nbsp; <b>Likelihood:</b> {r['likelihood']} &nbsp;|&nbsp; "
            f"<b>OT Impact:</b> {', '.join(r['ot_impact'])}", styles["SmallBody"]))
        block.append(Paragraph(f"<b>Evidence:</b> {str(r['evidence'])}", styles["SmallBody"]))
        block.append(Paragraph(f"<b>Mitigation:</b> {r['mitigation']}", styles["SmallBody"]))
        refs = ", ".join(x for x in r["references"] if x)
        if refs:
            block.append(Paragraph(f"<b>References:</b> {refs}", styles["SmallBody"]))
        if r["mitre_attack"]:
            mstr = ", ".join(f"{m['id']} ({m['name']})" for m in r["mitre_attack"])
            block.append(Paragraph(f"<b>MITRE ATT&amp;CK for ICS:</b> {mstr}", styles["SmallBody"]))
        block.append(Spacer(1, 10))
        story.append(KeepTogether(block))

    doc.build(story)
    return True


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Analyze OT PCAP + Nmap output for OT/ICS security risk.")
    parser.add_argument("--pcap", help="Path to a PCAP file (e.g. exported from Wireshark)")
    parser.add_argument("--nmap-xml", help="Path to Nmap XML output (nmap -oX)")
    parser.add_argument("--out-prefix", default="ot_risk_report", help="Output file prefix (default: ot_risk_report)")
    parser.add_argument("--config", help="Path to optional JSON config (extra ports, thresholds, off-hours window)")
    parser.add_argument("--cve-db", help="Path to optional JSON CVE database to correlate against Nmap product/version strings")
    parser.add_argument("--baseline-out", help="Save a baseline JSON of observed assets/protocols for future drift comparisons")
    parser.add_argument("--baseline-in", help="Compare this run against a previously saved baseline JSON")
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF generation even if reportlab is installed")
    args = parser.parse_args()

    if not args.pcap and not args.nmap_xml:
        parser.error("Provide at least one of --pcap or --nmap-xml")

    cfg = load_config(args.config)
    apply_config_ports(cfg)
    cve_db = load_cve_db(args.cve_db)

    pf = None
    nf = None

    if args.pcap:
        print(f"[*] Analyzing PCAP: {args.pcap}")
        pf = analyze_pcap(args.pcap)
        print(f"    -> {pf.packet_count} packets, OT protocols seen: {dict(pf.ot_flows)}")

    if args.nmap_xml:
        print(f"[*] Analyzing Nmap XML: {args.nmap_xml}")
        nf = analyze_nmap_xml(args.nmap_xml)
        print(f"    -> {len(nf.hosts)} hosts parsed")

    cve_matches = match_cves(nf, cve_db) if cve_db else []
    if cve_db:
        print(f"    -> {len(cve_matches)} potential CVE keyword match(es) against {len(cve_db)} CVE DB entries")

    baseline_diff = None
    if args.baseline_in:
        with open(args.baseline_in) as f:
            baseline = json.load(f)
        baseline_diff = diff_baseline(baseline, pf, nf)
        print(f"[*] Compared against baseline {args.baseline_in}: "
              f"{len(baseline_diff['new_talkers'])} new talker groups, "
              f"{len(baseline_diff['new_protocols'])} new protocols, "
              f"{len(baseline_diff['new_open_ports'])} hosts with new open ports")

    reg = build_risk_register(pf, nf, config=cfg, baseline_diff=baseline_diff, cve_matches=cve_matches)
    exec_summary = generate_executive_summary(reg, pf, nf)

    md = render_markdown(reg, args.pcap, args.nmap_xml, pf, nf, baseline_diff, exec_summary)
    js = render_json(reg, args.pcap, args.nmap_xml, pf, nf, baseline_diff, exec_summary, cve_matches)

    md_path = f"{args.out_prefix}.md"
    json_path = f"{args.out_prefix}.json"
    csv_path = f"{args.out_prefix}.csv"
    pdf_path = f"{args.out_prefix}.pdf"

    with open(md_path, "w") as f:
        f.write(md)
    with open(json_path, "w") as f:
        f.write(js)
    render_csv(reg, csv_path)

    print(f"[*] Wrote {md_path}, {json_path}, {csv_path}")

    if not args.no_pdf:
        if HAVE_REPORTLAB:
            render_pdf(reg, args.pcap, args.nmap_xml, pf, nf, pdf_path, baseline_diff, exec_summary)
            print(f"[*] Wrote {pdf_path}")
        else:
            print("[*] Skipped PDF -- install with: pip install reportlab --break-system-packages")

    print(f"[*] {len(reg.risks)} risks identified.")

    if args.baseline_out:
        baseline = build_baseline(pf, nf)
        with open(args.baseline_out, "w") as f:
            json.dump(baseline, f, indent=2)
        print(f"[*] Wrote baseline to {args.baseline_out}")


if __name__ == "__main__":
    main()
