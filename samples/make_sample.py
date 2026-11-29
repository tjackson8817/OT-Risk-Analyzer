"""Builds a SYNTHETIC sample capture + Nmap scan of a fictional water treatment plant
("Example Water Treatment Plant") for demonstrating OT Risk Analyzer. No real network data."""
import struct
from datetime import datetime, timezone
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

def ep(y, mo, d, h, mi, s=0):
    return datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc).timestamp()

HMI, EWS, PLC_AB, PLC_S7, RTU, BAC, HIST, MBGW, ROGUE = ("10.10.20.5", "10.10.20.6", "10.10.20.10", "10.10.20.11",
    "10.10.20.20", "10.10.20.30", "10.10.20.40", "10.10.20.12", "10.10.10.77")
pkts = []
def tcp(src, dst, dport, payload, t, sport=49152):
    p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA") / Raw(payload); p.time = t; pkts.append(p)
def udp(src, dst, dport, payload, t, sport=49200):
    p = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload); p.time = t; pkts.append(p)

day = ep(2026, 11, 12, 14, 0)          # Thursday 14:00 UTC, business hours
night = ep(2026, 11, 14, 2, 13)        # Saturday 02:13 UTC, outside maintenance window

def modbus(txn, fc, data): return struct.pack(">HHHB", txn, 0, len(data) + 2, 1) + bytes([fc]) + data
# Normal HMI polling of the Modbus gateway (read holding registers)
for i in range(30): tcp(HMI, MBGW, 502, modbus(i, 3, struct.pack(">HH", 0, 10)), day + i * 2)
# Business-hours setpoint write from HMI
tcp(HMI, MBGW, 502, modbus(100, 6, struct.pack(">HH", 40, 1200)), day + 70)
# Off-hours writes from an IT-subnet host (also a second Modbus talker)
tcp(ROGUE, MBGW, 502, modbus(200, 6, struct.pack(">HH", 40, 3500)), night)
tcp(ROGUE, MBGW, 502, modbus(201, 15, struct.pack(">HHB", 0, 8, 1) + b"\xff"), night + 4)

# DNP3: HMI -> RTU Direct Operate (business hours) and a Cold Restart at night
def dnp3(fc): return b"\x05\x64\x0b\xc4\x0a\x00\x01\x00\x00\x00" + bytes([0xC0, 0xC1, fc]) + b"\x0c\x01\x28\x01\x00"
tcp(HMI, RTU, 20000, dnp3(5), day + 120)
tcp(ROGUE, RTU, 20000, dnp3(13), night + 30)

# S7comm: PLC STOP sent from the engineering workstation
s7 = b"\x03\x00\x00\x21\x02\xf0\x80" + b"\x32\x01\x00\x00\x00\x01\x00\x10\x00\x00" + b"\x00\x00\x29\x00\x00\x00\x00\x00\x09P_PROGRAM"
tcp(EWS, PLC_S7, 102, s7, night + 60)

# EtherNet/IP: CIP Write Tag Service to tag 'PumpSpeed_SP' on the ControlLogix
tag = b"PumpSpeed_SP"
epath = b"\x91" + bytes([len(tag)]) + tag + (b"\x00" if len(tag) % 2 else b"")
cip = bytes([0x4D, len(epath) // 2]) + epath + b"\xca\x00\x01\x00" + struct.pack("<f", 1750.0)
cpf = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0x0000, 0) + struct.pack("<HH", 0x00B2, len(cip)) + cip
enip = struct.pack("<HHIIQI", 0x006F, len(cpf), 0x1A2B3C4D, 0, 0, 0) + cpf
tcp(EWS, PLC_AB, 44818, enip, night + 90)
# EtherNet/IP ListIdentity discovery broadcast
udp(EWS, "10.10.20.255", 44818, struct.pack("<HHIIQI", 0x0063, 0, 0, 0, 0, 0), day + 300)

# BACnet: Who-Is broadcast + WriteProperty to the chiller controller
udp(EWS, "10.10.20.255", 47808, b"\x81\x0b\x00\x0c\x01\x20\xff\xff\x00\xff\x10\x08", day + 310, sport=47808)
udp(HMI, BAC, 47808, b"\x81\x0a\x00\x13\x01\x04\x00\x05\x01\x0f\x0c\x00\x80\x00\x01\x19\x55\x3e\x44", day + 320, sport=47808)

# OPC UA with SecurityPolicy#None (historian -> ControlLogix gateway)
uri = b"http://opcfoundation.org/UA/SecurityPolicy#None"
opn = b"OPNF" + struct.pack("<II", 0, 0) + struct.pack("<I", len(uri)) + uri + struct.pack("<i", -1)
tcp(HIST, PLC_AB, 4840, opn, day + 400)

# SNMP v2c with community 'public' to the RTU
udp(HMI, RTU, 161, b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00", day + 500)

# Historian talking to the internet (DNS + HTTPS) -- OT host egress
udp(HIST, "8.8.8.8", 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07updates\x06vendor\x03com\x00\x00\x01\x00\x01", day + 600)
tcp(HIST, "52.14.88.201", 443, b"\x16\x03\x01\x00\x05hello", day + 601)

# IEC 61850 GOOSE frames (substation feed) and a PROFINET DCP Identify
for i in range(5):
    g = Ether(dst="01:0c:cd:01:00:01", type=0x88B8) / Raw(b"\x00\x01\x00\x20\x00\x00\x00\x00" + b"\x61\x14GOOSE-BKR1-TRIP" ); g.time = day + 700 + i; pkts.append(g)
d = Ether(dst="01:0e:cf:00:00:00", type=0x8892) / Raw(b"\xfe\xfe\x05\x00\x00\x00\x00\x01\x00\x00\x00\x04\xff\xff\x00\x00"); d.time = day + 710; pkts.append(d)

pkts.sort(key=lambda p: p.time)
wrpcap("example_water_plant.pcap", pkts)
print(len(pkts), "packets")

NMAP = """<?xml version="1.0"?>
<!-- SYNTHETIC sample scan of a fictional plant, for demonstrating OT Risk Analyzer -->
<nmaprun scanner="nmap" args="nmap -sV -p 21,23,80,102,161,445,502,3389,4840,20000,44818,47808 -oX example_water_plant_nmap.xml 10.10.20.0/24" start="1763089200" version="7.95">
{hosts}
</nmaprun>"""
def host(ip, os, ports):
    ps = "\n".join(f'    <port protocol="{pr}" portid="{p}"><state state="open"/><service name="{n}"{(" product=%r" % prod) if prod else ""}{(" version=%r" % ver) if ver else ""}/></port>' for p, pr, n, prod, ver in ports)
    return f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>\n{ps}\n  </ports><os><osmatch name="{os}" accuracy="90"/></os></host>'
hosts = [
  host(PLC_AB, "Rockwell Automation embedded", [(44818, "tcp", "EtherNet-IP-2", "Rockwell Automation ControlLogix 5580", "33.011"), (80, "tcp", "http", "Rockwell embedded web server", None), (4840, "tcp", "opcua-tcp", None, None)]),
  host(PLC_S7, "Siemens SIMATIC embedded", [(102, "tcp", "iso-tsap", "Siemens SIMATIC S7-1200", "V4.5"), (80, "tcp", "http", "Siemens S7-1200 web server", None)]),
  host(MBGW, "Linux 4.x (embedded)", [(502, "tcp", "modbus", "Moxa MGate Modbus gateway", "4.2"), (23, "tcp", "telnet", None, None), (80, "tcp", "http", None, None)]),
  host(RTU, "embedded", [(20000, "tcp", "dnp", "SEL RTU DNP3 outstation", None), (161, "udp", "snmp", "net-snmp", "v2c")]),
  host(BAC, "embedded", [(47808, "udp", "bacnet", "Building controller", None), (23, "tcp", "telnet", None, None)]),
  host(EWS, "Microsoft Windows 10", [(3389, "tcp", "ms-wbt-server", "Microsoft Terminal Services", None), (445, "tcp", "microsoft-ds", None, None), (44818, "tcp", "EtherNet-IP-2", "Studio 5000 Logix Designer", "32.00")]),
  host(HIST, "Microsoft Windows Server 2016", [(4840, "tcp", "opcua-tcp", "OPC UA historian server", None), (445, "tcp", "microsoft-ds", None, None), (3389, "tcp", "ms-wbt-server", None, None), (21, "tcp", "ftp", "Microsoft ftpd", None)]),
  host(HMI, "Microsoft Windows 10", [(3389, "tcp", "ms-wbt-server", None, None), (5900, "tcp", "vnc", "TightVNC", "2.8")]),
]
open("example_water_plant_nmap.xml", "w").write(NMAP.format(hosts="\n".join(hosts)))
print("nmap xml written")
