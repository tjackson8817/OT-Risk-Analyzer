# OT Risk Analyzer v3.1 - sample run (Example Water Treatment Plant)

All data here is **synthetic**: the plant, hosts and traffic are made up for demonstration.

## Inputs

| File | What it is |
|---|---|
| `example_water_plant.pcap` | 50-packet capture: Modbus polling and writes, DNP3 Direct Operate and Cold Restart, S7 PLC STOP, EtherNet/IP Write Tag (`PumpSpeed_SP`), BACnet Who-Is and WriteProperty, OPC UA SecurityPolicy#None, SNMP `public`, historian DNS/HTTPS to the internet, IEC 61850 GOOSE, PROFINET DCP |
| `example_water_plant_nmap.xml` | 8-host Nmap -sV scan (ControlLogix, S7-1200, Moxa gateway, SEL RTU, BACnet controller, engineering workstation, historian, HMI) |
| `example_cve_db.json`, `example_config.json` | The CVE database and config shipped with the tool |
| `make_sample.py` | The script that generated the two inputs |

## Command

```
python ot_risk_analyzer.py --pcap example_water_plant.pcap --nmap-xml example_water_plant_nmap.xml \
   --cve-db example_cve_db.json --config example_config.json \
   --out-prefix Example_Water_Plant_OT_Risk_Report --baseline-out example_baseline.json
```

## Outputs (v3.1, 22 November 2026)

- `Example_Water_Plant_OT_Risk_Report.pdf` / `.md` / `.csv` / `.json`: **38 risks: 8 Critical, 25 High, 5 Medium**
- `example_baseline.json`: a baseline for a later `--baseline-in` drift comparison

Compared with v3.0, the report adds one finding: the default SNMP community string `public` seen in the capture. ATT&CK for ICS IDs follow the October 2026 release (for example T1692.001 instead of the retired T0855, and T1694.001 instead of T0812).
