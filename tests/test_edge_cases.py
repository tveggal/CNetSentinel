#!/usr/bin/env python3
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'build' / 'cnet_sentinel'
PCAP = ROOT / 'samples' / 'edge_cases.pcap'

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / 'edge.jsonl'
    subprocess.run([str(BIN), '--read', str(PCAP), '--output', str(out)], check=True)
    rows = [json.loads(x) for x in out.read_text().splitlines() if x.strip()]
    assert len(rows) == 2, rows
    assert any(x['protocol'] == 'UDP' and x['src_ip'] == '203.0.113.10' for x in rows)
    assert any(x['protocol'] == 'TCP' and x['src_ip'] == '2001:db8::10' for x in rows)
print('C parser edge-case tests passed (VLAN IPv4 UDP, IPv6 TCP).')
