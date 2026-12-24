#!/usr/bin/env python3
"""Integration tests for the C implementation using the bundled synthetic PCAP."""
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build" / "cnet_sentinel"
PCAP = ROOT / "samples" / "demo.pcap"


def main():
    if not BIN.exists():
        raise SystemExit("Build first with: make")
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "flows.jsonl"
        proc = subprocess.run([
            str(BIN), "--read", str(PCAP), "--output", str(output),
            "--port-scan-threshold", "5", "--rate-threshold", "5",
            "--byte-threshold", "100000",
        ], capture_output=True, text=True, check=True)
        rows = [json.loads(line) for line in output.read_text().splitlines() if line.strip()]
        assert len(rows) == 12, f"expected 12 flows, got {len(rows)}"
        scan_rows = [r for r in rows if r["src_ip"] == "192.0.2.10"]
        assert len(scan_rows) == 10
        assert all("PORT_SCAN_CANDIDATE" in r["alerts"] for r in scan_rows)
        completed = next(r for r in rows if r["src_ip"] == "192.0.2.11")
        assert completed["packets"] == 3
        assert completed["forward_packets"] == 2
        assert completed["reverse_packets"] == 1
        assert completed["tcp_synack"] == 1
        assert any(r["protocol"] == "UDP" and r["dst_port"] == 53 for r in rows)
        assert "flows=12" in proc.stderr
    print("C integration tests passed (synthetic PCAP: parser, aggregation, heuristics, JSONL).")


if __name__ == "__main__":
    main()
