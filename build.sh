#!/bin/bash
# Build script for DPI Engine Java

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$SCRIPT_DIR/src"
OUT_DIR="$SCRIPT_DIR/out"
TEST_PCAP="$SCRIPT_DIR/test/test_dpi.pcap"

echo "========================================="
echo "  DPI Engine Java — Build"
echo "========================================="

# Clean and create output directory
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

# Compile
echo "[1/2] Compiling..."
javac -d "$OUT_DIR" "$SRC_DIR"/dpi/*.java
echo "      Compiled $(find "$OUT_DIR" -name '*.class' | wc -l) class files"

# Quick verification
echo "[2/2] Verifying..."
if [ -f "$TEST_PCAP" ]; then
    java -cp "$OUT_DIR" dpi.DPIEngine "$TEST_PCAP" /dev/null 2>&1 | tail -5
    echo ""
    echo "Build successful! Run with:"
    echo "  java -cp out dpi.ModularDPIEngine test/test_dpi.pcap output.pcap --block-app YouTube --lbs 2 --fps 2"
else
    echo "Build successful! (no test PCAP found for verification)"
    echo "Run with:"
    echo "  java -cp out dpi.ModularDPIEngine <input.pcap> <output.pcap>"
fi
