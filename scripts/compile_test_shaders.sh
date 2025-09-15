#!/bin/bash
# Compile Metal test shaders to AIR (LLVM bitcode) and metallib.
#
# NOTE: Native GPU code (binary archives) requires the Metal API at runtime.
# This script generates metallib files (AIR), which contain LLVM IR, not
# native code. To get native code, use a Swift/ObjC program that creates
# an MTLBinaryArchive from the metallib.
#
# Usage:
#   ./compile_test_shaders.sh [output_dir]
#
# Requires: macOS with Xcode command line tools

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
METAL_DIR="${SCRIPT_DIR}/../test/metal"
OUTPUT_DIR="${1:-${SCRIPT_DIR}/../test/kernels}"

mkdir -p "$OUTPUT_DIR"

echo "=== Compiling Metal test shaders ==="
echo "Source: ${METAL_DIR}"
echo "Output: ${OUTPUT_DIR}"
echo

for metal_file in "${METAL_DIR}"/*.metal; do
    basename=$(basename "$metal_file" .metal)
    air_file="${OUTPUT_DIR}/${basename}.air"
    metallib_file="${OUTPUT_DIR}/${basename}.metallib"

    echo "Compiling: ${basename}.metal"

    # Compile to AIR (LLVM bitcode)
    if xcrun metal -c "$metal_file" -o "$air_file" 2>/dev/null; then
        # Link to metallib
        if xcrun metallib "$air_file" -o "$metallib_file" 2>/dev/null; then
            echo "  -> ${metallib_file} ($(wc -c < "$metallib_file") bytes)"
            rm -f "$air_file"
        else
            echo "  ERROR: metallib linking failed"
        fi
    else
        echo "  ERROR: compilation failed"
    fi
done

echo
echo "=== Done ==="
echo "Note: These are AIR (LLVM bitcode) metallib files."
echo "To get native GPU code, create MTLBinaryArchive via Metal API."
echo "See scripts/generate_binary_archive.swift for a template."
