#!/usr/bin/env swift
// Generate Metal Binary Archives from metallib files.
//
// This creates native GPU code from compiled Metal shader libraries.
// The output is a binary archive containing Mach-O GPU dylibs with
// native machine code in __TEXT,__compute sections.
//
// Usage:
//   swift generate_binary_archive.swift <input.metallib> <output.metalarchive>
//
// Requires: macOS 13+ with Metal support

import Foundation
import Metal

guard CommandLine.arguments.count >= 3 else {
    print("Usage: generate_binary_archive.swift <input.metallib> <output.metalarchive>")
    exit(1)
}

let inputPath = CommandLine.arguments[1]
let outputPath = CommandLine.arguments[2]

guard let device = MTLCreateSystemDefaultDevice() else {
    print("Error: No Metal device available")
    exit(1)
}

print("Metal device: \(device.name)")

do {
    // Load the metallib
    let library = try device.makeLibrary(filepath: inputPath)
    let functionNames = library.functionNames

    print("Functions in library: \(functionNames)")

    // Create pipeline descriptors for each function
    let archiveDescriptor = MTLBinaryArchiveDescriptor()
    let archive = try device.makeBinaryArchive(descriptor: archiveDescriptor)

    for name in functionNames {
        guard let function = library.makeFunction(name: name) else {
            print("Warning: Could not load function '\(name)'")
            continue
        }

        let pipelineDescriptor = MTLComputePipelineDescriptor()
        pipelineDescriptor.computeFunction = function

        do {
            try archive.addComputePipelineFunctions(descriptor: pipelineDescriptor)
            print("Added: \(name)")
        } catch {
            print("Warning: Could not add '\(name)': \(error)")
        }
    }

    // Serialize the binary archive
    let outputURL = URL(fileURLWithPath: outputPath)
    try archive.serialize(to: outputURL)
    print("Binary archive written to: \(outputPath)")

} catch {
    print("Error: \(error)")
    exit(1)
}
