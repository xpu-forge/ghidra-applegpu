#!/usr/bin/env swift
// Generate Metal Binary Archives from metallib files.
//
// This creates native GPU code from compiled Metal shader libraries.
// The output is a binary archive containing Mach-O GPU dylibs with native
// machine code. Compute pipelines land in __TEXT,__compute; render pipelines
// contribute __TEXT,__vertex and __TEXT,__fragment as well.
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

    // Sort the functions by pipeline type. Only compute pipelines were built
    // here before, so __TEXT,__vertex and __TEXT,__fragment never appeared in
    // any archive this repository produced and the loader was never exercised
    // on them.
    var kernels: [MTLFunction] = []
    var vertexFns: [MTLFunction] = []
    var fragmentFns: [MTLFunction] = []

    for name in functionNames {
        guard let function = library.makeFunction(name: name) else {
            print("Warning: Could not load function '\(name)'")
            continue
        }
        switch function.functionType {
        case .kernel:   kernels.append(function)
        case .vertex:   vertexFns.append(function)
        case .fragment: fragmentFns.append(function)
        default:
            print("Warning: '\(name)' has unsupported type \(function.functionType)")
        }
    }

    for function in kernels {
        let pipelineDescriptor = MTLComputePipelineDescriptor()
        pipelineDescriptor.computeFunction = function
        do {
            try archive.addComputePipelineFunctions(descriptor: pipelineDescriptor)
            print("Added compute: \(function.name)")
        } catch {
            print("Warning: Could not add '\(function.name)': \(error)")
        }
    }

    // A render pipeline needs a vertex and a fragment function together, plus
    // a colour attachment format -- without the format the descriptor is
    // rejected and no native code is produced.
    for (i, vertexFn) in vertexFns.enumerated() {
        let descriptor = MTLRenderPipelineDescriptor()
        descriptor.vertexFunction = vertexFn
        descriptor.fragmentFunction = i < fragmentFns.count
            ? fragmentFns[i] : fragmentFns.first
        descriptor.colorAttachments[0].pixelFormat = .bgra8Unorm
        do {
            try archive.addRenderPipelineFunctions(descriptor: descriptor)
            let frag = descriptor.fragmentFunction?.name ?? "(none)"
            print("Added render: \(vertexFn.name) + \(frag)")
        } catch {
            print("Warning: Could not add render '\(vertexFn.name)': \(error)")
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
