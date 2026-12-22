//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftCrypto project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCrypto project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import CryptoExtras
import XCTest

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

final class SHA224DigestTests: XCTestCase {
    func testHashFunction() throws {
        let data = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".data(using: .ascii)!

        var hasher = SHA224()
        hasher.update(data: data)
        let digest = hasher.finalize()

        let expected = try Array(hexString: "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525")
        XCTAssertEqual(Array(digest), expected)
        XCTAssertEqual(Array(SHA224.hash(data: data)), expected)
        XCTAssertEqual(Array(digest).count, SHA224Digest.byteCount)

        let (contiguousResult, discontiguousResult) = expected.asDataProtocols()
        XCTAssert(digest == contiguousResult)
        XCTAssert(digest == discontiguousResult)
        XCTAssertFalse(digest == DispatchData.empty)
    }

    func testNullHash() throws {
        let expected = try Array(hexString: "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f")
        XCTAssertEqual(Array(SHA224.hash(data: Data())), expected)
    }

    func testABC() throws {
        let expected = try Array(hexString: "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
        XCTAssertEqual(Array(SHA224.hash(data: "abc".data(using: .ascii)!)), expected)
    }

    func testIncrementalUpdatesMatchOneShot() {
        let data = Data((0..<1000).map { UInt8(truncatingIfNeeded: $0) })
        var hasher = SHA224()
        for chunk in stride(from: 0, to: data.count, by: 77) {
            hasher.update(data: data[chunk..<min(chunk + 77, data.count)])
        }
        XCTAssertEqual(Array(hasher.finalize()), Array(SHA224.hash(data: data)))
    }

    func testDescription() {
        XCTAssertEqual(
            SHA224.hash(data: "abc".data(using: .ascii)!).description,
            "SHA-224 digest: 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        )
    }

    func testBlockSize() {
        XCTAssertEqual(SHA224.blockByteCount, 64)
    }
}
