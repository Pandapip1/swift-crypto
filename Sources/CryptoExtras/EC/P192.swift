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

#if hasFeature(SourceWarningControl)
@diagnose(ImplementationOnlyDeprecated, as: ignored) @_implementationOnly import CCryptoBoringSSL
#else
@_implementationOnly import CCryptoBoringSSL
#endif

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// The NIST P-192 curve (secp192r1, prime192v1).
///
/// P-192 offers about 96 bits of security and is not part of ``Crypto``'s NIST curves. It exists to interoperate
/// with systems that still use it. Prefer ``P256`` or larger for new designs.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
public enum _P192 {
    /// The size of a field element and of a scalar, in bytes.
    public static let coordinateByteCount = 24

    private enum Parameters {
        static let prime = "fffffffffffffffffffffffffffffffeffffffffffffffff"
        static let a = "fffffffffffffffffffffffffffffffefffffffffffffffc"
        static let b = "64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1"
        static let generatorX = "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012"
        static let generatorY = "07192b95ffc8da78631011ed6b24cdd573f977a11e794811"
        static let order = "ffffffffffffffffffffffff99def836146bc9b1b4d22831"
        static let cofactor = "1"
    }

    private static let uncompressedPointPrefix: UInt8 = 0x04

    fileprivate final class Group: @unchecked Sendable {
        let pointer: OpaquePointer

        init() {
            func number(_ hex: String) -> UnsafeMutablePointer<BIGNUM> {
                var value: UnsafeMutablePointer<BIGNUM>? = nil
                precondition(BN_hex2bn(&value, hex) != 0, "invalid P-192 constant")
                return value!
            }
            let prime = number(Parameters.prime)
            let a = number(Parameters.a)
            let b = number(Parameters.b)
            let order = number(Parameters.order)
            let cofactor = number(Parameters.cofactor)
            let generatorX = number(Parameters.generatorX)
            let generatorY = number(Parameters.generatorY)
            defer { [prime, a, b, order, cofactor, generatorX, generatorY].forEach { BN_free($0) } }

            let context = BN_CTX_new()
            defer { BN_CTX_free(context) }
            let group = EC_GROUP_new_curve_GFp(prime, a, b, context)!
            let generator = EC_POINT_new(group)!
            defer { EC_POINT_free(generator) }
            precondition(
                EC_POINT_set_affine_coordinates_GFp(group, generator, generatorX, generatorY, context) == 1
                    && EC_GROUP_set_generator(group, generator, order, cofactor) == 1,
                "invalid P-192 generator"
            )
            self.pointer = group
        }

        static let shared = Group()
    }

    fileprivate final class Key: @unchecked Sendable {
        let pointer: OpaquePointer

        init(takingOwnershipOf pointer: OpaquePointer) {
            self.pointer = pointer
        }

        deinit {
            EC_KEY_free(self.pointer)
        }

        static func make() -> Key {
            let key = EC_KEY_new()!
            precondition(EC_KEY_set_group(key, Group.shared.pointer) == 1)
            return Key(takingOwnershipOf: key)
        }

        func publicPoint(x963 data: some ContiguousBytes) -> Bool {
            let point = EC_POINT_new(Group.shared.pointer)!
            defer { EC_POINT_free(point) }
            return data.withUnsafeBytes { bytes in
                bytes.count == 1 + 2 * _P192.coordinateByteCount
                    && bytes.first == _P192.uncompressedPointPrefix
                    && EC_POINT_oct2point(
                        Group.shared.pointer, point, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, nil
                    ) == 1
                    && EC_KEY_set_public_key(self.pointer, point) == 1
            }
        }

        var publicX963: Data {
            let point = EC_KEY_get0_public_key(self.pointer)
            let size = EC_POINT_point2oct(Group.shared.pointer, point, POINT_CONVERSION_UNCOMPRESSED, nil, 0, nil)
            var output = Data(count: size)
            let written = output.withUnsafeMutableBytes {
                EC_POINT_point2oct(
                    Group.shared.pointer, point, POINT_CONVERSION_UNCOMPRESSED,
                    $0.bindMemory(to: UInt8.self).baseAddress, size, nil
                )
            }
            precondition(written == size)
            return output
        }

        func signature(for digest: some ContiguousBytes) throws -> ECDSASignature {
            let signature: UnsafeMutablePointer<ECDSA_SIG>? = digest.withUnsafeBytes {
                ECDSA_do_sign($0.bindMemory(to: UInt8.self).baseAddress, $0.count, self.pointer)
            }
            guard let signature else { throw CryptoKitError.internalBoringSSLError() }
            defer { ECDSA_SIG_free(signature) }
            return try ECDSASignature(takingCopyOf: signature)
        }

        func isValidSignature(_ signature: ECDSASignature, for digest: some ContiguousBytes) -> Bool {
            guard let parsed = try? signature.makeNative() else { return false }
            defer { ECDSA_SIG_free(parsed) }
            return digest.withUnsafeBytes {
                ECDSA_do_verify($0.bindMemory(to: UInt8.self).baseAddress, $0.count, parsed, self.pointer) == 1
            }
        }
    }

    /// An ECDSA signature over P-192.
    public struct ECDSASignature: ContiguousBytes, Sendable {
        /// The signature as the concatenation of the 24-byte `r` and `s`.
        public var rawRepresentation: Data

        /// Creates a signature from the concatenation of the 24-byte `r` and `s`.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            guard rawRepresentation.count == 2 * _P192.coordinateByteCount else {
                throw CryptoKitError.incorrectParameterSize
            }
            self.rawRepresentation = Data(rawRepresentation)
        }

        /// Creates a signature from its ASN.1 DER `ECDSA-Sig-Value` encoding.
        public init<D: DataProtocol>(derRepresentation: D) throws {
            let bytes = Array(derRepresentation)
            guard let parsed = ECDSA_SIG_from_bytes(bytes, bytes.count) else {
                throw CryptoKitError.incorrectParameterSize
            }
            defer { ECDSA_SIG_free(parsed) }
            try self.init(takingCopyOf: parsed)
        }

        fileprivate init(takingCopyOf signature: UnsafeMutablePointer<ECDSA_SIG>) throws {
            var r: UnsafePointer<BIGNUM>? = nil
            var s: UnsafePointer<BIGNUM>? = nil
            ECDSA_SIG_get0(signature, &r, &s)
            var raw = Data(count: 2 * _P192.coordinateByteCount)
            let fits = raw.withUnsafeMutableBytes { buffer -> Bool in
                let bytes = buffer.bindMemory(to: UInt8.self)
                let rPart = bytes.baseAddress!
                let sPart = bytes.baseAddress! + _P192.coordinateByteCount
                return BN_bn2bin_padded(rPart, _P192.coordinateByteCount, r) == 1
                    && BN_bn2bin_padded(sPart, _P192.coordinateByteCount, s) == 1
            }
            guard fits else { throw CryptoKitError.incorrectParameterSize }
            self.rawRepresentation = raw
        }

        fileprivate func makeNative() throws -> UnsafeMutablePointer<ECDSA_SIG> {
            let signature = ECDSA_SIG_new()!
            let r = self.rawRepresentation.prefix(_P192.coordinateByteCount).withUnsafeBytes {
                BN_bin2bn($0.bindMemory(to: UInt8.self).baseAddress, $0.count, nil)
            }
            let s = self.rawRepresentation.suffix(_P192.coordinateByteCount).withUnsafeBytes {
                BN_bin2bn($0.bindMemory(to: UInt8.self).baseAddress, $0.count, nil)
            }
            guard let r, let s, ECDSA_SIG_set0(signature, r, s) == 1 else {
                ECDSA_SIG_free(signature)
                throw CryptoKitError.internalBoringSSLError()
            }
            return signature
        }

        /// The signature as an ASN.1 DER `ECDSA-Sig-Value`.
        public var derRepresentation: Data {
            let native = try! self.makeNative()
            defer { ECDSA_SIG_free(native) }
            var bytes: UnsafeMutablePointer<UInt8>? = nil
            var count = 0
            precondition(ECDSA_SIG_to_bytes(&bytes, &count, native) == 1)
            defer { OPENSSL_free(bytes) }
            return Data(UnsafeBufferPointer(start: bytes, count: count))
        }

        public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
            try self.rawRepresentation.withUnsafeBytes(body)
        }
    }

    /// A P-192 public key.
    public struct PublicKey: @unchecked Sendable {
        fileprivate let key: Key

        /// Creates a public key from an uncompressed X9.63 point, `04 || x || y`.
        public init<D: ContiguousBytes>(x963Representation: D) throws {
            let key = Key.make()
            guard key.publicPoint(x963: x963Representation) else { throw CryptoKitError.incorrectParameterSize }
            guard EC_KEY_check_key(key.pointer) == 1 else { throw CryptoKitError.incorrectParameterSize }
            self.key = key
        }

        fileprivate init(key: Key) {
            self.key = key
        }

        /// The uncompressed X9.63 representation of the point, `04 || x || y`.
        public var x963Representation: Data { self.key.publicX963 }

        /// Whether `signature` is a valid ECDSA signature of `digest` by this key.
        ///
        /// `digest` can have any length: ECDSA uses its leftmost bits.
        public func isValidSignature<D: ContiguousBytes>(_ signature: ECDSASignature, for digest: D) -> Bool {
            self.key.isValidSignature(signature, for: digest)
        }
    }

    /// A P-192 private key.
    public struct PrivateKey: @unchecked Sendable {
        fileprivate let key: Key

        /// Generates a new random private key.
        public init() {
            let key = Key.make()
            precondition(EC_KEY_generate_key(key.pointer) == 1)
            self.key = key
        }

        /// Creates a private key from `04 || x || y || d`, the X9.63 representation of the public point and the scalar.
        public init<D: DataProtocol>(x963Representation: D) throws {
            let bytes = Data(x963Representation)
            let pointByteCount = 1 + 2 * _P192.coordinateByteCount
            guard bytes.count == pointByteCount + _P192.coordinateByteCount else {
                throw CryptoKitError.incorrectParameterSize
            }
            let key = Key.make()
            let scalar = bytes.suffix(_P192.coordinateByteCount).withUnsafeBytes {
                BN_bin2bn($0.bindMemory(to: UInt8.self).baseAddress, $0.count, nil)
            }
            defer { BN_free(scalar) }
            guard key.publicPoint(x963: bytes.prefix(pointByteCount)),
                EC_KEY_set_private_key(key.pointer, scalar) == 1,
                EC_KEY_check_key(key.pointer) == 1
            else { throw CryptoKitError.incorrectParameterSize }
            self.key = key
        }

        /// The public key.
        public var publicKey: PublicKey {
            let key = Key.make()
            precondition(key.publicPoint(x963: self.key.publicX963))
            return PublicKey(key: key)
        }

        /// `04 || x || y || d`.
        public var x963Representation: Data {
            var scalar = Data(count: _P192.coordinateByteCount)
            scalar.withUnsafeMutableBytes {
                precondition(
                    BN_bn2bin_padded(
                        $0.bindMemory(to: UInt8.self).baseAddress, _P192.coordinateByteCount,
                        EC_KEY_get0_private_key(self.key.pointer)
                    ) == 1
                )
            }
            return self.key.publicX963 + scalar
        }

        /// Signs `digest` with ECDSA. The digest can have any length: ECDSA uses its leftmost bits.
        public func signature<D: ContiguousBytes>(for digest: D) throws -> ECDSASignature {
            try self.key.signature(for: digest)
        }

        /// The ECDH shared secret with `publicKey`: the 24-byte x coordinate of the shared point.
        public func sharedSecret(with publicKey: PublicKey) throws -> Data {
            var output = Data(count: _P192.coordinateByteCount)
            let written = output.withUnsafeMutableBytes {
                ECDH_compute_key(
                    $0.baseAddress, _P192.coordinateByteCount, EC_KEY_get0_public_key(publicKey.key.pointer),
                    self.key.pointer, nil
                )
            }
            guard written == _P192.coordinateByteCount else { throw CryptoKitError.internalBoringSSLError() }
            return output
        }
    }
}
