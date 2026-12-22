
import Crypto
import CryptoExtras
import XCTest

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

final class TestP192: XCTestCase {
    private static let privateKey = try! Array(hexString: "0454f2dfae235f069dc0f51785541dcd6d64c88634473b5dea76c47dbc29cbf2daf3f02db88d7e1f45a993bff7ef0bc249739ed82c7ace9b0d5f5f4d78c0cb670eb60967a34c568ca7")
    private static let publicKey = try! Array(hexString: "0454f2dfae235f069dc0f51785541dcd6d64c88634473b5dea76c47dbc29cbf2daf3f02db88d7e1f45a993bff7ef0bc249")
    private static let peerPrivateKey = try! Array(hexString: "04e84a0559e1409e5152837a6415a07d99c84125ca1e0691aebf4e056352a33539083a53fd2c758ad2b875ac151d350ec06cfbb587f06bcae0f8bd717ccff064dd35eb79435527c9b9")
    private static let peerPublicKey = try! Array(hexString: "04e84a0559e1409e5152837a6415a07d99c84125ca1e0691aebf4e056352a33539083a53fd2c758ad2b875ac151d350ec0")
    private static let sharedSecret = try! Array(hexString: "3fd13c043e0f24f96cd14641643616b16bf004ad7fa36ad9")

    private struct SignedDigest {
        let digest: [UInt8]
        let der: [UInt8]
        let raw: [UInt8]
    }

    private static let signedDigests = [
        SignedDigest(
            digest: try! Array(hexString: "26a234df3d17997bdbce4993c8131bff6b5f89de"),
            der: try! Array(hexString: "3035021900a119aa14d42a629d94a2c45a6ee27b15ac32fc5ff9ccc6320218474c4944801b3255b186df0000112633e6996c66f0b4fd09"),
            raw: try! Array(hexString: "a119aa14d42a629d94a2c45a6ee27b15ac32fc5ff9ccc632474c4944801b3255b186df0000112633e6996c66f0b4fd09")
        ),
        SignedDigest(
            digest: try! Array(hexString: "62b315e37950c03652bf02d08dbe6dde53279633a02645d39cf0853c33fc3582"),
            der: try! Array(hexString: "3036021900ff682acb8d1367168bc7127d960adca3cde9345390d00c38021900e6598578b1b4f49e2a616a1b473291c44926caa498c162bc"),
            raw: try! Array(hexString: "ff682acb8d1367168bc7127d960adca3cde9345390d00c38e6598578b1b4f49e2a616a1b473291c44926caa498c162bc")
        ),
        SignedDigest(
            digest: try! Array(hexString: "fb164894b32bd96f24c2834c91f2dfe597897008d1434b00074a283adb395d2377dcbac468beacc7ec328386818f8fbeb6bb3bd6080e623ebc2980c157ca008a"),
            der: try! Array(hexString: "30340218661dd224d8ceef121bb8ee0ec09baa46b60a936f3fb6fff302180c055dca63a9e3d3a0d25937a4ffae4f8544b3b7774498e6"),
            raw: try! Array(hexString: "661dd224d8ceef121bb8ee0ec09baa46b60a936f3fb6fff30c055dca63a9e3d3a0d25937a4ffae4f8544b3b7774498e6")
        ),
    ]

    func testKeysRoundTripThroughX963() throws {
        let privateKey = try _P192.PrivateKey(x963Representation: Self.privateKey)
        XCTAssertEqual(Array(privateKey.x963Representation), Self.privateKey)
        XCTAssertEqual(Array(privateKey.publicKey.x963Representation), Self.publicKey)
        XCTAssertEqual(Array(try _P192.PublicKey(x963Representation: Self.publicKey).x963Representation), Self.publicKey)
        let generated = _P192.PrivateKey()
        XCTAssertEqual(Array(try _P192.PrivateKey(x963Representation: generated.x963Representation).x963Representation), Array(generated.x963Representation))
        XCTAssertEqual(generated.x963Representation.count, 1 + 3 * _P192.coordinateByteCount)
    }

    func testMalformedKeysAreRefused() throws {
        var offCurve = Self.publicKey
        offCurve[offCurve.count - 1] ^= 0x01
        let rejected: [[UInt8]] = [
            [], Array(Self.publicKey.dropLast()), Self.publicKey + [0x00], Array(Self.publicKey.dropFirst()),
            [0x02] + Self.publicKey[1...24], offCurve, [0x00] + Self.publicKey[1...],
        ]
        for (index, bytes) in rejected.enumerated() {
            XCTAssertThrowsError(try _P192.PublicKey(x963Representation: bytes), "\(index)")
        }
        XCTAssertThrowsError(try _P192.PrivateKey(x963Representation: Self.publicKey))
        XCTAssertThrowsError(try _P192.PrivateKey(x963Representation: Self.privateKey.dropLast()))
        var wrongScalar = Self.privateKey
        wrongScalar[wrongScalar.count - 1] ^= 0x01
        XCTAssertThrowsError(try _P192.PrivateKey(x963Representation: wrongScalar))
    }

    func testVerifiesSignaturesFromOpenSSL() throws {
        let publicKey = try _P192.PublicKey(x963Representation: Self.publicKey)
        for signed in Self.signedDigests {
            let der = try _P192.ECDSASignature(derRepresentation: signed.der)
            let raw = try _P192.ECDSASignature(rawRepresentation: signed.raw)
            XCTAssertEqual(Array(der.rawRepresentation), signed.raw)
            XCTAssertEqual(Array(raw.derRepresentation.prefix(2)), Array(signed.der.prefix(2)))
            XCTAssertTrue(publicKey.isValidSignature(der, for: signed.digest))
            XCTAssertTrue(publicKey.isValidSignature(raw, for: signed.digest))
            var tampered = signed.digest
            tampered[0] ^= 0x01
            XCTAssertFalse(publicKey.isValidSignature(der, for: tampered))
            var tamperedSignature = signed.raw
            tamperedSignature[0] ^= 0x01
            XCTAssertFalse(publicKey.isValidSignature(try _P192.ECDSASignature(rawRepresentation: tamperedSignature), for: signed.digest))
        }
    }

    func testSignaturesVerifyForDigestsOfAnyLength() throws {
        let privateKey = try _P192.PrivateKey(x963Representation: Self.privateKey)
        for count in [1, 20, 24, 32, 64, 100] {
            let digest = [UInt8](repeating: 0x5A, count: count)
            let signature = try privateKey.signature(for: digest)
            XCTAssertTrue(privateKey.publicKey.isValidSignature(signature, for: digest), "\(count)")
            XCTAssertEqual(signature.rawRepresentation.count, 2 * _P192.coordinateByteCount)
            XCTAssertNotEqual(signature.rawRepresentation, try privateKey.signature(for: digest).rawRepresentation, "ECDSA is randomised")
        }
    }

    func testSignatureEncodingsAreChecked() throws {
        XCTAssertThrowsError(try _P192.ECDSASignature(rawRepresentation: Data(count: 47)))
        XCTAssertThrowsError(try _P192.ECDSASignature(rawRepresentation: Data(count: 49)))
        XCTAssertThrowsError(try _P192.ECDSASignature(derRepresentation: Data([0x30, 0x00])))
        XCTAssertThrowsError(try _P192.ECDSASignature(derRepresentation: Data()))
    }

    func testKeyAgreementMatchesOpenSSLAndIsSymmetric() throws {
        let privateKey = try _P192.PrivateKey(x963Representation: Self.privateKey)
        let peer = try _P192.PrivateKey(x963Representation: Self.peerPrivateKey)
        XCTAssertEqual(Array(try privateKey.sharedSecret(with: peer.publicKey)), Self.sharedSecret)
        XCTAssertEqual(Array(try peer.sharedSecret(with: privateKey.publicKey)), Self.sharedSecret)
        let first = _P192.PrivateKey()
        let second = _P192.PrivateKey()
        XCTAssertEqual(try first.sharedSecret(with: second.publicKey), try second.sharedSecret(with: first.publicKey))
    }
}
