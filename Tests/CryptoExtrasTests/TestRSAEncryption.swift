//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) YEARS Apple Inc. and the SwiftCrypto project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCrypto project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
import XCTest
import Crypto
import CryptoExtras

final class TestRSAEncryption: XCTestCase {

    func test_wycheproofOAEPVectors() throws {
        try wycheproofTest(
            jsonName: "rsa_oaep_misc_test",
            testFunction: self.testOAEPGroup)
        try wycheproofTest(
            jsonName: "rsa_oaep_2048_sha1_mgf1sha1_test",
            testFunction: self.testOAEPGroup)
        try wycheproofTest(
            jsonName: "rsa_oaep_2048_sha256_mgf1sha256_test",
            testFunction: self.testOAEPGroup)
    }

    private func testOAEPGroup(_ group: RSAEncryptionOAEPTestGroup) throws {
        let derPrivKey: _RSA.Encryption.PrivateKey
        let pemPrivKey: _RSA.Encryption.PrivateKey

        if group.keysize < 2048 {
            derPrivKey = try _RSA.Encryption.PrivateKey(unsafeDERRepresentation: group.privateKeyDerBytes)
            pemPrivKey = try _RSA.Encryption.PrivateKey(unsafePEMRepresentation: group.privateKeyPem)
        } else {
            derPrivKey = try _RSA.Encryption.PrivateKey(derRepresentation: group.privateKeyDerBytes)
            pemPrivKey = try _RSA.Encryption.PrivateKey(pemRepresentation: group.privateKeyPem)
        }

        XCTAssertEqual(derPrivKey.derRepresentation, pemPrivKey.derRepresentation)
        XCTAssertEqual(derPrivKey.pemRepresentation, pemPrivKey.pemRepresentation)

        let derPubKey = derPrivKey.publicKey

        let padding: _RSA.Encryption.Padding
        if group.sha == "SHA-1", group.mgfSha == "SHA-1" {
            padding = .PKCS1_OAEP
        } else if group.sha == "SHA-256", group.mgfSha == "SHA-256" {
            padding = .PKCS1_OAEP_SHA256
        } else {
            // We currently only support SHA-1, SHA-256.
            return
        }

        for test in group.tests {
            guard test.label?.isEmpty ?? true else {
                // We currently have no support for OAEP labels.
                continue
            }
            let valid: Bool

            do {
                let decryptResult = try derPrivKey.decrypt(test.ciphertextBytes, padding: padding)
                let encryptResult = try derPubKey.encrypt(test.messageBytes, padding: padding)
                let decryptResult2 = try derPrivKey.decrypt(encryptResult, padding: padding)

                valid = (test.messageBytes == decryptResult && decryptResult2 == decryptResult)
            } catch {
                valid = false
            }

            XCTAssertEqual(valid, test.expectedValidity, "test number \(test.tcId) failed, expected \(test.result) but got \(valid)")
        }
    }

    func testConstructKeyFromRSANumbers() throws {
        /// Check we can successfully construct keys from known valid values from a test vector.
        for testVector in RFC9474TestVector.allValues {
            _ = try _RSA.Encryption.PrivateKey(
                n: Data(hexString: testVector.n),
                e: Data(hexString: testVector.e),
                d: Data(hexString: testVector.d),
                p: Data(hexString: testVector.p),
                q: Data(hexString: testVector.q)
            )
            _ = try _RSA.Encryption.PublicKey(
                n: Data(hexString: testVector.n),
                e: Data(hexString: testVector.e)
            )
        }
        /// Also check that we can provide each argument as a different `ContiguousBytes` type.
        /// NOTE: these calls use `try?` because they are guaranteed to fail; we're just checking these calls compile.
        let bytesValues: [any ContiguousBytes] = [Data(), [UInt8]()]
        _ = try? _RSA.Encryption.PrivateKey(
            n: bytesValues.randomElement()!,
            e: bytesValues.randomElement()!,
            d: bytesValues.randomElement()!,
            p: bytesValues.randomElement()!,
            q: bytesValues.randomElement()!
        )
        _ = try? _RSA.Encryption.PublicKey(
            n: bytesValues.randomElement()!,
            e: bytesValues.randomElement()!
        )
        // Modulus of a 512-bit key: `openssl rsa -in key.pem -noout -modulus`.
        let _512BitModulus =
            "e24c4c2c70e673315c2420b0e211542bbccf5b79f2ce6bdaa4aac29650bd064b"
            + "955ae1613a449c7143e906d7f251e49356771d9d6f8f15bcf4044f87de1c1bed"
        XCTAssertThrowsError(
            try _RSA.Encryption.PublicKey(n: Data(hexString: _512BitModulus), e: Data(hexString: "010001"))
        )
    }

    func testConstructAndUseKeyFromRSANumbersWhileRecoveringPrimes() throws {
        let data = Array("hello, world!".utf8)

        for testVector in RFC9474TestVector.allValues {
            let key = try _RSA.Encryption.PrivateKey._createFromNumbers(
                n: Data(hexString: testVector.n),
                e: Data(hexString: testVector.e),
                d: Data(hexString: testVector.d)
            )

            let encrypted = try key.publicKey.encrypt(data, padding: .PKCS1_OAEP_SHA256)
            let decrypted = try key.decrypt(encrypted, padding: .PKCS1_OAEP_SHA256)

            XCTAssertEqual(Data(data), decrypted)
        }
    }

    func testGetKeyPrimitives() throws {
        for testVector in RFC9474TestVector.allValues {
            let n = try Data(hexString: testVector.n)
            let e = try Data(hexString: testVector.e)

            let primitives = try _RSA.Encryption.PublicKey(n: n, e: e).getKeyPrimitives()
            XCTAssertEqual(primitives.modulus, n)
            XCTAssertEqual(primitives.publicExponent, e)
        }
    }

    func testMaximumEncryptSize() throws {
        let pemRepresentation1024 = """
            -----BEGIN PUBLIC KEY-----
            MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCTLbu1QZhtXWKCHOjavP5NUCwJ
            5DwjoMKGlEM/PQOMiY+wup8R1kCOHV6g+FvJ86laHJc0gqwFf1U51YxtQFy7cGV4
            W2zJeTkqadO2fvTCjbZU+Oa78iVtTynq5h4yRWrTmveyzInhdVpi075Ql2hpGuET
            H1qYVxqaDIJEHyETDQIDAQAB
            -----END PUBLIC KEY-----
            """
        let pubKey1024 = try _RSA.Encryption.PublicKey(unsafePEMRepresentation: pemRepresentation1024)
        XCTAssertEqual(86, pubKey1024.maximumEncryptSize(with: .PKCS1_OAEP))
        XCTAssertEqual(62, pubKey1024.maximumEncryptSize(with: .PKCS1_OAEP_SHA256))

        let pemRepresentation2048 = """
            -----BEGIN PUBLIC KEY-----
            MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx8IRKcs5FrHlWye2lfwc
            Hr0Pi8g5iZhGMOOwmyIVsNULAvUIGZlIw38NNqebH3eF6ZxPiSRpwPwIs6QRcH5/
            IwbHkUc0KdBbUwXDrLs0w00I7Flu5RP7IEfkOZdDGEWFY1pA3H1HaogxKFc5k3mM
            s7pW6oty1eP4O7aVa/Pp363Vba7EZ2nru9lz4Ta+JU8UIHbpoddMGikGEKHrQ/Ge
            n9RMNzSIy/e7TgTwC39GKn8fwN6VfcdNjvIhJrFNha/ORNArpzup7FUUauGLKt3a
            jgsIjrAPBp63+Sy7+aFVoGTvI7DCkZ/Wv3JCFRuTAdYOa0A1xiqhTb1pcypvrd2T
            ZQIDAQAB
            -----END PUBLIC KEY-----
            """
        let pubKey2048 = try _RSA.Encryption.PublicKey(pemRepresentation: pemRepresentation2048)
        XCTAssertEqual(214, pubKey2048.maximumEncryptSize(with: .PKCS1_OAEP))
        XCTAssertEqual(190, pubKey2048.maximumEncryptSize(with: .PKCS1_OAEP_SHA256))
    }

    // The encryption key initializers require the modulus bit length to be a multiple of 8.
    func testRejectKeysWithNonByteAlignedModulus() throws {
        // Equivalent key: `openssl genrsa -traditional 2050`, converted to the encodings below.
        let _2050BitRSAPrivateKeyPEM = """
            -----BEGIN RSA PRIVATE KEY-----
            MIIEpAIBAAKCAQECxVSlteS7/eN5dXzn+RdyApV8JJILQaXaZOgxl/FELWhXq4lY
            Uk6+0keFtdLvSsdsBAZlq7VT8vHyfxqhcpb0RkjThWfVhR2BjzO8TNLA+mlKGKZJ
            foTE3r7o99Ev4X+H4QxCyAC8oyAKy1lyDA4wT7OFBBXtXJmeQ/PbYCuMMyqrCWUg
            VL48rK150QxHQ0U9XsGCnF70X/PMPebKY60OS36pTYhmi77h0maiY4yW2kHNfgeG
            Mbc3XQ19Sr42f5zKe0AIQfzK91v6M5PaEIpJAfm+JPDNWf2+RKEVa93gNiuTZ2+p
            gUjf7ut8mY5MEn7fZhCeZeNBjNTuKXj3JqdP3wIDAQABAoIBAQC252vPakq7XeOc
            0vdx+ISye99GAs6aP+z/pgvbtR+yYbxxg/ndR2bXDBBDYT/I1YFZzFh9HUWnWJIC
            CljlFl2onfDE7pBVQdV9moaMfK+8Ilgz4PUEhbHKCgpClJM3H05nTmUN83qwyXtf
            EhJhX2s/sfezpP/Op+HyfbfspW4CZrrJmv1zfqIjDiV7LMaoDDU+UDHexcgwoXCa
            HKC/U7RcbNYE3hOg/Fjx+nevprXthhf8mpnkAzTcpXsMcATuvh7sSqdFnHkF9egw
            CBnlx+iH9J/6Q3VwoZgwggi9S6qT5yrS0/JVWVic4KaiE81dDr+KLmXIpOFRNuYf
            8sP79cfRAoGBAcwBZ+XfX5H8Ii7tSjCJWJ+sw6cevH4YQhYWDEgodsmzj2hDRoRj
            EaGdATP5dry7RWePTuhN0KlvMYX/xI2kvoRrK6sR4bad0V2J8lKBFxAil55w531L
            wZUAhxzAChWZ6uRMR694yati/8wIG+BMdwBPA+00+pMH2Kd9HGN8xoBHAoGBAYrA
            0sfOCNqvkf7OsoiShjSdeTYkTqjHrVR7m6DJg2FUL6E9VnaSLG0esnAYGAozKfFl
            rQz7gEGckMG2dILOAY9z3wv4ltX12RxmAJMHoO/ENDVxiqSKC7utiKzcii9qy626
            RIuAvOwSOeU25VVTOzOm35wabuLAThMYBqdYl9epAoGAYsWKgZlM9BOnY1wgKfvT
            w7Vc7W10G78psYRabsQBfZ3IlSKc6aA8EO+daoOOM0gixvHGh6rtuvPdNmCM270c
            C2LXpYvZY1TPt73/Aiglw5kp5SNpEUZK8quCV3IEuE6sWQjn+418AAjp0+2Jzsec
            ZbyRo0VU6G0u4AfFKLeKB9ECgYAURk8NIBHoWXggJDGbPhtSfHwLQdYgaREH88lM
            es0apJ5Fo8bbFCrf9+GmTDZ/35zZ3yUCM7CkrgvpRxu41CfUXFkqXjwxBQ1/neWN
            p6imZ+dej1RVmxl7LDCG4FTglpWbeKOonpYVceIzWZxxw3KY9ospk1n6n3HjHSrK
            UYyK8QKBgQDWsxq+0VhPgMRDUKg2p1gdnluX9I5lmZVwy1No6QfChJUo/RCRYcIe
            jLXlpoAW9UUR5JCx3/hKyKvbl34J/LV3Tc/63vHxOGnh8eAySyCcpFJFmyciIZdY
            iRLB6wzq+zLIZkK7+5TdHCZ9jIi5oKyk2YDT6LSTUnuG9DlGpcSmqA==
            -----END RSA PRIVATE KEY-----
            """

        let _2050BitRSAPublicKeyPEM = """
            -----BEGIN PUBLIC KEY-----
            MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQECxVSlteS7/eN5dXzn+Rdy
            ApV8JJILQaXaZOgxl/FELWhXq4lYUk6+0keFtdLvSsdsBAZlq7VT8vHyfxqhcpb0
            RkjThWfVhR2BjzO8TNLA+mlKGKZJfoTE3r7o99Ev4X+H4QxCyAC8oyAKy1lyDA4w
            T7OFBBXtXJmeQ/PbYCuMMyqrCWUgVL48rK150QxHQ0U9XsGCnF70X/PMPebKY60O
            S36pTYhmi77h0maiY4yW2kHNfgeGMbc3XQ19Sr42f5zKe0AIQfzK91v6M5PaEIpJ
            Afm+JPDNWf2+RKEVa93gNiuTZ2+pgUjf7ut8mY5MEn7fZhCeZeNBjNTuKXj3JqdP
            3wIDAQAB
            -----END PUBLIC KEY-----
            """

        XCTAssertThrowsError(try _RSA.Encryption.PrivateKey(pemRepresentation: _2050BitRSAPrivateKeyPEM))
        XCTAssertThrowsError(try _RSA.Encryption.PrivateKey(unsafePEMRepresentation: _2050BitRSAPrivateKeyPEM))
        XCTAssertThrowsError(try _RSA.Encryption.PublicKey(pemRepresentation: _2050BitRSAPublicKeyPEM))
        XCTAssertThrowsError(try _RSA.Encryption.PublicKey(unsafePEMRepresentation: _2050BitRSAPublicKeyPEM))
    }

    // The raw number encryption key initializers do not require the key  modulus bit length to be a multiple of 8.
    func testMaximumEncryptSizeWithNonByteAlignedModulus() throws {
        // Modulus of a 2050-bit key: `openssl rsa -in key.pem -noout -modulus`.
        let _2050BitModulus = Data(
            base64Encoded:
                "AsVUpbXku/3jeXV85/kXcgKVfCSSC0Gl2mToMZfxRC1oV6uJWFJOvtJHhbX" +
                "S70rHbAQGZau1U/Lx8n8aoXKW9EZI04Vn1YUdgY8zvEzSwPppShimSX6ExN" +
                "6+6PfRL+F/h+EMQsgAvKMgCstZcgwOME+zhQQV7VyZnkPz22ArjDMqqwllI" +
                "FS+PKytedEMR0NFPV7Bgpxe9F/zzD3mymOtDkt+qU2IZou+4dJmomOMltpB" +
                "zX4HhjG3N10NfUq+Nn+cyntACEH8yvdb+jOT2hCKSQH5viTwzVn9vkShFWv" +
                "d4DYrk2dvqYFI3+7rfJmOTBJ+32YQnmXjQYzU7il49yanT98="
        )!
        let publicExponent = Data(base64Encoded: "AQAB")!

        let publicKey = try _RSA.Encryption.PublicKey(n: _2050BitModulus, e: publicExponent)
        XCTAssertEqual(2050, publicKey.keySizeInBits)
        XCTAssertEqual(215, publicKey.maximumEncryptSize(with: .PKCS1_OAEP))
        XCTAssertEqual(191, publicKey.maximumEncryptSize(with: .PKCS1_OAEP_SHA256))
    }

    func testKeysAreSendable() {
        func assertSendable<T: Sendable>(_: T.Type) {}

        assertSendable(_RSA.Encryption.PublicKey.self)
        assertSendable(_RSA.Encryption.PrivateKey.self)
    }

    func testPKCS1() throws {
        let pubKeyPEM = """
            -----BEGIN RSA PUBLIC KEY-----
            MIIBCgKCAQEAv6ElnElHGQO1BC5wsU/S01tHK8GbCnDLkxkS1259kOU250pEjOJa
            ceOGFnhYzE36KXmKTrGw3o1m5vgbQz88j7/tNjymAX990I3YdWTnGQYcypp8c4TD
            wHIj5Q3OHYXAC0KUHRBSKBeS+QJybrMI6SAQbFpHh9C3Q9W3WTtSAVqs8VveS4Jc
            j4a3K21MNeHgNfyxwn3KTrrNs/c0yOvWlwyfxYTdWLFVVp2hn6YVQUfo7twM4BCE
            Xz/6gR03NpqjVqKeyBmmMtDIy82+BzG4vd3jm02zwNvahsBy9b2NCOjq3y2ud72b
            Q4bYU9/r/ccApts5BIW8ASwmYSGSmE6MzwIDAQAB
            -----END RSA PUBLIC KEY-----
            """
        let privKeyPEM = """
            -----BEGIN PRIVATE KEY-----
            MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC/oSWcSUcZA7UE
            LnCxT9LTW0crwZsKcMuTGRLXbn2Q5TbnSkSM4lpx44YWeFjMTfopeYpOsbDejWbm
            +BtDPzyPv+02PKYBf33Qjdh1ZOcZBhzKmnxzhMPAciPlDc4dhcALQpQdEFIoF5L5
            AnJuswjpIBBsWkeH0LdD1bdZO1IBWqzxW95LglyPhrcrbUw14eA1/LHCfcpOus2z
            9zTI69aXDJ/FhN1YsVVWnaGfphVBR+ju3AzgEIRfP/qBHTc2mqNWop7IGaYy0MjL
            zb4HMbi93eObTbPA29qGwHL1vY0I6OrfLa53vZtDhthT3+v9xwCm2zkEhbwBLCZh
            IZKYTozPAgMBAAECggEAGncL9bCdFBRR/JjZUXOfvzbc9msPmXqIcvFEi+Ijj05I
            rdqw6vAb45yzmQjX4qdmRDIX6tRZg/LtYjqjsT7bg1LTVOk9V/mei537ZgMgc3FH
            qqd5Ro7wZfSdhnXIoIUnR6bTQ8xMPGM9FgzDdwxcz61w9zXkqRonJUQvxTAPHEaH
            SiNhRP8LUjzB0Y2ZYVXMWbs0nPPrSE+xuzjcGRX3lvz7nNOM1N4EyWto1RVJIlry
            4EV8RFczo3BjPXZFbtval76AGPmurDVqBdHpDN6IBZdhz4ZX/0fq8NR2p8/6S5VZ
            4Ylcth1S3HErcnG2UqT8rl/P3m9idTv4EZOg6HziyQKBgQDsmxaQCFTJnDwxSQR+
            4j9WsgDpSxvCdnUtMX9w77aw3EIdcHkhnX99jTvNkt3uwGAsVsx4x7ilj1eaZOfl
            soMIX1WBBx11yN4GOw173VmzC0LtaBGTh/2ollxuNoEqYxkuKLNxWxTGW0uc5TVA
            0hK2c6cF4eZ5sH07aIU6HIIknQKBgQDPVkeyxhF6lvgobLxFQOChOyLVcb1EymnU
            W1zF27HciA+0FuaiWTj69bKoR8d+ZIFtIzVvjo7MfoFRJvEZmDGy5+I8HhpSW6JQ
            NLdaRI5RGYxbEGmmC48icknXioZJ8JOXhbVuMyT4uLaN5D1M47ZYaq75dPM83fqZ
            BDc+izDdWwKBgQCJw5d0j9VGeni1va0nb/avNP/A1qG4LZ72jH6GtJysB+NbHtT4
            1KqZ4PU0MlKUpGCbEIMHxEpn47l/RUec/765zkCL2ye1IBreh93HBFApJuJ2NwUc
            4K66TapN5eB5XLAZp0ssMns7L4csOG00a9zHbTmP/ENlEXUpdSc1ecnxJQKBgFsJ
            n2G35mTVdREK7X/bBMbGmHzv/BMAbYd4tjuKQ4Z5l6uTgqE2W/aVe2S4X7f3mXy6
            QPRCvCC+Szm+x45dbTUI7CVJcnVHFvXwr7FK+NJTTXWOt1TZLngJhrLFeEFvCN83
            Lnq8qjcro7yZwvDH64DXFw0hdMv9C9O0Li2gIEyRAoGBAK+C7Stfm3vViV2YfByt
            MI73t2rN+t3ffnKsXZtGzWW1kxv4cueiAdeM7QwE2AaN7yKzsSMfsSXe+/r69wUR
            UPB8NcGLKWE/gJuIcitQx1HCbQZ3AplRK6xhjDVXG1A5SszQVx09hhq76JVBm0sJ
            DDYta1f+sEfAS750XLJ7A1h0
            -----END PRIVATE KEY-----
            """
        let pubKey = try _RSA.Encryption.PublicKey(pemRepresentation: pubKeyPEM)
        let privKey = try _RSA.Encryption.PrivateKey(pemRepresentation: privKeyPEM)
        let msgs = [
            // empty
            "",
            // short
            "467A8AFB-9165-484A-8377-B66BCACD774A",
            // example text
            "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Nulla rutrum odio ut sem luctus, non finibus diam congue. Suspendisse nisl enim, placerat consectetur dolor non, mattis sollicitudin augue.",
            // max length
            "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Nulla rutrum odio ut sem luctus, non finibus diam congue. Suspendisse nisl enim, placerat consectetur dolor non, mattis sollicitudin augue. Pellentesque a est eget enim efficitur volutpat ",
        ]
        for msg in msgs {
            let msgEnc = try pubKey.encrypt(msg.data(using: .utf8)!, padding: ._WEAK_AND_INSECURE_PKCS_V1_5)
            let msgDec = String(data: try privKey.decrypt(msgEnc, padding: ._WEAK_AND_INSECURE_PKCS_V1_5), encoding: .utf8)!
            XCTAssertEqual(msg, msgDec)
        }
    }
    private static let appleKeyDER = Data(base64Encoded:
        "MIIEpQIBAAKCAQEA0DZTGM82T3xmOxeqj5wr9qT5strhSJTl7FHxMJPSXUuhbyKsRsxAVCXoPQOeCL/kvvo3UuS7FBPFJFarJrTE" +
        "KJ8Oeibrnc5wBgk4lkeVx5bEoKw8lomdmpb/iQlN+aJkB34UbUGEC1sVhbG/wLcwkS+oQ2ILZGqkpytJbAHDdCXZecfslxiRnIdE" +
        "Pwfz5dCDdJwp7r66FhlM6uhnTxUhn4ZyaXAkbl6h4JYiq23OTjH+a9f16BLHe3/RGMAxJ9Opm4j/D1Oq7apDV5Du9UVOEP2JlTNV" +
        "LDFK5vqpMQBNWzg84RDYIaoZq2E+6Q5pg6IlFTK2qISCT9jnMXytic7LoQIDAQABAoIBAQC7vVAeHbEV6NBxVfyX8zR89/Kif9QE" +
        "0yWieZxltdRIBUrx36zBRah3d5q5cUqNDyIdxZYe61l4V/85reAzTWlWS10NbYykRSEjgCsC7lcymVKAoe0bu8hdPOv6z2X8wp05" +
        "WEjo3ttGNgHpBAYnqcZkEznAUGZ/S91dUp2ogsqPLXTcPEF2lOPot1zCNHN7i/iS3BBWifZWY71Zx4440Z17MJLQT3PoVrV81f/D" +
        "NPLh8wl8zff+MXJaOVwy1uUjFhBM8ACXhod+t+/xEGZdOuhgi01yTXXitVdrEQqwn5IuwKkruVTAGYldTGnJYItsmiL6cAgnuv9K" +
        "aUUZDpNr/8pxAoGBAPJfDyrCFIW610fbdmFDa8zFNaw62pVOs27wSSmskGIVgMiJlcdaxAb+Qxzf3+PTuzcCeijwqdK/cc6XjoRC" +
        "UA5FL3PCzfnylht/Op0xW4JKJ+bhhmOZNPjw1H3N/2sKoc/viPklqRVJ16S3DtwqR9yasrtM2cU7aSvP3MqvDVJNAoGBANvri0Zx" +
        "wqISB14jIH8KPwX6MTadH9mWqBFgtJBJUNxV+JbQPjo6yRyHtN7TlmFtQW5QFzRpy1Y8SI187BEBCQ+7zroDu5v25FoPHsDaHCwH" +
        "56T0z1X3frVztvApzg0ncQSKjaKUTLPBiODkhCfqU2axW6MI/uvBzFV5g3Kj+8ClAoGBAM82UiM+Nol2ieNXT8gr+hfhatfKoWIR" +
        "HPr117cXX4Fb3PSWHEWJ5hoMe5hOFn4TYPXQ2lvyFV6makgz7pZIk2T/5WfU3oCY05jCl3wY3KFxgNe1bE3uiAlk7GZ6HaqINnst" +
        "0S8g8YPP09tw3fWA+Fs0ryXOuEgVWP8qARwPuRXpAoGAemoinJO2Q4DFmSD0dcK+UhVyT3QmxneWFhY+bBJjcEJqnYhNGxyd1cO0" +
        "alRc4N5wDXeHcyVwihAEUr22qcBpytg/uktZovdLJNZFyBOgmuHLj4a14qRhY5+FtSmQCMJrppt5O4ZRK74O8yBAb/d/dSpEV/wp" +
        "6hF2LB33jVi6SgECgYEA75KqXtFD8DWXoJTGttKx9ChOWM5PGDxWI4kQGxnaLHR832fk+6pO6fiiVcnnWkpPthm+WMfsyqgMTc57" +
        "M3an/LQTEndMPfQCxtyUoKEU6X3MzuBWNVGSrT7KCr1e753VPixwbhQGVqkQO94SzmZrTN71AZ0+7P9ETGQ60bxpKWk="
    )!
    private static let appleOAEPSHA1Ciphertext = Data(base64Encoded:
        "x700wG8dz8q/04GvnX3fk549eLthPPTH0urjsKuIqcJRw8uM1pcwbLZZcpf0Mp4u2jtnyVGS6GDaqinpcPBwOQMJ5DBclEHH5WNW" +
        "ADCkKQQo80QqFWsA/K6/lnNlcXKN0jMZVqcrSK9ehq7rPg5s+h6hhGoRj1epsfQNttIfrmz9+bmmFr3Sq7GjZf8j8yKfDlSh3etI" +
        "nJmDoGUSsDZucrlvpjUdDwUHoSLjhM36gT52I0UMJM6vUYxi19YvOxMLW/a/mto003MjVGfHhB1DkQr2YVdyWzmZvpJv+zbwVOvv" +
        "m0quFVVSX11Hb57tQQa2be4Sg97Xl46q0PM4xB973w=="
    )!
    private static let appleOAEPSHA224Ciphertext = Data(base64Encoded:
        "KuBJN1b/yHPWCcFsk3Hlj881pW0BLP64RBYnPILgzzqIUoVN/e12HC0Pii0zLfzpMKrf/W/IM2mpDCGqQOdAjUzUroaMz/cE26lg" +
        "BLZXM/H+TaRHAdoyVqEFmRyjb3Mr2mRmq0+wubZbiYBrO2w0MLNA55k32/2bWYPVEKyMqKnvo6WmTIVPjEfzsNve287+zhlLSJ3X" +
        "0BP0tTsfj6ffj2EPRv7qM81myZ1QOah2NdM+9qOWLko5Kc1Rg/wHOTKOlloPK9rnv3I6+Kp8wS3RERHrThq8nnSCSTYwZbPuMX3x" +
        "32VwN23dAXKbk+JpAm35RwF9rQC7Q/N4rbgma6xdwA=="
    )!
    private static let appleOAEPSHA256Ciphertext = Data(base64Encoded:
        "FeHN7R5tV4lgdFt069fliKTdv9m1B5SKUIKG4vx78DiEkWuD4UwVErb60Di6t46cQvR0xxRAeKYbxtnwuDH+AN3ESZCZWT+RrPd/" +
        "IcM0CVCDVdcDfWBhYotqoukhQAzAxGD69Et7FlSoh+1GFm2gw1caW3+d7+FjjLOUOqXBATWfq1hzNL/nUblLsLPKle4/IUqnADQi" +
        "kUWIcI0goPonDFDXKBSKTlaAiGMdZOdjSKX4iTybG8mwHFs9AuGGIeqnf1T7SSyYgGywo8L+n8JEbPjfA3us8U40rPThswsMEn4C" +
        "ZLVR1lcuGFkRrY3aht1DlacT9RINAtOhPQwtVBBoxA=="
    )!
    private static let appleOAEPSHA384Ciphertext = Data(base64Encoded:
        "mjSml6kOYFyeMTCq31mlLTaKBFVkanZu6lnb9oWgzghbQs7PMHs+T8LUAUnA9CMQ7F9esDLC+V9Cq0S+6rEXGCPI5Ncg+fxuW2jD" +
        "WQ1djB7BECqt5HFCEdUl8od+suyqISWhI/V4wcpBqizZaMMPfv/afPmsyh9LAKcuBq1w/muXlv96ia5gUuVVX15843jIwysXIVaE" +
        "tCy73VtOfBWSYtR81u/Rfbv+YTuD+vqanYbvv1Xteu2g7TwKjjoIBa7inScLYBOfT6413+O6S6Vf7OZmwxhwODWBelfRgpGh+ggk" +
        "gazUf+yMQiwVKE46iift+YHR7eL6x/Z7TnxzHrMcBg=="
    )!
    private static let appleOAEPSHA512Ciphertext = Data(base64Encoded:
        "z3ihczZ33sCw2HW0/m7OCiwuPUjIOaESHHf27GWc1VHCHa0BkZB2zaAQEurA3ImVqQBpaYulC/CdbRrRNp+EFt+ScoLGUUwVy7Nb" +
        "MVu6gUIEQFjwzZycZNqjYfDFLr1G+VlHQ7tWH4FPdubbfQxo6ue6D6xMSg6rgVd76mvE37zOZUTAPMPazSraGWHV5ZvDdvEcpXQw" +
        "2mIqRIo28RM8tDU+rKl2EZrh4pQtZjIZv/BtyRB6yhyaHvwTfSkfsvAraydOU+u6Hs9/PGhDbCEN38IeWmVu+sGxbpvgSG+1cd8s" +
        "8mqCadgjKFQWlhoYWPosKTXIay2qPiQXnIZmdWUa3g=="
    )!
    private static let applePKCS1Ciphertext = Data(base64Encoded:
        "bMONxerlWddnARLoJluYhEIWFEIETbzXzF0ZRshp45eYrTzRO4jwuDeu0y19SUetc5Aq3QWg3+tAtOltg+B0rZxR1OutX95z/ixa" +
        "icfMQaztqB4sm8frcCzNh4SVrbifjb8BliUknXBKg+gLeM7/UVdqdGczzTOYoblhjn1DoSUOCDAol7m8sfCeLoUGJymjwiVb5l04" +
        "FAXaYRsUp5CZ1haayETwIVwTcPHVy786LddSzDe8chrsaCmRBsMHNTsltlzbIaA48nGUBlODOCzf9G4K1opKHap+G9g3U9oHFp+X" +
        "LQkTUJbLakkI/ynchG9yUH4QrNxJWAXMOwac0bIG0w=="
    )!
    private static let appleRawCiphertext = Data(base64Encoded:
        "VTHgjgadOvf9pklJ8i4AfXdxDicJWWgaun1O/3b77mJtAdxz68e6Spk22PnxvPVsyi2t51dRRYlFwJH0eRIvUBzh2q2s1bEGr1/f" +
        "1wqiOWNM9A4atVgupN0Fh/ozP5rqAIGi5vw+bQhDIapiAWv5LLsnImyffnltmKtwRAoHXmUoWBNKI5UIgY36oQFawhDoC7Z/8vL2" +
        "GhdIlsZNbhIdM/ofeGKjUwmbOX3fDmFHHOWaawzKgEhYIbkCkTZ3BnHB9uXbTKOGSW0ntDi3q0WdERbtUhb80zahmTxcV3yzJlfq" +
        "lzTPUP0M3soiCk1NLQJbKmMzsRWaq3TiqW8+xHA8Xw=="
    )!

    private static let plaintext = Data("hello apple".utf8)

    func test_oaepWithEveryHashDecryptsCiphertextsFromSecurityFramework() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER)
        let vectors: [(_RSA.Encryption.Padding, Data)] = [
            (.PKCS1_OAEP, Self.appleOAEPSHA1Ciphertext),
            (.PKCS1_OAEP_SHA224, Self.appleOAEPSHA224Ciphertext),
            (.PKCS1_OAEP_SHA256, Self.appleOAEPSHA256Ciphertext),
            (.PKCS1_OAEP_SHA384, Self.appleOAEPSHA384Ciphertext),
            (.PKCS1_OAEP_SHA512, Self.appleOAEPSHA512Ciphertext),
        ]
        for (index, (padding, ciphertext)) in vectors.enumerated() {
            XCTAssertEqual(try key.decrypt(ciphertext, padding: padding), Self.plaintext, "vector \(index)")
            for (otherIndex, (other, _)) in vectors.enumerated() where otherIndex != index {
                XCTAssertThrowsError(try key.decrypt(ciphertext, padding: other), "vector \(index) as \(otherIndex)")
            }
            let roundTrip = try key.publicKey.encrypt(Self.plaintext, padding: padding)
            XCTAssertEqual(try key.decrypt(roundTrip, padding: padding), Self.plaintext, "vector \(index)")
        }
        XCTAssertEqual(try key.decrypt(Self.applePKCS1Ciphertext, padding: ._WEAK_AND_INSECURE_PKCS_V1_5), Self.plaintext)
    }

    func test_maximumEncryptSizeFollowsTheOAEPHash() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER).publicKey
        let sizes = [
            (_RSA.Encryption.Padding.PKCS1_OAEP, 214), (.PKCS1_OAEP_SHA224, 198), (.PKCS1_OAEP_SHA256, 190),
            (.PKCS1_OAEP_SHA384, 158), (.PKCS1_OAEP_SHA512, 126), (._WEAK_AND_INSECURE_NO_PADDING, 256),
        ]
        for (padding, expected) in sizes {
            XCTAssertEqual(key.maximumEncryptSize(with: padding), expected)
        }
    }

    func test_noPaddingIsTheBareRSAOperation() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER)
        let block = Data(count: 256 - Self.plaintext.count) + Self.plaintext

        XCTAssertEqual(try key.decrypt(Self.appleRawCiphertext, padding: ._WEAK_AND_INSECURE_NO_PADDING), block)
        XCTAssertEqual(try key.publicKey.encrypt(block, padding: ._WEAK_AND_INSECURE_NO_PADDING), Self.appleRawCiphertext)
        XCTAssertThrowsError(try key.publicKey.encrypt(Self.plaintext, padding: ._WEAK_AND_INSECURE_NO_PADDING))
        XCTAssertThrowsError(try key.decrypt(Self.plaintext, padding: ._WEAK_AND_INSECURE_NO_PADDING))
    }

    private static let implicitRejectionOAEPSHA256Message = try! Array(hexString: "8cb28fa534fd1e03c38b5f36fabd356d3d0eb6e74c310204fc2d7e52e14f81095a7a44a22a643290af603ec948fba513770afac30f8287b314333499aeb8cb67dcbd6a67463642d73f308933d7da93f798c6813c59f9")
    private static let implicitRejectionOAEPSHA1Message = try! Array(hexString: "1e8b87186e8299c0399141a437167baa8c9d232f750c59a69dc8b9a22c3641e558a769b8e1e0e2774b052b9e6b4326adb5c499fb0181afdfc28c5e8b78d169fa35a7e8191b02726fb5fd14f9ce81583fb4a987ea0cea700c3a4397d3090ffa8c2ae87958edb5b658d9bcc89ffae157c7d0989894e4f262b3947052992821af077ef433bf76d5429074632a17cd24532ba4a1506481e4231ab105a397eaebf87b283e8108ff5622794a849bfdb44a14755f3552347a78a2")

    func test_implicitRejectionDecryptsWellFormedPKCS1Ciphertexts() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER)

        let message = try key.decrypt(Self.applePKCS1Ciphertext, padding: ._WEAK_AND_INSECURE_PKCS_V1_5_IMPLICIT_REJECTION)

        XCTAssertEqual(message, Self.plaintext)
        let fresh = try key.publicKey.encrypt(Self.plaintext, padding: ._WEAK_AND_INSECURE_PKCS_V1_5_IMPLICIT_REJECTION)
        XCTAssertEqual(try key.decrypt(fresh, padding: ._WEAK_AND_INSECURE_PKCS_V1_5), Self.plaintext)
        XCTAssertEqual(try key.decrypt(fresh, padding: ._WEAK_AND_INSECURE_PKCS_V1_5_IMPLICIT_REJECTION), Self.plaintext)
    }

    func test_implicitRejectionAnswersMalformedCiphertextsWithAFixedPseudoRandomMessage() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER)
        let padding = _RSA.Encryption.Padding._WEAK_AND_INSECURE_PKCS_V1_5_IMPLICIT_REJECTION
        XCTAssertThrowsError(try key.decrypt(Self.appleOAEPSHA256Ciphertext, padding: ._WEAK_AND_INSECURE_PKCS_V1_5))

        let first = try key.decrypt(Self.appleOAEPSHA256Ciphertext, padding: padding)
        let second = try key.decrypt(Self.appleOAEPSHA256Ciphertext, padding: padding)
        let other = try key.decrypt(Self.appleOAEPSHA1Ciphertext, padding: padding)

        XCTAssertEqual(first, second)
        XCTAssertEqual(Array(first), Self.implicitRejectionOAEPSHA256Message)
        XCTAssertEqual(Array(other), Self.implicitRejectionOAEPSHA1Message)
        XCTAssertNotEqual(first, other)
        let paddingByteCount = 11
        XCTAssertLessThanOrEqual(first.count, key.keySizeInBits / UInt8.bitWidth - paddingByteCount)
    }

    func test_implicitRejectionDependsOnTheKey() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER)
        let otherKey = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        let padding = _RSA.Encryption.Padding._WEAK_AND_INSECURE_PKCS_V1_5_IMPLICIT_REJECTION
        let ciphertext = try otherKey.publicKey.encrypt(Self.plaintext, padding: padding)

        XCTAssertNotEqual(try key.decrypt(ciphertext, padding: padding), Self.plaintext)
        XCTAssertEqual(try key.decrypt(ciphertext, padding: padding), try key.decrypt(ciphertext, padding: padding))
    }

    func test_implicitRejectionStillRefusesCiphertextsOfTheWrongSize() throws {
        let key = try _RSA.Encryption.PrivateKey(derRepresentation: Self.appleKeyDER)
        let padding = _RSA.Encryption.Padding._WEAK_AND_INSECURE_PKCS_V1_5_IMPLICIT_REJECTION
        let modulusByteCount = key.keySizeInBits / UInt8.bitWidth

        XCTAssertThrowsError(try key.decrypt(Data(), padding: padding))
        XCTAssertThrowsError(try key.decrypt(Data(count: modulusByteCount - 1), padding: padding))
        XCTAssertThrowsError(try key.decrypt(Data(count: modulusByteCount + 1), padding: padding))
        XCTAssertThrowsError(try key.decrypt(Data(repeating: 0xFF, count: modulusByteCount), padding: padding))
    }
}

struct RSAEncryptionOAEPTestGroup: Codable {
    var privateKeyPem: String
    var privateKeyPkcs8: String
    var sha: String
    var tests: [RSAEncryptionTest]
    var mgfSha: String
    var keysize: Int

    var privateKeyDerBytes: Data {
        return try! Data(hexString: self.privateKeyPkcs8)
    }
}

struct RSAEncryptionTest: Codable {
    var tcId: Int
    var comment: String
    var msg: String
    var ct: String
    var result: String
    var flags: [String]
    var label: String?

    var messageBytes: Data {
        return try! Data(hexString: self.msg)
    }

    var ciphertextBytes: Data {
        return try! Data(hexString: self.ct)
    }

    var expectedValidity: Bool {
        switch self.result {
        case "valid":
            return true
        case "invalid":
            return false
        case "acceptable":
            return true
        default:
            fatalError("Unexpected validity")
        }
    }
}
