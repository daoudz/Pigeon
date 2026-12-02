import Foundation

/// Binary big-endian reader/writer matching Java's `DataOutputStream` and `DataInputStream`,
/// including Modified UTF-8 (`writeUTF` / `readUTF`) for 100% wire compatibility between
/// iOS and Android Pigeon peers.
public enum BinaryCodecError: Error, LocalizedError, Equatable {
    case unexpectedEOF
    case utfTooLong(Int)
    case malformedUTF8
    case invalidLength(Int)

    public var errorDescription: String? {
        switch self {
        case .unexpectedEOF:
            return "Unexpected end of binary stream"
        case .utfTooLong(let len):
            return "UTF string byte length (\(len)) exceeds 65535 bytes"
        case .malformedUTF8:
            return "Malformed Modified UTF-8 string in binary stream"
        case .invalidLength(let len):
            return "Invalid field length (\(len)) in binary stream"
        }
    }
}

public struct BinaryWriter: Sendable {
    public private(set) var data: Data

    public init(capacity: Int = 128) {
        self.data = Data()
        self.data.reserveCapacity(capacity)
    }

    public mutating func writeByte(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeSignedByte(_ value: Int8) {
        data.append(UInt8(bitPattern: value))
    }

    public mutating func writeUInt16(_ value: UInt16) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func writeInt16(_ value: Int16) {
        writeUInt16(UInt16(bitPattern: value))
    }

    public mutating func writeInt32(_ value: Int32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func writeInt64(_ value: Int64) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func writeBytes(_ bytes: Data) {
        data.append(bytes)
    }

    public mutating func writeBytes(_ bytes: [UInt8]) {
        data.append(contentsOf: bytes)
    }

    /// Encodes a string using Java `DataOutputStream.writeUTF` format:
    /// 2-byte big-endian unsigned byte length followed by Modified UTF-8 bytes
    /// (iterating UTF-16 code units so supplementary characters / emojis match Java's exact wire representation).
    public mutating func writeUTF(_ string: String) throws {
        var encoded = [UInt8]()
        encoded.reserveCapacity(string.utf8.count)

        for codeUnit in string.utf16 {
            if codeUnit >= 0x0001 && codeUnit <= 0x007F {
                encoded.append(UInt8(codeUnit))
            } else if codeUnit > 0x07FF {
                encoded.append(0xE0 | UInt8((codeUnit >> 12) & 0x0F))
                encoded.append(0x80 | UInt8((codeUnit >> 6) & 0x3F))
                encoded.append(0x80 | UInt8(codeUnit & 0x3F))
            } else {
                // Covers 0x0000 (encoded as 0xC0, 0x80) and 0x0080...0x07FF
                encoded.append(0xC0 | UInt8((codeUnit >> 6) & 0x1F))
                encoded.append(0x80 | UInt8(codeUnit & 0x3F))
            }
        }

        guard encoded.count <= Int(UInt16.max) else {
            throw BinaryCodecError.utfTooLong(encoded.count)
        }
        writeUInt16(UInt16(encoded.count))
        data.append(contentsOf: encoded)
    }
}

public struct BinaryReader: Sendable {
    private let bytes: [UInt8]
    public private(set) var offset: Int

    public init(data: Data) {
        self.bytes = Array(data)
        self.offset = 0
    }

    public init(bytes: [UInt8], offset: Int = 0) {
        self.bytes = bytes
        self.offset = offset
    }

    public var remainingByteCount: Int {
        max(0, bytes.count - offset)
    }

    public mutating func readUInt8() throws -> UInt8 {
        guard offset < bytes.count else {
            throw BinaryCodecError.unexpectedEOF
        }
        let v = bytes[offset]
        offset += 1
        return v
    }

    public mutating func readInt8() throws -> Int8 {
        Int8(bitPattern: try readUInt8())
    }

    public mutating func readUInt16() throws -> UInt16 {
        guard offset + 2 <= bytes.count else {
            throw BinaryCodecError.unexpectedEOF
        }
        let v = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
        offset += 2
        return v
    }

    public mutating func readInt16() throws -> Int16 {
        Int16(bitPattern: try readUInt16())
    }

    public mutating func readInt32() throws -> Int32 {
        guard offset + 4 <= bytes.count else {
            throw BinaryCodecError.unexpectedEOF
        }
        let b0 = UInt32(bytes[offset]) << 24
        let b1 = UInt32(bytes[offset + 1]) << 16
        let b2 = UInt32(bytes[offset + 2]) << 8
        let b3 = UInt32(bytes[offset + 3])
        offset += 4
        return Int32(bitPattern: b0 | b1 | b2 | b3)
    }

    public mutating func readInt64() throws -> Int64 {
        guard offset + 8 <= bytes.count else {
            throw BinaryCodecError.unexpectedEOF
        }
        var acc: UInt64 = 0
        for i in 0..<8 {
            acc = (acc << 8) | UInt64(bytes[offset + i])
        }
        offset += 8
        return Int64(bitPattern: acc)
    }

    public mutating func readBytes(count: Int) throws -> Data {
        guard count >= 0 else {
            throw BinaryCodecError.invalidLength(count)
        }
        guard offset + count <= bytes.count else {
            throw BinaryCodecError.unexpectedEOF
        }
        let slice = Data(bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    /// Decodes a Java `DataInputStream.readUTF` string (Modified UTF-8 with 2-byte big-endian length),
    /// also gracefully supporting standard 4-byte UTF-8 sequences if ever encountered.
    public mutating func readUTF() throws -> String {
        let byteLen = Int(try readUInt16())
        guard offset + byteLen <= bytes.count else {
            throw BinaryCodecError.unexpectedEOF
        }
        let end = offset + byteLen
        var idx = offset
        offset = end

        var utf16Units = [UInt16]()
        utf16Units.reserveCapacity(byteLen)

        while idx < end {
            let c = bytes[idx]
            switch c >> 4 {
            case 0...7:
                // 0xxxxxxx
                idx += 1
                utf16Units.append(UInt16(c))
            case 12, 13:
                // 110xxxxx 10xxxxxx
                guard idx + 1 < end else { throw BinaryCodecError.malformedUTF8 }
                let c2 = bytes[idx + 1]
                guard (c2 & 0xC0) == 0x80 else { throw BinaryCodecError.malformedUTF8 }
                let unit = (UInt16(c & 0x1F) << 6) | UInt16(c2 & 0x3F)
                utf16Units.append(unit)
                idx += 2
            case 14:
                // 1110xxxx 10xxxxxx 10xxxxxx
                guard idx + 2 < end else { throw BinaryCodecError.malformedUTF8 }
                let c2 = bytes[idx + 1]
                let c3 = bytes[idx + 2]
                guard (c2 & 0xC0) == 0x80, (c3 & 0xC0) == 0x80 else {
                    throw BinaryCodecError.malformedUTF8
                }
                let unit = (UInt16(c & 0x0F) << 12) | (UInt16(c2 & 0x3F) << 6) | UInt16(c3 & 0x3F)
                utf16Units.append(unit)
                idx += 3
            case 15:
                // Graceful fallback for standard 4-byte UTF-8 (11110xxx 10xxxxxx 10xxxxxx 10xxxxxx)
                guard (c & 0xF8) == 0xF0, idx + 3 < end else {
                    throw BinaryCodecError.malformedUTF8
                }
                let c2 = bytes[idx + 1]
                let c3 = bytes[idx + 2]
                let c4 = bytes[idx + 3]
                guard (c2 & 0xC0) == 0x80, (c3 & 0xC0) == 0x80, (c4 & 0xC0) == 0x80 else {
                    throw BinaryCodecError.malformedUTF8
                }
                let scalarVal = (UInt32(c & 0x07) << 18)
                    | (UInt32(c2 & 0x3F) << 12)
                    | (UInt32(c3 & 0x3F) << 6)
                    | UInt32(c4 & 0x3F)
                guard scalarVal >= 0x10000 && scalarVal <= 0x10FFFF else {
                    throw BinaryCodecError.malformedUTF8
                }
                let adjusted = scalarVal - 0x10000
                utf16Units.append(0xD800 | UInt16((adjusted >> 10) & 0x3FF))
                utf16Units.append(0xDC00 | UInt16(adjusted & 0x3FF))
                idx += 4
            default:
                throw BinaryCodecError.malformedUTF8
            }
        }

        // Convert UTF-16 code units (including surrogate pairs) to Swift String
        var scalars = String.UnicodeScalarView()
        var uIdx = 0
        while uIdx < utf16Units.count {
            let u = utf16Units[uIdx]
            if u >= 0xD800 && u <= 0xDBFF {
                guard uIdx + 1 < utf16Units.count else {
                    throw BinaryCodecError.malformedUTF8
                }
                let low = utf16Units[uIdx + 1]
                guard low >= 0xDC00 && low <= 0xDFFF else {
                    throw BinaryCodecError.malformedUTF8
                }
                let codePoint = 0x10000 + ((UInt32(u - 0xD800) << 10) | UInt32(low - 0xDC00))
                guard let scalar = UnicodeScalar(codePoint) else {
                    throw BinaryCodecError.malformedUTF8
                }
                scalars.append(scalar)
                uIdx += 2
            } else if u >= 0xDC00 && u <= 0xDFFF {
                throw BinaryCodecError.malformedUTF8
            } else {
                guard let scalar = UnicodeScalar(u) else {
                    throw BinaryCodecError.malformedUTF8
                }
                scalars.append(scalar)
                uIdx += 1
            }
        }
        return String(scalars)
    }
}
