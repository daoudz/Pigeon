import Foundation

/// Encrypted chat message (Text, Shared Image, or Cryptographic System Event) inside a Pigeon call session.
public struct ChatMessage: Identifiable, Equatable, Sendable {
    public enum MessageType: String, Codable, Sendable {
        case text
        case image
        case system
    }

    public let messageId: String
    public let type: MessageType
    public let senderName: String
    public let isOutgoing: Bool
    public let timestampEpochMs: Int64
    public let text: String
    public let imageBytes: Data?
    public var isDelivered: Bool
    public var transferProgress: Int // 0...100

    public var id: String { messageId }

    public init(
        messageId: String,
        type: MessageType,
        senderName: String,
        isOutgoing: Bool,
        timestampEpochMs: Int64,
        text: String,
        imageBytes: Data? = nil,
        isDelivered: Bool,
        transferProgress: Int = 100
    ) {
        self.messageId = messageId
        self.type = type
        self.senderName = senderName
        self.isOutgoing = isOutgoing
        self.timestampEpochMs = timestampEpochMs
        self.text = text
        self.imageBytes = imageBytes
        self.isDelivered = isDelivered
        self.transferProgress = max(0, min(100, transferProgress))
    }

    public static func createText(
        messageId: String = UUID().uuidString,
        senderName: String,
        isOutgoing: Bool,
        text: String,
        timestampMs: Int64 = InviteToken.currentEpochMs()
    ) -> ChatMessage {
        ChatMessage(
            messageId: messageId,
            type: .text,
            senderName: senderName,
            isOutgoing: isOutgoing,
            timestampEpochMs: timestampMs,
            text: text,
            imageBytes: nil,
            isDelivered: !isOutgoing,
            transferProgress: 100
        )
    }

    public static func createImage(
        messageId: String = UUID().uuidString,
        senderName: String,
        isOutgoing: Bool,
        imageBytes: Data,
        timestampMs: Int64 = InviteToken.currentEpochMs(),
        isDelivered: Bool
    ) -> ChatMessage {
        let kb = max(1, imageBytes.count / 1024)
        return ChatMessage(
            messageId: messageId,
            type: .image,
            senderName: senderName,
            isOutgoing: isOutgoing,
            timestampEpochMs: timestampMs,
            text: "Encrypted Image (\(kb) KB)",
            imageBytes: imageBytes,
            isDelivered: isDelivered,
            transferProgress: isDelivered ? 100 : 0
        )
    }

    public static func createSystem(_ text: String) -> ChatMessage {
        ChatMessage(
            messageId: "sys-\(UUID().uuidString)",
            type: .system,
            senderName: "Security Engine",
            isOutgoing: false,
            timestampEpochMs: InviteToken.currentEpochMs(),
            text: text,
            imageBytes: nil,
            isDelivered: true,
            transferProgress: 100
        )
    }
}
