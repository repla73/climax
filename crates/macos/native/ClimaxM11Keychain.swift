import Foundation
import Security
import Darwin

private enum FixtureFailure: Error {
    case usage
    case invalidHex
    case security(String, OSStatus)
    case mismatch
    case unsafePath
}

private let account = "climax-m11-fixture"

private func check(_ status: OSStatus, _ operation: String) throws {
    guard status == errSecSuccess else { throw FixtureFailure.security(operation, status) }
}

private func parseHex(_ text: String) throws -> Data {
    guard text.count % 2 == 0 && !text.isEmpty else { throw FixtureFailure.invalidHex }
    var bytes = [UInt8]()
    bytes.reserveCapacity(text.count / 2)
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        guard let byte = UInt8(text[index..<next], radix: 16) else {
            throw FixtureFailure.invalidHex
        }
        bytes.append(byte)
        index = next
    }
    return Data(bytes)
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func safePath(_ path: String, mustExist: Bool) throws -> URL {
    let url = URL(fileURLWithPath: path).standardizedFileURL
    guard path.hasPrefix("/"), url.path == path,
          FileManager.default.fileExists(atPath: path) == mustExist else {
        throw FixtureFailure.unsafePath
    }
    return url
}

private func unlock(_ keychain: SecKeychain, password: Data) throws {
    let status = password.withUnsafeBytes { bytes in
        SecKeychainUnlock(keychain, UInt32(password.count), bytes.baseAddress!, false)
    }
    try check(status, "SecKeychainUnlock")
}

private func openKeychain(path: String, password: Data) throws -> SecKeychain {
    _ = try safePath(path, mustExist: true)
    var keychain: SecKeychain?
    try check(SecKeychainOpen(path, &keychain), "SecKeychainOpen")
    guard let keychain else { throw FixtureFailure.mismatch }
    try unlock(keychain, password: password)
    return keychain
}

private func addPassword(
    keychain: SecKeychain,
    service: String,
    secret: Data
) throws {
    let status = service.withCString { servicePointer in
        account.withCString { accountPointer in
            secret.withUnsafeBytes { secretBytes in
                SecKeychainAddGenericPassword(
                    keychain,
                    UInt32(service.utf8.count), servicePointer,
                    UInt32(account.utf8.count), accountPointer,
                    UInt32(secret.count), secretBytes.baseAddress!, nil
                )
            }
        }
    }
    try check(status, "SecKeychainAddGenericPassword")
}

private func findPassword(
    keychain: SecKeychain,
    service: String
) throws -> (Data, SecKeychainItem) {
    var length: UInt32 = 0
    var pointer: UnsafeMutableRawPointer?
    var item: SecKeychainItem?
    let status = service.withCString { servicePointer in
        account.withCString { accountPointer in
            SecKeychainFindGenericPassword(
                keychain,
                UInt32(service.utf8.count), servicePointer,
                UInt32(account.utf8.count), accountPointer,
                &length, &pointer, &item
            )
        }
    }
    try check(status, "SecKeychainFindGenericPassword")
    guard let pointer, let item else { throw FixtureFailure.mismatch }
    defer { _ = SecKeychainItemFreeContent(nil, pointer) }
    return (Data(bytes: pointer, count: Int(length)), item)
}

private func create(path: String, password: Data, label: String, secret: Data) throws {
    _ = try safePath(path, mustExist: false)
    var keychain: SecKeychain?
    let status = password.withUnsafeBytes { bytes in
        path.withCString { pathPointer in
            SecKeychainCreate(
                pathPointer, UInt32(password.count), bytes.baseAddress!,
                false, nil, &keychain
            )
        }
    }
    try check(status, "SecKeychainCreate")
    guard let keychain else { throw FixtureFailure.mismatch }
    guard chmod(path, S_IRUSR | S_IWUSR) == 0 else { throw FixtureFailure.unsafePath }
    try addPassword(keychain: keychain, service: label, secret: secret)
    guard try findPassword(keychain: keychain, service: label).0 == secret else {
        throw FixtureFailure.mismatch
    }
}

private func read(path: String, password: Data, label: String) throws -> Data {
    let keychain = try openKeychain(path: path, password: password)
    return try findPassword(keychain: keychain, service: label).0
}

private func replace(path: String, password: Data, label: String, secret: Data) throws {
    let keychain = try openKeychain(path: path, password: password)
    let (_, item) = try findPassword(keychain: keychain, service: label)
    let status = secret.withUnsafeBytes { bytes in
        SecKeychainItemModifyAttributesAndData(
            item, nil, UInt32(secret.count), bytes.baseAddress!
        )
    }
    try check(status, "SecKeychainItemModifyAttributesAndData")
    guard try findPassword(keychain: keychain, service: label).0 == secret else {
        throw FixtureFailure.mismatch
    }
}

private func delete(path: String, password: Data) throws {
    let keychain = try openKeychain(path: path, password: password)
    try check(SecKeychainDelete(keychain), "SecKeychainDelete")
    guard !FileManager.default.fileExists(atPath: path) else { throw FixtureFailure.mismatch }
}

private func validateSecretArguments(password: Data, label: String, secret: Data? = nil) throws {
    guard password.count >= 16, password.count <= 64,
          label.utf8.count > 0, label.utf8.count <= 128,
          secret.map({ $0.count >= 16 && $0.count <= 4_096 }) ?? true else {
        throw FixtureFailure.usage
    }
}

@main
private enum Main {
    static func main() {
        do {
            let args = CommandLine.arguments
            guard args.count >= 2 else { throw FixtureFailure.usage }
            switch args[1] {
            case "--create":
                guard args.count == 6 else { throw FixtureFailure.usage }
                let password = try parseHex(args[3])
                let secret = try parseHex(args[5])
                try validateSecretArguments(password: password, label: args[4], secret: secret)
                try create(path: args[2], password: password, label: args[4], secret: secret)
                print("PASS keychain-create")
            case "--read":
                guard args.count == 5 else { throw FixtureFailure.usage }
                let password = try parseHex(args[3])
                try validateSecretArguments(password: password, label: args[4])
                print(hex(try read(path: args[2], password: password, label: args[4])))
            case "--replace":
                guard args.count == 6 else { throw FixtureFailure.usage }
                let password = try parseHex(args[3])
                let secret = try parseHex(args[5])
                try validateSecretArguments(password: password, label: args[4], secret: secret)
                try replace(path: args[2], password: password, label: args[4], secret: secret)
                print("PASS keychain-replace")
            case "--delete":
                guard args.count == 4 else { throw FixtureFailure.usage }
                let password = try parseHex(args[3])
                try validateSecretArguments(password: password, label: "delete")
                try delete(path: args[2], password: password)
                print("PASS keychain-delete")
            case "--roundtrip":
                guard args.count == 6 else { throw FixtureFailure.usage }
                let password = try parseHex(args[3])
                let secret = try parseHex(args[5])
                try validateSecretArguments(password: password, label: args[4], secret: secret)
                try create(path: args[2], password: password, label: args[4], secret: secret)
                defer {
                    if FileManager.default.fileExists(atPath: args[2]) {
                        try? delete(path: args[2], password: password)
                    }
                }
                guard try read(path: args[2], password: password, label: args[4]) == secret else {
                    throw FixtureFailure.mismatch
                }
                print("PASS keychain-roundtrip")
            default:
                throw FixtureFailure.usage
            }
        } catch {
            FileHandle.standardError.write(Data(("climax-m11-keychain: \(error)\n").utf8))
            exit(2)
        }
    }
}
