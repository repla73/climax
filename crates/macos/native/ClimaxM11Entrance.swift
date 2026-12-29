import Foundation
import Security
import Darwin
import Dispatch
import XPC
import LightweightCodeRequirements

private let maxOpaqueBytes = 1_048_576
#if CLIMAX_M11_STALE
private let compileVariant = "stale-identity-fixture"
#else
private let compileVariant = "primary-identity-fixture"
#endif

private enum EntranceFailure: Error {
    case usage
    case invalidArgument(String)
    case security(String, OSStatus)
    case bounds
    case malformedBridge
    case bridgeFailed(Int32)
    case bridgeRejected(String)
    case timeout
    case remote(Error)
}

private struct PeerIdentity: Sendable {
    let identifier: String
    let cdhash: Data
}

private struct XPCWireReply: Codable, Sendable {
    let payload: Data?
    let error: String?
}

private func validIdentifier(_ value: String) -> Bool {
    let allowed = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
    )
    return !value.isEmpty
        && value.utf8.count <= 255
        && value.rangeOfCharacter(from: allowed.inverted) == nil
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func decodeHex(_ value: Substring) -> Data? {
    guard !value.isEmpty, value.count % 2 == 0 else { return nil }
    var output = Data()
    output.reserveCapacity(value.count / 2)
    var index = value.startIndex
    while index < value.endIndex {
        let next = value.index(index, offsetBy: 2)
        guard let byte = UInt8(String(value[index..<next]), radix: 16) else { return nil }
        output.append(byte)
        index = next
    }
    return output
}

private func parsePeerIdentity(_ text: String) throws -> PeerIdentity {
    let prefix = "identifier \""
    let marker = "\" and cdhash H\""
    guard text.hasPrefix(prefix), text.hasSuffix("\"") else {
        throw EntranceFailure.invalidArgument("requirement")
    }
    let remainder = text.dropFirst(prefix.count)
    guard let split = remainder.range(of: marker) else {
        throw EntranceFailure.invalidArgument("requirement")
    }
    let identifier = String(remainder[..<split.lowerBound])
    let hashText = remainder[split.upperBound..<remainder.index(before: remainder.endIndex)]
    guard validIdentifier(identifier),
          hashText.count >= 40, hashText.count <= 128, hashText.count % 2 == 0,
          hashText.allSatisfy({ $0.isNumber || ($0 >= "a" && $0 <= "f") }),
          let cdhash = decodeHex(hashText) else {
        throw EntranceFailure.invalidArgument("requirement")
    }
    return PeerIdentity(identifier: identifier, cdhash: cdhash)
}

private func loadPeerIdentity(_ path: String) throws -> PeerIdentity {
    let data = try Data(contentsOf: URL(fileURLWithPath: path), options: [.mappedIfSafe])
    guard data.count <= 8_192,
          let value = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
          !value.isEmpty else {
        throw EntranceFailure.invalidArgument("requirement")
    }
    return try parsePeerIdentity(value)
}

private func peerRequirement(_ identity: PeerIdentity) throws -> XPCPeerRequirement {
    // XPC lightweight peer requirements are evaluated only for valid code
    // signatures. Keep the exact artifact binding here (signing identifier +
    // CodeDirectory hash) without restricting Q11 to ad-hoc/no-CMS signatures.
    let requirement = try ProcessCodeRequirement.allOf {
        SigningIdentifier(identity.identifier)
        CodeDirectoryHash(identity.cdhash)
    }
    return .codeRequirement(requirement)
}

/// Derive the exact client process identity from the final installed application.
/// The signed XPC service commits the canonical app path and identifier. Measuring
/// the final app after outer signing avoids a client/service CDHash signing cycle.
private func installedClientIdentity(appPath: String, identifier: String) throws -> PeerIdentity {
    guard validIdentifier(identifier) else {
        throw EntranceFailure.invalidArgument("client-identifier")
    }

    let appURL = URL(fileURLWithPath: appPath, isDirectory: true).standardizedFileURL
    let resolvedURL = appURL.resolvingSymlinksInPath().standardizedFileURL
    guard appPath.hasPrefix("/"), appURL.path == appPath, resolvedURL.path == appPath,
          appURL.pathExtension == "app" else {
        throw EntranceFailure.invalidArgument("client-app-path")
    }

    var staticCode: SecStaticCode?
    var status = SecStaticCodeCreateWithPath(appURL as CFURL, [], &staticCode)
    guard status == errSecSuccess, let staticCode else {
        throw EntranceFailure.security("SecStaticCodeCreateWithPath", status)
    }

    let validationFlags = SecCSFlags(
        rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode
    )
    status = SecStaticCodeCheckValidity(staticCode, validationFlags, nil)
    guard status == errSecSuccess else {
        throw EntranceFailure.security("SecStaticCodeCheckValidity", status)
    }

    var information: CFDictionary?
    status = SecCodeCopySigningInformation(
        staticCode,
        SecCSFlags(rawValue: kSecCSSigningInformation),
        &information
    )
    guard status == errSecSuccess,
          let dictionary = information as? [String: Any],
          let installedIdentifier = dictionary[kSecCodeInfoIdentifier as String] as? String,
          installedIdentifier == identifier,
          let uniqueHash = dictionary[kSecCodeInfoUnique as String] as? Data,
          let rawHashes = dictionary[kSecCodeInfoCdHashes as String] as? [Data],
          !rawHashes.isEmpty else {
        throw EntranceFailure.security("SecCodeCopySigningInformation", status)
    }

    let unique = hex(uniqueHash)
    let hashes = Set(rawHashes.map(hex))
    guard unique.count >= 40, unique.count <= 128, hashes.contains(unique) else {
        throw EntranceFailure.invalidArgument("client-cdhash")
    }
    return PeerIdentity(identifier: identifier, cdhash: uniqueHash)
}

private func uint32Data(_ value: Int) throws -> Data {
    guard value > 0 && value <= maxOpaqueBytes else { throw EntranceFailure.bounds }
    let raw = UInt32(value)
    return Data([
        UInt8((raw >> 24) & 0xff), UInt8((raw >> 16) & 0xff),
        UInt8((raw >> 8) & 0xff), UInt8(raw & 0xff)
    ])
}

private func exactRead(_ handle: FileHandle, count: Int) throws -> Data {
    var result = Data()
    while result.count < count {
        guard let chunk = try handle.read(upToCount: count - result.count), !chunk.isEmpty else {
            throw EntranceFailure.malformedBridge
        }
        result.append(chunk)
    }
    return result
}

private func decodeLength(_ data: Data) throws -> Int {
    guard data.count == 4 else { throw EntranceFailure.malformedBridge }
    let bytes = [UInt8](data)
    let value = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16)
        | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
    guard value > 0 && value <= UInt32(maxOpaqueBytes) else { throw EntranceFailure.bounds }
    return Int(value)
}

private func bundleString(_ key: String) throws -> String {
    guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
          !value.isEmpty, value.utf8.count <= 131_072 else {
        throw EntranceFailure.invalidArgument(key)
    }
    return value
}

private func bundleUInt32(_ key: String) throws -> UInt32 {
    guard let number = Bundle.main.object(forInfoDictionaryKey: key) as? NSNumber else {
        throw EntranceFailure.invalidArgument(key)
    }
    let value = number.uint64Value
    guard value <= UInt64(UInt32.max) else { throw EntranceFailure.invalidArgument(key) }
    return UInt32(value)
}

private struct ServiceControl {
    let mode: String
    let floor: String
    let fault: String
}

private func loadControl(_ path: String) throws -> ServiceControl {
    var info = stat()
    guard lstat(path, &info) == 0,
          (info.st_mode & S_IFMT) == S_IFREG,
          info.st_nlink == 1,
          info.st_uid == geteuid(),
          (info.st_mode & 0o077) == 0 else {
        throw EntranceFailure.invalidArgument("control-identity")
    }
    let data = try Data(contentsOf: URL(fileURLWithPath: path), options: [.mappedIfSafe])
    guard !data.isEmpty, data.count <= 131_072,
          let text = String(data: data, encoding: .utf8) else {
        throw EntranceFailure.invalidArgument("control")
    }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard let mode = lines.first, mode == "create" || mode == "reopen" else {
        throw EntranceFailure.invalidArgument("control-mode")
    }
    let floor = lines.count > 1 ? lines[1] : "-"
    let fault = lines.count > 2 && !lines[2].isEmpty ? lines[2] : "-"
    if mode == "create" {
        guard floor == "-" else { throw EntranceFailure.invalidArgument("control-floor") }
    } else {
        guard !floor.isEmpty && floor != "-" else {
            throw EntranceFailure.invalidArgument("control-floor")
        }
    }
    guard fault == "-" || fault == "after-control" else {
        throw EntranceFailure.invalidArgument("control-fault")
    }
    return ServiceControl(mode: mode, floor: floor, fault: fault)
}

private final class RustBridge: @unchecked Sendable {
    private let process: Process
    private let input: FileHandle
    private let output: FileHandle
    private let lock = NSLock()

    init(executable: URL, root: String, mode: String, floor: String, fault: String) throws {
        let process = Process()
        let inputPipe = Pipe()
        let outputPipe = Pipe()
        let errorPipe = Pipe()
        process.executableURL = executable
        var arguments: [String]
        switch mode {
        case "create":
            arguments = ["--m11-create", root]
        case "reopen":
            guard !floor.isEmpty && floor != "-" else {
                throw EntranceFailure.invalidArgument("floor")
            }
            arguments = ["--m11-reopen", root, floor]
        default:
            throw EntranceFailure.invalidArgument("bridge-mode")
        }
        if fault != "-" {
            guard fault == "after-control" else {
                throw EntranceFailure.invalidArgument("bridge-fault")
            }
            arguments.append(fault)
        }
        process.arguments = arguments
        process.standardInput = inputPipe
        process.standardOutput = outputPipe
        process.standardError = errorPipe
        try process.run()
        self.process = process
        self.input = inputPipe.fileHandleForWriting
        self.output = outputPipe.fileHandleForReading
        DispatchQueue.global(qos: .utility).async {
            let errors = errorPipe.fileHandleForReading.readDataToEndOfFile()
            if !errors.isEmpty { FileHandle.standardError.write(errors) }
        }
    }

    func forward(_ call: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard process.isRunning, !call.isEmpty, call.count <= maxOpaqueBytes else {
            throw EntranceFailure.bounds
        }
        try input.write(contentsOf: try uint32Data(call.count))
        try input.write(contentsOf: call)
        let header = try exactRead(output, count: 5)
        let bytes = [UInt8](header)
        let size = try decodeLength(Data(bytes[1...4]))
        let payload = try exactRead(output, count: size)
        if bytes[0] == 1 {
            return payload
        }
        if bytes[0] == 0 {
            guard let text = String(data: payload, encoding: .utf8),
                  !text.isEmpty, text.utf8.count <= 256 else {
                throw EntranceFailure.malformedBridge
            }
            throw EntranceFailure.bridgeRejected(text)
        }
        throw EntranceFailure.malformedBridge
    }

    func shutdown() {
        lock.lock()
        defer { lock.unlock() }
        try? input.close()
        let deadline = Date().addingTimeInterval(4)
        while process.isRunning && Date() < deadline { usleep(10_000) }
        if process.isRunning {
            process.terminate()
            usleep(100_000)
        }
        if process.isRunning { _ = Darwin.kill(process.processIdentifier, SIGKILL) }
        process.waitUntilExit()
    }
}

private func wireFailure(_ error: Error) -> String {
    guard let failure = error as? EntranceFailure else { return "bridge-error" }
    switch failure {
    case .bridgeRejected(let text):
        return text
    case .bounds:
        return "bounds"
    case .malformedBridge:
        return "malformed-bridge"
    default:
        return "bridge-error"
    }
}

private func runService() throws -> Never {
    guard #available(macOS 26.0, *),
          Bundle.main.bundleURL.pathExtension == "xpc",
          let serviceName = Bundle.main.bundleIdentifier,
          !serviceName.isEmpty else {
        throw EntranceFailure.invalidArgument("xpc-service-required")
    }

    let bridgePath = try bundleString("ClimaxM11BridgePath")
    let root = try bundleString("ClimaxM11Root")
    let controlPath = try bundleString("ClimaxM11ControlPath")
    let clientAppPath = try bundleString("ClimaxM11ClientAppPath")
    let clientIdentifier = try bundleString("ClimaxM11ClientIdentifier")
    let clientIdentity = try installedClientIdentity(
        appPath: clientAppPath,
        identifier: clientIdentifier
    )
    let clientRequirement = try peerRequirement(clientIdentity)

    let uid = try bundleUInt32("ClimaxM11ExpectedUID")
    let gid = try bundleUInt32("ClimaxM11ExpectedGID")
    guard uid != 0, geteuid() == uid_t(uid), getegid() == gid_t(gid) else {
        throw EntranceFailure.invalidArgument("identity")
    }

    let bridgeURL = URL(fileURLWithPath: bridgePath).standardizedFileURL
    guard bridgeURL.path == bridgePath, bridgePath.hasPrefix("/"), root.hasPrefix("/"),
          controlPath.hasPrefix("/"), bridgePath.hasPrefix(root + "/"),
          controlPath.hasPrefix(root + "/") else {
        throw EntranceFailure.invalidArgument("service-path")
    }

    let listener = try XPCListener(
        service: serviceName,
        targetQueue: DispatchQueue(label: "climax.m11.xpc-listener"),
        requirement: clientRequirement
    ) { request in
        do {
            let control = try loadControl(controlPath)
            let bridge = try RustBridge(
                executable: bridgeURL,
                root: root,
                mode: control.mode,
                floor: control.floor,
                fault: control.fault
            )
            return request.accept(
                incomingMessageHandler: { (call: Data) -> (any Encodable)? in
                    guard !call.isEmpty, call.count <= maxOpaqueBytes else {
                        return XPCWireReply(payload: nil, error: "bounds")
                    }
                    do {
                        return XPCWireReply(payload: try bridge.forward(call), error: nil)
                    } catch {
                        return XPCWireReply(payload: nil, error: wireFailure(error))
                    }
                },
                cancellationHandler: { _ in
                    bridge.shutdown()
                    exit(0)
                }
            )
        } catch {
            FileHandle.standardError.write(
                Data(("climax-m11-service: \(error)\n").utf8)
            )
            return request.reject(reason: "service-unavailable")
        }
    }

    withExtendedLifetime(listener) {
        dispatchMain()
    }
}

private final class ReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<XPCWireReply, any Error>?

    func store(_ result: Result<XPCWireReply, any Error>) {
        lock.lock()
        value = result
        lock.unlock()
    }

    func take() -> Result<XPCWireReply, any Error>? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private func runClient(_ arguments: [String]) throws {
    guard arguments.count == 7, #available(macOS 26.0, *), !compileVariant.isEmpty else {
        throw EntranceFailure.usage
    }
    let serviceName = arguments[2]
    guard validIdentifier(serviceName) else {
        throw EntranceFailure.invalidArgument("service-name")
    }
    let serverIdentity = try loadPeerIdentity(arguments[3])
    let serverRequirement = try peerRequirement(serverIdentity)
    let call = try Data(contentsOf: URL(fileURLWithPath: arguments[4]), options: [.mappedIfSafe])
    guard !call.isEmpty && call.count <= maxOpaqueBytes else {
        throw EntranceFailure.bounds
    }
    let outputURL = URL(fileURLWithPath: arguments[5])
    guard let timeoutSeconds = Double(arguments[6]),
          timeoutSeconds > 0, timeoutSeconds <= 120 else {
        throw EntranceFailure.invalidArgument("timeout")
    }

    let session = try XPCSession(
        xpcService: serviceName,
        requirement: serverRequirement
    )
    defer { session.cancel(reason: "completed") }

    let semaphore = DispatchSemaphore(value: 0)
    let replyBox = ReplyBox()
    try session.send(call) { (result: Result<XPCWireReply, any Error>) in
        replyBox.store(result)
        semaphore.signal()
    }
    guard semaphore.wait(
        timeout: .now() + .milliseconds(Int(timeoutSeconds * 1_000))
    ) == .success else {
        session.cancel(reason: "timeout")
        throw EntranceFailure.timeout
    }
    guard let result = replyBox.take() else {
        throw EntranceFailure.remote(EntranceFailure.malformedBridge)
    }
    let reply = try result.get()
    if let error = reply.error {
        guard !error.isEmpty, error.utf8.count <= 256 else {
            throw EntranceFailure.malformedBridge
        }
        throw EntranceFailure.bridgeRejected(error)
    }
    guard let payload = reply.payload,
          !payload.isEmpty, payload.count <= maxOpaqueBytes else {
        throw EntranceFailure.malformedBridge
    }
    try payload.write(to: outputURL, options: [.atomic])
}

@main
private enum Main {
    static func main() {
        do {
            if Bundle.main.bundleURL.pathExtension == "xpc" {
                try runService()
            }
            let arguments = CommandLine.arguments
            guard arguments.count >= 2, arguments[1] == "--client" else {
                throw EntranceFailure.usage
            }
            try runClient(arguments)
        } catch {
            FileHandle.standardError.write(Data(("climax-m11-entrance: \(error)\n").utf8))
            exit(2)
        }
    }
}