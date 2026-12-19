import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Virtualization)
import Virtualization
#endif

// Wardline native macOS Virtualization.framework L2 MicroVM runner.
// Enforces zero network devices (vsock-only IPC), read-only rootfs attachment,
// VZLinuxBootLoader direct boot, and fail-closed entitlement/config diagnostics.

final class SendableBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: T

    init(_ value: T) {
        self.storage = value
    }

    var value: T {
        get {
            lock.lock()
            defer { lock.unlock() }
            return storage
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            storage = newValue
        }
    }
}

struct BootLoaderSpec: Decodable {
    let kind: String?
    let kernelPath: String
    let initialRamdiskPath: String?
    let rootfsPath: String?
    let commandLine: String?

    enum CodingKeys: String, CodingKey {
        case kind
        case kernelPath = "kernel_path"
        case initialRamdiskPath = "initial_ramdisk_path"
        case rootfsPath = "rootfs_path"
        case commandLine = "command_line"
    }
}

struct SocketDeviceSpec: Decodable {
    let deviceClass: String?
    let port: UInt32?

    enum CodingKeys: String, CodingKey {
        case deviceClass = "class"
        case port
    }
}

struct VzVmSpec: Decodable {
    let framework: String?
    let cpuCount: Int
    let memorySizeBytes: UInt64
    let bootLoader: BootLoaderSpec
    let socketDevices: [SocketDeviceSpec]?

    enum CodingKeys: String, CodingKey {
        case framework
        case cpuCount = "cpu_count"
        case memorySizeBytes = "memory_size_bytes"
        case bootLoader = "boot_loader"
        case socketDevices = "socket_devices"
    }
}

#if canImport(Darwin)
@discardableResult
func writeAllFd(_ fd: Int32, data: Data) -> Bool {
    return data.withUnsafeBytes { rawBuf -> Bool in
        guard let base = rawBuf.baseAddress else { return true }
        var written = 0
        while written < rawBuf.count {
            let n = Darwin.write(fd, base.advanced(by: written), rawBuf.count - written)
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            if n == 0 { return false }
            written += n
        }
        return true
    }
}
#endif

func writeStdoutData(_ data: Data) {
    #if canImport(Darwin)
    _ = writeAllFd(STDOUT_FILENO, data: data)
    #else
    try? FileHandle.standardOutput.write(contentsOf: data)
    #endif
}

func writeStderrData(_ data: Data) {
    #if canImport(Darwin)
    _ = writeAllFd(STDERR_FILENO, data: data)
    #else
    try? FileHandle.standardError.write(contentsOf: data)
    #endif
}

func writeStdout(_ text: String) {
    if let data = text.data(using: .utf8) {
        writeStdoutData(data)
    }
}

func writeStderr(_ text: String) {
    if let data = text.data(using: .utf8) {
        writeStderrData(data)
    }
}

func emitJson(_ obj: [String: Any], toStderr: Bool) {
    if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
       let str = String(data: data, encoding: .utf8) {
        if toStderr {
            writeStderr(str + "\n")
        } else {
            writeStdout(str + "\n")
        }
    } else {
        let fallback = "{\"error\":\"json_serialization_failed\"}\n"
        if toStderr {
            writeStderr(fallback)
        } else {
            writeStdout(fallback)
        }
    }
}

func failClosed(code: String, message: String, extra: [String: Any] = [:]) -> Int32 {
    var payload: [String: Any] = [
        "status": "error",
        "code": code,
        "message": message,
        "framework": "Virtualization.framework",
    ]
    for (k, v) in extra {
        payload[k] = v
    }
    emitJson(payload, toStderr: true)
    return 1
}

func isForbiddenNetworkKey(_ key: String) -> Bool {
    let low = key.lowercased()
    if low == "networking" || low == "network_adapters" || low == "networkadapters"
        || low == "nic" || low == "nics" || low == "ethernet" || low == "network" {
        return true
    }
    return low.contains("networkadapter") || low.contains("virtionet")
}

func validateZeroNetworkInJsonObject(_ obj: Any) -> String? {
    if let dict = obj as? [String: Any] {
        for (k, v) in dict {
            let low = k.lowercased()
            if low == "network_devices" || low == "networkdevices" {
                guard let arr = v as? [Any], arr.isEmpty else {
                    return "network_devices must be empty (zero-NIC invariant violated)"
                }
                continue
            }
            if isForbiddenNetworkKey(k) {
                return "forbidden network configuration key '\(k)' rejected fail-closed"
            }
            if let err = validateZeroNetworkInJsonObject(v) {
                return err
            }
        }
    } else if let arr = obj as? [Any] {
        for item in arr {
            if let err = validateZeroNetworkInJsonObject(item) {
                return err
            }
        }
    }
    return nil
}

func normalizeMacosRootSymlinkPrefix(_ path: String) -> String {
    for prefix in ["/var", "/tmp", "/etc"] {
        if path == prefix {
            return "/private" + prefix
        }
        if path.hasPrefix(prefix + "/") {
            return "/private" + path
        }
    }
    return path
}

func validateRegularNonSymlinkFile(_ path: String, label: String) -> (path: String?, error: String?) {
    let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty {
        return (nil, "\(label) path is empty")
    }
    if trimmed.contains("\0") {
        return (nil, "NUL byte rejected in \(label) path")
    }
    // Permit macOS's built-in root OS symlinks (/var -> private/var, /tmp -> private/tmp,
    // /etc -> private/etc) while still rejecting symlinks on all user path components.
    let resolvedPath = normalizeMacosRootSymlinkPrefix(trimmed)
    let fm = FileManager.default
    let components = (resolvedPath as NSString).pathComponents
    var current = ""
    for comp in components {
        if comp == "/" {
            current = "/"
            continue
        }
        if comp == ".." {
            return (nil, "parent traversal '..' rejected in \(label) path '\(trimmed)'")
        }
        if current.isEmpty {
            current = comp
        } else if current == "/" {
            current = "/" + comp
        } else {
            current = (current as NSString).appendingPathComponent(comp)
        }
        do {
            let compAttrs = try fm.attributesOfItem(atPath: current)
            let compType = compAttrs[.type] as? FileAttributeType
            if compType == .typeSymbolicLink {
                return (nil, "symlink rejected in \(label) ancestor component '\(current)'")
            }
        } catch {
            return (nil, "cannot inspect \(label) component '\(current)': \(error.localizedDescription)")
        }
    }

    do {
        let attrs = try fm.attributesOfItem(atPath: resolvedPath)
        let ftype = attrs[.type] as? FileAttributeType
        if ftype == .typeSymbolicLink {
            return (nil, "symlink rejected for \(label) at '\(resolvedPath)'")
        }
        if ftype != .typeRegular {
            return (nil, "\(label) at '\(resolvedPath)' is not a regular file")
        }
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        if size == 0 {
            return (nil, "\(label) at '\(resolvedPath)' is empty")
        }
        return (resolvedPath, nil)
    } catch {
        return (nil, "cannot inspect \(label) at '\(resolvedPath)': \(error.localizedDescription)")
    }
}

#if canImport(Darwin)
func configureVsockFd(_ fd: Int32, timeoutMs: UInt64) -> Bool {
    var noSigPipe: Int32 = 1
    let sigRc = withUnsafePointer(to: &noSigPipe) { ptr in
        Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            ptr,
            socklen_t(MemoryLayout<Int32>.size)
        )
    }
    if sigRc != 0 {
        return false
    }
    let clampedMs = max(100, min(timeoutMs, 3_600_000))
    var tv = timeval(
        tv_sec: Int(clampedMs / 1000),
        tv_usec: Int32((clampedMs % 1000) * 1000)
    )
    let rcvRc = withUnsafePointer(to: &tv) { ptr in
        Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            ptr,
            socklen_t(MemoryLayout<timeval>.size)
        )
    }
    let sndRc = withUnsafePointer(to: &tv) { ptr in
        Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            ptr,
            socklen_t(MemoryLayout<timeval>.size)
        )
    }
    return rcvRc == 0 && sndRc == 0
}

func readExactFd(_ fd: Int32, count: Int) -> Data? {
    var out = Data(count: count)
    let ok = out.withUnsafeMutableBytes { rawBuf -> Bool in
        guard let base = rawBuf.baseAddress else { return count == 0 }
        var offset = 0
        while offset < count {
            let n = Darwin.read(fd, base.advanced(by: offset), count - offset)
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            if n == 0 { return false }
            offset += n
        }
        return true
    }
    return ok ? out : nil
}
#endif

#if canImport(Virtualization)
@available(macOS 12.0, *)
final class VsockConnectState: @unchecked Sendable {
    private let lock = NSLock()
    private var inFlight = false
    private var finished = false
    private var connection: VZVirtioSocketConnection? = nil
    private var lastError: String = "no vsock listener reached"

    func tryBeginAttempt() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if finished || inFlight || connection != nil {
            return false
        }
        inFlight = true
        return true
    }

    func complete(result: Result<VZVirtioSocketConnection, Error>) {
        var lateDuplicate: VZVirtioSocketConnection? = nil
        lock.lock()
        inFlight = false
        switch result {
        case .success(let conn):
            if finished || connection != nil {
                lateDuplicate = conn
            } else {
                connection = conn
            }
        case .failure(let err):
            lastError = err.localizedDescription
        }
        lock.unlock()
        if let dup = lateDuplicate {
            dup.close()
        }
    }

    func completeWithError(_ message: String) {
        lock.lock()
        inFlight = false
        lastError = message
        lock.unlock()
    }

    func currentConnection() -> VZVirtioSocketConnection? {
        lock.lock()
        defer { lock.unlock() }
        return connection
    }

    func takeConnectionOrMarkFinished() -> (VZVirtioSocketConnection?, String) {
        lock.lock()
        defer { lock.unlock() }
        finished = true
        return (connection, lastError)
    }
}
#endif

func handleCheck() -> Int32 {
    #if canImport(Virtualization)
    if #available(macOS 12.0, *) {
        let supported = VZVirtualMachine.isSupported
        let payload: [String: Any] = [
            "framework": "Virtualization.framework",
            "vz_available": true,
            "vz_supported": supported,
            "min_cpu_count": VZVirtualMachineConfiguration.minimumAllowedCPUCount,
            "max_cpu_count": VZVirtualMachineConfiguration.maximumAllowedCPUCount,
            "min_memory_bytes": VZVirtualMachineConfiguration.minimumAllowedMemorySize,
            "max_memory_bytes": VZVirtualMachineConfiguration.maximumAllowedMemorySize,
            "network_devices_allowed": false,
            "entitlement_required": "com.apple.security.virtualization",
        ]
        emitJson(payload, toStderr: false)
        return 0
    }
    #endif
    let payload: [String: Any] = [
        "framework": "Virtualization.framework",
        "vz_available": false,
        "vz_supported": false,
        "network_devices_allowed": false,
        "entitlement_required": "com.apple.security.virtualization",
    ]
    emitJson(payload, toStderr: false)
    return 0
}

func runVzSpec(specJson: String, execCmd: String, execArgs: [String], timeoutMs: UInt64) -> Int32 {
    guard let data = specJson.data(using: .utf8) else {
        return failClosed(code: "invalid_json", message: "vz-spec-json is not valid UTF-8")
    }
    guard let rawObj = try? JSONSerialization.jsonObject(with: data, options: []),
          rawObj is [String: Any] else {
        return failClosed(code: "invalid_json", message: "vz-spec-json must be a JSON object")
    }
    if let netErr = validateZeroNetworkInJsonObject(rawObj) {
        return failClosed(code: "network_forbidden", message: netErr)
    }

    let spec: VzVmSpec
    do {
        spec = try JSONDecoder().decode(VzVmSpec.self, from: data)
    } catch {
        return failClosed(
            code: "invalid_spec",
            message: "failed decoding VzVmSpec JSON: \(error.localizedDescription)"
        )
    }

    let kernelCheck = validateRegularNonSymlinkFile(spec.bootLoader.kernelPath, label: "kernel")
    guard let trimmedKernelPath = kernelCheck.path else {
        return failClosed(code: "invalid_kernel", message: kernelCheck.error ?? "invalid kernel path")
    }
    let rawRootfsPath = spec.bootLoader.rootfsPath ?? spec.bootLoader.initialRamdiskPath ?? ""
    let rootfsCheck = validateRegularNonSymlinkFile(rawRootfsPath, label: "rootfs")
    guard let trimmedRootfsPath = rootfsCheck.path else {
        return failClosed(code: "invalid_rootfs", message: rootfsCheck.error ?? "invalid rootfs path")
    }

    #if canImport(Virtualization)
    if #available(macOS 12.0, *) {
        guard VZVirtualMachine.isSupported else {
            return failClosed(
                code: "vz_unsupported",
                message: "Virtualization.framework reports VZVirtualMachine.isSupported == false on this host"
            )
        }

        let config = VZVirtualMachineConfiguration()
        let minCpu = VZVirtualMachineConfiguration.minimumAllowedCPUCount
        let maxCpu = VZVirtualMachineConfiguration.maximumAllowedCPUCount
        config.cpuCount = max(minCpu, min(maxCpu, spec.cpuCount))

        let minMem = VZVirtualMachineConfiguration.minimumAllowedMemorySize
        let maxMem = VZVirtualMachineConfiguration.maximumAllowedMemorySize
        config.memorySize = max(minMem, min(maxMem, spec.memorySizeBytes))

        config.platform = VZGenericPlatformConfiguration()

        let kernelURL = URL(fileURLWithPath: trimmedKernelPath)
        let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
        bootLoader.commandLine = spec.bootLoader.commandLine ?? "console=hvc0 root=/dev/vda ro init=/init"
        config.bootLoader = bootLoader

        let rootfsURL = URL(fileURLWithPath: trimmedRootfsPath)
        do {
            let diskAttachment = try VZDiskImageStorageDeviceAttachment(
                url: rootfsURL,
                readOnly: true
            )
            let blockDevice = VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)
            config.storageDevices = [blockDevice]
        } catch {
            return failClosed(
                code: "storage_attach_failed",
                message: "failed attaching read-only rootfs block device: \(error.localizedDescription)"
            )
        }

        // Strict vsock-only IPC and explicitly ZERO network devices.
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        config.networkDevices = []

        do {
            try config.validate()
        } catch {
            let nsErr = error as NSError
            return failClosed(
                code: "vz_config_invalid",
                message: "VZVirtualMachineConfiguration.validate() failed: \(nsErr.localizedDescription)",
                extra: [
                    "error_domain": nsErr.domain,
                    "error_code": nsErr.code,
                    "entitlement_required": "com.apple.security.virtualization",
                ]
            )
        }

        let vmQueue = DispatchQueue(label: "io.wardline.vz.vm")
        let vm = VZVirtualMachine(configuration: config, queue: vmQueue)

        let startSem = DispatchSemaphore(value: 0)
        let startErrBox = SendableBox<Error?>(nil)
        vmQueue.async {
            vm.start { (result: Result<Void, Error>) in
                if case .failure(let err) = result {
                    startErrBox.value = err
                }
                startSem.signal()
            }
        }

        if startSem.wait(timeout: .now() + .seconds(10)) == .timedOut {
            return failClosed(
                code: "vz_start_timeout",
                message: "Virtualization.framework VM start timed out after 10s",
                extra: ["entitlement_required": "com.apple.security.virtualization"]
            )
        }

        if let err = startErrBox.value {
            let nsErr = err as NSError
            return failClosed(
                code: "vz_start_failed",
                message: "VZVirtualMachine.start failed (verify com.apple.security.virtualization entitlement and valid Linux kernel): \(nsErr.localizedDescription)",
                extra: [
                    "error_domain": nsErr.domain,
                    "error_code": nsErr.code,
                    "entitlement_required": "com.apple.security.virtualization",
                ]
            )
        }

        defer {
            let stopSem = DispatchSemaphore(value: 0)
            vmQueue.async {
                if vm.canStop {
                    vm.stop { (_: Error?) in
                        stopSem.signal()
                    }
                } else {
                    stopSem.signal()
                }
            }
            _ = stopSem.wait(timeout: .now() + .seconds(5))
        }

        let vsockPort = spec.socketDevices?.first?.port ?? 5000
        let connectState = VsockConnectState()
        let connectNotify = DispatchSemaphore(value: 0)
        let deadline = Date().addingTimeInterval(5.0)

        while Date() < deadline {
            if connectState.currentConnection() != nil {
                break
            }
            if connectState.tryBeginAttempt() {
                vmQueue.async {
                    guard let sockDev = vm.socketDevices.first as? VZVirtioSocketDevice else {
                        connectState.completeWithError("missing VZVirtioSocketDevice on running VM")
                        connectNotify.signal()
                        return
                    }
                    sockDev.connect(toPort: vsockPort) { (res: Result<VZVirtioSocketConnection, Error>) in
                        connectState.complete(result: res)
                        connectNotify.signal()
                    }
                }
            }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                break
            }
            let waitStep = min(remaining, 0.25)
            if connectNotify.wait(timeout: .now() + waitStep) == .success {
                if connectState.currentConnection() != nil {
                    break
                }
                Thread.sleep(forTimeInterval: 0.05)
            }
        }

        let (maybeConnection, lastConnErr) = connectState.takeConnectionOrMarkFinished()
        guard let connection = maybeConnection else {
            return failClosed(
                code: "vsock_connect_failed",
                message: "guest agent vsock port \(vsockPort) unreachable: \(lastConnErr)"
            )
        }
        // Close vsock connection BEFORE the earlier defer stops the VM.
        defer {
            vmQueue.sync {
                connection.close()
            }
        }

        #if canImport(Darwin)
        return withExtendedLifetime(connection) { () -> Int32 in
            let fd = connection.fileDescriptor
            guard fd >= 0 else {
                return failClosed(
                    code: "vsock_invalid_fd",
                    message: "VZVirtioSocketConnection returned invalid file descriptor (\(fd))"
                )
            }
            guard configureVsockFd(fd, timeoutMs: timeoutMs) else {
                return failClosed(
                    code: "vsock_sockopt_failed",
                    message: "failed configuring SO_NOSIGPIPE/SO_RCVTIMEO/SO_SNDTIMEO on vsock fd"
                )
            }
            let guestTimeoutMs = UInt32(min(timeoutMs, UInt64(UInt32.max)))
            let reqObj: [String: Any] = [
                "op": "exec",
                "executable": execCmd,
                "args": execArgs,
                "working_dir": ".",
                "env": [[String]](),
                "timeout_ms": guestTimeoutMs,
            ]
            guard let reqPayload = try? JSONSerialization.data(withJSONObject: reqObj, options: []) else {
                return failClosed(code: "encode_failed", message: "failed encoding guest exec request")
            }
            var lenLE = UInt32(reqPayload.count).littleEndian
            let header = withUnsafeBytes(of: &lenLE) { Data($0) }
            guard writeAllFd(fd, data: header), writeAllFd(fd, data: reqPayload) else {
                return failClosed(code: "vsock_write_failed", message: "failed sending guest exec request over vsock")
            }
            guard let respHdr = readExactFd(fd, count: 4) else {
                return failClosed(code: "vsock_read_failed", message: "failed reading guest response frame header")
            }
            let respLen = Int(
                UInt32(respHdr[0])
                    | (UInt32(respHdr[1]) << 8)
                    | (UInt32(respHdr[2]) << 16)
                    | (UInt32(respHdr[3]) << 24)
            )
            guard respLen > 0, respLen <= 4 * 1024 * 1024,
                  let respBody = readExactFd(fd, count: respLen),
                  let respObj = try? JSONSerialization.jsonObject(with: respBody, options: []) as? [String: Any] else {
                return failClosed(code: "vsock_protocol_error", message: "invalid guest response frame (len=\(respLen))")
            }
            guard let status = respObj["status"] as? String, status == "exec_result" else {
                let msg = respObj["message"] as? String ?? "guest agent returned non-exec_result"
                return failClosed(code: "guest_exec_error", message: msg)
            }
            if let outB64 = respObj["stdout_b64"] as? String, let outBytes = Data(base64Encoded: outB64) {
                writeStdoutData(outBytes)
            }
            if let errB64 = respObj["stderr_b64"] as? String, let errBytes = Data(base64Encoded: errB64) {
                writeStderrData(errBytes)
            }
            if (respObj["timed_out"] as? Bool) == true {
                writeStderr("wardline-vz-runner: guest command timed out after \(guestTimeoutMs)ms\n")
                return 124
            }
            let rawExitCode = (respObj["exit_code"] as? Int) ?? 1
            if rawExitCode == 0 {
                return 0
            }
            let masked = rawExitCode & 0xFF
            return Int32(masked == 0 ? 1 : masked)
        }
        #else
        return failClosed(code: "darwin_unavailable", message: "Darwin vsock file descriptor I/O unavailable")
        #endif
    }
    #endif

    return failClosed(
        code: "vz_unavailable",
        message: "Virtualization.framework requires macOS 12.0+ with Apple Hypervisor support"
    )
}

func runMain() -> Int32 {
    #if canImport(Darwin)
    _ = Darwin.signal(SIGPIPE, SIG_IGN)
    #endif

    let args = CommandLine.arguments
    var checkMode = false
    var specJson: String? = nil
    var execCmd: String? = nil
    var execArgs: [String] = []
    var timeoutMs: UInt64 = 15_000

    var idx = 1
    while idx < args.count {
        let arg = args[idx]
        switch arg {
        case "--check":
            checkMode = true
            idx += 1
        case "--vz-spec-json":
            guard idx + 1 < args.count else {
                return failClosed(code: "invalid_args", message: "--vz-spec-json requires a JSON argument")
            }
            specJson = args[idx + 1]
            idx += 2
        case "--exec":
            guard idx + 1 < args.count else {
                return failClosed(code: "invalid_args", message: "--exec requires a command argument")
            }
            execCmd = args[idx + 1]
            idx += 2
        case "--args-json":
            guard idx + 1 < args.count else {
                return failClosed(code: "invalid_args", message: "--args-json requires a JSON array argument")
            }
            guard let argsData = args[idx + 1].data(using: .utf8),
                  let parsedArgs = try? JSONDecoder().decode([String].self, from: argsData) else {
                return failClosed(code: "invalid_args", message: "--args-json must be a valid JSON array of strings")
            }
            execArgs = parsedArgs
            idx += 2
        case "--timeout-ms":
            guard idx + 1 < args.count else {
                return failClosed(code: "invalid_args", message: "--timeout-ms requires a millisecond integer argument")
            }
            guard let parsedMs = UInt64(args[idx + 1]), parsedMs > 0 else {
                return failClosed(code: "invalid_args", message: "--timeout-ms must be a positive unsigned integer")
            }
            timeoutMs = parsedMs
            idx += 2
        case "--help", "-h":
            writeStdout("Usage: wardline-vz-runner [--check | --vz-spec-json <json> --exec <cmd> [--args-json <json-array>] [--timeout-ms <ms>]]\n")
            return 0
        default:
            return failClosed(code: "invalid_args", message: "unrecognized argument '\(arg)'")
        }
    }

    if checkMode {
        return handleCheck()
    }
    guard let spec = specJson, !spec.isEmpty else {
        return failClosed(code: "invalid_args", message: "missing required --vz-spec-json argument")
    }
    guard let cmd = execCmd, !cmd.isEmpty else {
        return failClosed(code: "invalid_args", message: "missing required --exec argument")
    }
    return runVzSpec(specJson: spec, execCmd: cmd, execArgs: execArgs, timeoutMs: timeoutMs)
}

exit(runMain())
