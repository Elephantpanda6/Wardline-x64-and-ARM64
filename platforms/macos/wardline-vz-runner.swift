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
    var value: T
    init(_ value: T) {
        self.value = value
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

func writeStdout(_ text: String) {
    if let data = text.data(using: .utf8) {
        FileHandle.standardOutput.write(data)
    }
}

func writeStderr(_ text: String) {
    if let data = text.data(using: .utf8) {
        FileHandle.standardError.write(data)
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

func validateRegularNonSymlinkFile(_ path: String, label: String) -> String? {
    let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty {
        return "\(label) path is empty"
    }
    do {
        let attrs = try FileManager.default.attributesOfItem(atPath: trimmed)
        let ftype = attrs[.type] as? FileAttributeType
        if ftype == .typeSymbolicLink {
            return "symlink rejected for \(label) at '\(trimmed)'"
        }
        if ftype != .typeRegular {
            return "\(label) at '\(trimmed)' is not a regular file"
        }
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        if size == 0 {
            return "\(label) at '\(trimmed)' is empty"
        }
        return nil
    } catch {
        return "cannot inspect \(label) at '\(trimmed)': \(error.localizedDescription)"
    }
}

#if canImport(Darwin)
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

func runVzSpec(specJson: String, execCmd: String) -> Int32 {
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

    if let kernelErr = validateRegularNonSymlinkFile(spec.bootLoader.kernelPath, label: "kernel") {
        return failClosed(code: "invalid_kernel", message: kernelErr)
    }
    let rootfsPath = spec.bootLoader.rootfsPath ?? spec.bootLoader.initialRamdiskPath ?? ""
    if let rootfsErr = validateRegularNonSymlinkFile(rootfsPath, label: "rootfs") {
        return failClosed(code: "invalid_rootfs", message: rootfsErr)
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

        let kernelURL = URL(fileURLWithPath: spec.bootLoader.kernelPath)
        let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
        bootLoader.commandLine = spec.bootLoader.commandLine ?? "console=hvc0 init=/init"
        config.bootLoader = bootLoader

        let rootfsURL = URL(fileURLWithPath: rootfsPath)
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
        let connBox = SendableBox<VZVirtioSocketConnection?>(nil)
        let lastConnErrBox = SendableBox<String>("no vsock listener reached")
        let deadline = Date().addingTimeInterval(5.0)

        while Date() < deadline {
            let connSem = DispatchSemaphore(value: 0)
            vmQueue.async {
                guard let sockDev = vm.socketDevices.first as? VZVirtioSocketDevice else {
                    lastConnErrBox.value = "missing VZVirtioSocketDevice on running VM"
                    connSem.signal()
                    return
                }
                sockDev.connect(toPort: vsockPort) { (res: Result<VZVirtioSocketConnection, Error>) in
                    switch res {
                    case .success(let conn):
                        connBox.value = conn
                    case .failure(let err):
                        lastConnErrBox.value = err.localizedDescription
                    }
                    connSem.signal()
                }
            }
            _ = connSem.wait(timeout: .now() + .seconds(1))
            if connBox.value != nil {
                break
            }
            Thread.sleep(forTimeInterval: 0.05)
        }

        guard let connection = connBox.value else {
            return failClosed(
                code: "vsock_connect_failed",
                message: "guest agent vsock port \(vsockPort) unreachable: \(lastConnErrBox.value)"
            )
        }

        #if canImport(Darwin)
        let fd = connection.fileDescriptor
        let reqObj: [String: Any] = [
            "op": "exec",
            "executable": execCmd,
            "args": [String](),
            "working_dir": ".",
            "env": [[String]](),
            "timeout_ms": 15_000,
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
            FileHandle.standardOutput.write(outBytes)
        }
        if let errB64 = respObj["stderr_b64"] as? String, let errBytes = Data(base64Encoded: errB64) {
            FileHandle.standardError.write(errBytes)
        }
        let exitCode = (respObj["exit_code"] as? Int) ?? 1
        return Int32(clamping: exitCode)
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
    let args = CommandLine.arguments
    var checkMode = false
    var specJson: String? = nil
    var execCmd: String? = nil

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
        case "--help", "-h":
            writeStdout("Usage: wardline-vz-runner [--check | --vz-spec-json <json> --exec <cmd>]\n")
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
    return runVzSpec(specJson: spec, execCmd: cmd)
}

exit(runMain())
