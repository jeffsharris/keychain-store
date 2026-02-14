import Foundation
import LocalAuthentication
import Security

enum HelperError: Error {
    case usage(String)
    case missingFlag(String)
    case invalidUtf8
    case keychain(OSStatus, String)
    case biometricUnavailable(String)
}

struct Args {
    let command: String
    let service: String
    let account: String?
    let accounts: [String]
    let label: String?
    let reason: String?
    let reuseSeconds: TimeInterval
}

func printErr(_ text: String) {
    FileHandle.standardError.write(Data((text + "\n").utf8))
}

func usage() -> String {
    return """
    Usage:
      keychain_store_helper set --service <service> --account <account> [--label <label>]
      keychain_store_helper get --service <service> --account <account> [--reason <reason>] [--reuse-seconds <seconds>]
      keychain_store_helper get-many --service <service> --accounts <account1,account2,...> [--reason <reason>] [--reuse-seconds <seconds>]
      keychain_store_helper delete --service <service> --account <account>

    Notes:
      - set reads the secret from stdin.
      - get writes the secret to stdout.
      - get-many writes a JSON object of account->secret to stdout.
      - get/get-many require biometric auth; keychain items are ThisDeviceOnly.
    """
}

func parseArgs() throws -> Args {
    let argv = Array(CommandLine.arguments.dropFirst())
    guard let command = argv.first else {
        throw HelperError.usage(usage())
    }

    var idx = 1
    var values: [String: String] = [:]
    while idx < argv.count {
        let key = argv[idx]
        guard key.hasPrefix("--") else {
            throw HelperError.usage("Unexpected argument: \(key)\n\n\(usage())")
        }
        guard idx + 1 < argv.count else {
            throw HelperError.usage("Missing value for \(key)\n\n\(usage())")
        }
        values[key] = argv[idx + 1]
        idx += 2
    }

    guard let service = values["--service"], !service.isEmpty else {
        throw HelperError.missingFlag("--service")
    }

    let account = values["--account"]
    let accountsRaw = values["--accounts"] ?? ""
    let accounts = accountsRaw
        .split(separator: ",")
        .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }

    let reuseSecondsRaw = values["--reuse-seconds"] ?? "60"
    guard let parsedReuse = Double(reuseSecondsRaw), parsedReuse >= 0 else {
        throw HelperError.usage("Invalid --reuse-seconds value: \(reuseSecondsRaw)")
    }
    let cappedReuse = min(parsedReuse, 300)

    switch command {
    case "set", "get", "delete":
        guard let acct = account, !acct.isEmpty else {
            throw HelperError.missingFlag("--account")
        }
        return Args(
            command: command,
            service: service,
            account: acct,
            accounts: [],
            label: values["--label"],
            reason: values["--reason"],
            reuseSeconds: cappedReuse
        )
    case "get-many":
        guard !accounts.isEmpty else {
            throw HelperError.missingFlag("--accounts")
        }
        return Args(
            command: command,
            service: service,
            account: nil,
            accounts: accounts,
            label: values["--label"],
            reason: values["--reason"],
            reuseSeconds: cappedReuse
        )
    default:
        throw HelperError.usage("Unknown command: \(command)\n\n\(usage())")
    }
}

func biometricContext(reuseSeconds: TimeInterval) throws -> LAContext {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = reuseSeconds
    var error: NSError?
    let ok = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    if !ok {
        let message = error?.localizedDescription ?? "Biometric authentication is unavailable."
        throw HelperError.biometricUnavailable(message)
    }
    return context
}

func requireBiometricAuthentication(reason: String, reuseSeconds: TimeInterval) throws {
    let context = try biometricContext(reuseSeconds: reuseSeconds)
    let semaphore = DispatchSemaphore(value: 0)
    var authSucceeded = false
    var authError: Error?

    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
        authSucceeded = success
        authError = error
        semaphore.signal()
    }
    semaphore.wait()

    if !authSucceeded {
        let message = authError?.localizedDescription ?? "Biometric authentication failed."
        throw HelperError.biometricUnavailable(message)
    }
}

func itemNotFoundStatus() -> Int32 { 3 }

func osStatusMessage(_ status: OSStatus) -> String {
    if let text = SecCopyErrorMessageString(status, nil) {
        return text as String
    }
    return "OSStatus \(status)"
}

func readSecretFromStdin() throws -> Data {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    if data.isEmpty {
        return Data()
    }
    guard String(data: data, encoding: .utf8) != nil else {
        throw HelperError.invalidUtf8
    }
    return data
}

func readSecretData(service: String, account: String, allowMissing: Bool) throws -> Data? {
    let query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: service,
        kSecAttrAccount: account,
        kSecReturnData: true,
        kSecMatchLimit: kSecMatchLimitOne,
    ]

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
        return allowMissing ? nil : nil
    }
    guard status == errSecSuccess else {
        throw HelperError.keychain(status, osStatusMessage(status))
    }

    guard let data = item as? Data else {
        throw HelperError.keychain(errSecDecode, "Keychain returned non-data payload.")
    }
    return data
}

func setSecret(_ args: Args) throws {
    guard let account = args.account else {
        throw HelperError.missingFlag("--account")
    }
    let secretData = try readSecretFromStdin()

    let baseQuery: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: args.service,
        kSecAttrAccount: account,
    ]
    SecItemDelete(baseQuery as CFDictionary)

    var addQuery = baseQuery
    addQuery[kSecValueData] = secretData
    addQuery[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    if let label = args.label, !label.isEmpty {
        addQuery[kSecAttrLabel] = label
    }

    let status = SecItemAdd(addQuery as CFDictionary, nil)
    guard status == errSecSuccess else {
        throw HelperError.keychain(status, osStatusMessage(status))
    }
}

func getSecret(_ args: Args) throws {
    guard let account = args.account else {
        throw HelperError.missingFlag("--account")
    }
    let reason = (args.reason?.isEmpty == false) ? args.reason! : "Authenticate to access secure keychain secrets"
    try requireBiometricAuthentication(reason: reason, reuseSeconds: args.reuseSeconds)

    guard let data = try readSecretData(service: args.service, account: account, allowMissing: false) else {
        exit(itemNotFoundStatus())
    }
    FileHandle.standardOutput.write(data)
}

func getManySecrets(_ args: Args) throws {
    let reason = (args.reason?.isEmpty == false) ? args.reason! : "Authenticate to access secure keychain secrets"
    try requireBiometricAuthentication(reason: reason, reuseSeconds: args.reuseSeconds)

    var result: [String: String] = [:]
    for account in args.accounts {
        guard let data = try readSecretData(service: args.service, account: account, allowMissing: true) else {
            continue
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw HelperError.invalidUtf8
        }
        result[account] = text
    }

    let payload = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
    FileHandle.standardOutput.write(payload)
}

func deleteSecret(_ args: Args) throws {
    guard let account = args.account else {
        throw HelperError.missingFlag("--account")
    }
    let query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: args.service,
        kSecAttrAccount: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status == errSecSuccess || status == errSecItemNotFound {
        return
    }
    throw HelperError.keychain(status, osStatusMessage(status))
}

do {
    let args = try parseArgs()
    switch args.command {
    case "set":
        try setSecret(args)
    case "get":
        try getSecret(args)
    case "get-many":
        try getManySecrets(args)
    case "delete":
        try deleteSecret(args)
    default:
        throw HelperError.usage("Unknown command: \(args.command)\n\n\(usage())")
    }
} catch let error as HelperError {
    switch error {
    case .usage(let text):
        printErr(text)
        exit(2)
    case .missingFlag(let flag):
        printErr("Missing required flag: \(flag)\n\n\(usage())")
        exit(2)
    case .invalidUtf8:
        printErr("Secret input must be valid UTF-8.")
        exit(2)
    case .biometricUnavailable(let message):
        printErr("Biometric policy unavailable: \(message)")
        exit(4)
    case .keychain(let status, let message):
        printErr("Keychain error (\(status)): \(message)")
        exit(5)
    }
} catch {
    printErr("Unexpected error: \(error)")
    exit(1)
}
