//
//  save_secret.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation
import Security
import LocalAuthentication

// Define the credential structure.
struct SavedSecret: Codable, Identifiable {
    let id: UUID
    let title: String
    var issuer: String? = nil
    let secret: String
    var type: String? = nil
    var algorithm: String? = nil
    var digits: Int? = nil
    var period: Int? = nil
}

enum SecretError: LocalizedError {

    case keychain_error(OSStatus)
    case invalid_data
    case access_control_error

    var errorDescription: String? {

        switch self {

        case .keychain_error(let status):
            return "Keychain error: \(status)"

        case .invalid_data:
            return "Invalid credential data."

        case .access_control_error:
            return "Unable to configure secure storage."
        }
    }
}

// Define the Keychain service name.
private let service_name = "com.leomanage.leoauth.credentials"

// Save a new credential in the Keychain.
func save_secret(
    title: String,
    secret: String,
    issuer: String = "",
    id: UUID,
    type: String? = nil,
    algorithm: String? = nil,
    digits: Int? = nil,
    period: Int? = nil
) throws {

    // Validate and resolve the credential type.
    let actual_type = try check_secret_type_func(secret: secret)
    if let type, type != actual_type {
        throw SecretValidationError.value_error("Credential type does not match secret")
    }
    
    // Create the credential.
    let credential = SavedSecret(
        id: id,
        title: title,
        issuer: issuer,
        secret: secret,
        type: actual_type,
        algorithm: actual_type == "totp" ? (algorithm ?? "SHA1") : nil,
        digits: actual_type == "totp" ? (digits ?? 6) : nil,
        period: actual_type == "totp" ? (period ?? 30) : nil
    )

    // Encode the credential.
    let encoded_data = try JSONEncoder().encode(credential)

    // Require device authentication to retrieve the credential.
    guard let access_control = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        .userPresence,
        nil
    ) else {
        throw SecretError.access_control_error
    }

    // Define the Keychain entry.
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service_name,
        kSecAttrAccount as String: credential.id.uuidString,
        kSecAttrAccessControl as String: access_control,
        kSecValueData as String: encoded_data
    ]

    // Save the credential.
    let status = SecItemAdd(query as CFDictionary, nil)

    guard status == errSecSuccess else {
        throw SecretError.keychain_error(status)
    }
}

// Retrieve all saved credentials.
func get_secrets(
    context: LAContext = LAContext()
) throws -> [SavedSecret] {

    // Retrieve the identifiers of all saved credentials.
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service_name,
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnAttributes as String: true,
        kSecUseAuthenticationContext as String: context
    ]

    var result: CFTypeRef?

    let status = SecItemCopyMatching(
        query as CFDictionary,
        &result
    )

    // Return an empty list if no credentials exist.
    if status == errSecItemNotFound {
        return []
    }

    guard status == errSecSuccess else {
        throw SecretError.keychain_error(status)
    }

    guard let entries = result as? [[String: Any]] else {
        throw SecretError.invalid_data
    }

    var credentials: [SavedSecret] = []

    // Retrieve and decode each credential.
    for entry in entries {

        guard let account = entry[kSecAttrAccount as String] as? String else {
            throw SecretError.invalid_data
        }

        let credential_query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service_name,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context
        ]

        var credential_result: CFTypeRef?

        let credential_status = SecItemCopyMatching(
            credential_query as CFDictionary,
            &credential_result
        )

        guard credential_status == errSecSuccess else {
            throw SecretError.keychain_error(credential_status)
        }

        guard let data = credential_result as? Data else {
            throw SecretError.invalid_data
        }

        let credential = try JSONDecoder().decode(
            SavedSecret.self,
            from: data
        )

        credentials.append(credential)
    }

    return credentials
}
