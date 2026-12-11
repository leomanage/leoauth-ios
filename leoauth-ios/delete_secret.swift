//
//  delete_secret.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation
import Security
import LocalAuthentication

/// This function is meant to delete a saved credential.
///
/// - Parameter title: The credential title.
/// - Parameter context: The authentication context.
func delete_secret_func(
    title: String,
    context: LAContext
) throws {

    // Validate the provided title.
    guard !title.isEmpty else {
        throw SecretValidationError.value_error("Invalid credential title")
    }

    // Define the Keychain query.
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.leomanage.leoauth.credentials",
        kSecAttrAccount as String: title,
        kSecUseAuthenticationContext as String: context
    ]

    // Delete the saved credential.
    let status = SecItemDelete(query as CFDictionary)

    // Check if the credential was deleted.
    guard status == errSecSuccess else {
        throw SecretError.keychain_error(status)
    }
}
