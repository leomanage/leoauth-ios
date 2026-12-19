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
    id: UUID,
    context: LAContext
) throws {

    // Define the Keychain query.
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.leomanage.leoauth.credentials",
        kSecAttrAccount as String: id.uuidString,
        kSecUseAuthenticationContext as String: context
    ]

    // Delete the saved credential.
    let status = SecItemDelete(query as CFDictionary)

    // A missing item is already in the requested deleted state.
    guard status == errSecSuccess || status == errSecItemNotFound else {
        throw SecretError.keychain_error(status)
    }
}
