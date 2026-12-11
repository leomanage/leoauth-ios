//
//  grab_secrets.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation
import LocalAuthentication

/// This function is meant to retrieve all saved secrets.
///
/// - Returns: A dictionary containing credential titles and secrets.
func grab_secrets_func(
    context: LAContext = LAContext()
) throws -> [String: (secret: String, issuer: String)] {

    let credentials = try get_secrets(context: context)

    var secrets: [String: (secret: String, issuer: String)] = [:]

    for credential in credentials {

        // Check for duplicate credentials.
        if (secrets[credential.title] != nil) {

            throw SecretValidationError.value_error(
                "Duplicate credential title"
            )
        }

        // Store the credential information.
        secrets[credential.title] = (
            secret: credential.secret,
            issuer: credential.issuer ?? ""
        )
    }

    return secrets
}
