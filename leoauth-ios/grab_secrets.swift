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
/// Retrieve all saved credentials indexed by UUID.
func grab_secrets_func(
    context: LAContext = LAContext()
) throws -> [UUID: SavedSecret] {

    let credentials = try get_secrets(context: context)

    var secrets: [UUID: SavedSecret] = [:]

    for credential in credentials {

        // Store the credential information.
        secrets[credential.id] = credential
    }

    return secrets
}
