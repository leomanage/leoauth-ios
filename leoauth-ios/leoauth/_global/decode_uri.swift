//
//  decode_uri.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation

/// This function is meant to check if the URI is supported and return the parameters.
///
/// - Parameter uri: The raw URI from a scan.
/// - Returns: The decoded URI parameters.
func decode_uri_func(uri: Any) throws -> [String: String] {

    // Validate the URI type and length.
    guard let uri = uri as? String,
          (20...4096).contains(uri.unicodeScalars.count) else {
        throw SecretValidationError.value_error("Invalid URI length")
    }

    // Check for illegal control characters.
    if (uri.utf8.contains(where: { $0 < 32 || $0 == 127 })) {
        throw SecretValidationError.value_error("Invalid URI encoding")
    }

    // Check the URI type.
    let uri_type: String
    let prefix: String

    if (uri.utf8.starts(with: "leoauth://leoauth/".utf8)) {
        uri_type = "leoauth"
        prefix = "leoauth://leoauth/"
    } else if (uri.utf8.starts(with: "otpauth://totp/".utf8)) {
        uri_type = "totp"
        prefix = "otpauth://totp/"
    } else {
        throw SecretValidationError.value_error("Invalid URI type")
    }

    // Check if a fragment was provided.
    let fragment_parts = uri.utf8.dropFirst(prefix.utf8.count)
        .split(separator: 35, maxSplits: 1, omittingEmptySubsequences: false)

    if (fragment_parts.count == 2 && !fragment_parts[1].isEmpty) {
        throw SecretValidationError.value_error("URI fragmented")
    }

    // Decode the URI.
    let uri_parts = fragment_parts[0]
        .split(separator: 63, maxSplits: 1, omittingEmptySubsequences: false)

    // Extract the label.
    let label = try _decode_uri_component_func(
        value: String(decoding: uri_parts[0], as: UTF8.self)
    )

    // Extract the parameters.
    var parameters: [Data: String] = [:]

    if (uri_parts.count == 2 && !uri_parts[1].isEmpty) {

        let fields = uri_parts[1]
            .split(separator: 38, omittingEmptySubsequences: false)

        // Validate the number of parameters.
        if (fields.count > 20) {
            throw SecretValidationError.value_error(
                "Too many URI parameters"
            )
        }

        for field in fields {

            // Split the parameter into its key and value.
            let parts = field.split(
                separator: 61,
                maxSplits: 1,
                omittingEmptySubsequences: false
            )

            if (parts.count != 2) {
                throw SecretValidationError.value_error(
                    "Invalid URI parameter"
                )
            }

            // Decode the parameter.
            let key = try _decode_uri_component_func(
                value: String(decoding: parts[0], as: UTF8.self),
                query: true
            )

            let value = try _decode_uri_component_func(
                value: String(decoding: parts[1], as: UTF8.self),
                query: true
            )

            // Check for duplicate parameters.
            let key_data = Data(key.utf8)

            if (parameters[key_data] != nil) {
                throw SecretValidationError.value_error(
                    "Duplicate URI parameter"
                )
            }

            parameters[key_data] = value
        }
    }

    // Extract the secret and issuer.
    let secret = parameters[Data("secret".utf8)] ?? ""
    var issuer = parameters[Data("issuer".utf8)] ?? ""

    // Extract the name and issuer from the label.
    let label_parts = label.utf8.split(
        separator: 58,
        maxSplits: 1,
        omittingEmptySubsequences: false
    )

    let name: String

    if (label_parts.count == 2) {

        let label_issuer = String(decoding: label_parts[0], as: UTF8.self)
        name = String(decoding: label_parts[1], as: UTF8.self)

        // Check if the issuers match.
        if (!issuer.isEmpty && !issuer.utf8.elementsEqual(label_issuer.utf8)) {
            throw SecretValidationError.value_error(
                "Issuer mismatch between the label and URI parameters"
            )
        }

        issuer = label_issuer

    } else {
        name = label
    }

    // Validate the parameter lengths.
    if (!(1...256).contains(name.unicodeScalars.count)) {
        throw SecretValidationError.value_error("Invalid name length")
    }

    if (!(1...2048).contains(secret.unicodeScalars.count)) {
        throw SecretValidationError.value_error("Invalid secret length")
    }

    if (issuer.unicodeScalars.count > 256) {
        throw SecretValidationError.value_error("Invalid issuer length")
    }

    // Check the secret type.
    let secret_type = try check_secret_type_func(secret: secret)

    // Check if there was a type miss-match.
    if (secret_type != uri_type) {
        throw SecretValidationError.value_error(
            "URI-secret type miss-match"
        )
    }

    // Return the decoded parameters.
    return [
        "Type": secret_type,
        "Name": name,
        "Secret": secret,
        "Issuer": issuer
    ]
}


/// This function is meant to decode a URI component.
///
/// - Parameter value: The encoded URI component.
/// - Parameter query: Whether the component is a query parameter.
/// - Returns: The decoded URI component.
private func _decode_uri_component_func(
    value: String,
    query: Bool = false
) throws -> String {

    // Convert plus signs to spaces for query parameters.
    let encoded_value = query ? String(
        decoding: value.utf8.map { $0 == 43 ? 32 : $0 },
        as: UTF8.self
    ) : value

    // Decode the percent-encoded value.
    guard let decoded_value = encoded_value.removingPercentEncoding else {
        throw SecretValidationError.value_error("Invalid URI encoding")
    }

    // Return the decoded value.
    return decoded_value
}
