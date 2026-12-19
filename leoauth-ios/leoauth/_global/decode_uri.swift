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
func decode_uri_func(uri: Any) throws -> [String: Any] {

    // Validate the URI type and length.
    guard let uri = uri as? String,
          (20...4096).contains(uri.unicodeScalars.count) else {
        throw SecretValidationError.value_error("Invalid URI length or type")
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

    // Python rejects any URI containing a fragment marker, including an empty fragment.
    if (uri.utf8.contains(35)) {
        throw SecretValidationError.value_error("URI fragmented")
    }

    // urlsplit removes tabs and line breaks before separating the path and query.
    let split_uri = String(uri.filter { $0 != "\t" && $0 != "\r" && $0 != "\n" })
    let remainder = String(decoding: split_uri.utf8.dropFirst(prefix.utf8.count), as: UTF8.self)
    let uri_parts = remainder.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)

    // Extract the label.
    let label = try _decode_uri_component_func(
        value: String(uri_parts[0])
    )

    // Extract the parameters.
    var parameters: [String: String] = [:]

    if (uri_parts.count == 2) {

        let fields = uri_parts[1].split(separator: "&", omittingEmptySubsequences: true)

        // Validate the number of parameters.
        if (fields.count > 20) {
            throw SecretValidationError.value_error(
                "Too many URI parameters"
            )
        }

        for field in fields {

            // Split the parameter into its key and value.
            let parts = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)

            if (parts.count != 2) {
                throw SecretValidationError.value_error(
                    "Invalid URI parameter"
                )
            }

            // Decode the parameter.
            let key = try _decode_uri_component_func(
                value: String(parts[0]),
                query: true
            )

            let value = try _decode_uri_component_func(
                value: String(parts[1]),
                query: true
            )

            // Check for duplicate parameters.
            if (parameters[key] != nil) {
                throw SecretValidationError.value_error(
                    "Duplicate URI parameters"
                )
            }

            parameters[key] = value
        }
    }

    // Extract the name and optional label issuer.
    let name: String
    let label_issuer: String?
    if let colon_index = label.firstIndex(of: ":") {
        let extracted_issuer = String(label[..<colon_index])
        guard !extracted_issuer.isEmpty else {
            throw SecretValidationError.value_error("Invalid label issuer")
        }

        label_issuer = extracted_issuer
        let raw_name = String(label[label.index(after: colon_index)...])
        name = String(raw_name.drop(while: { $0 == " " }))
    } else {
        label_issuer = nil
        name = label
    }

    // Validate the name.
    if (!(1...256).contains(name.unicodeScalars.count) || name.contains(":")) {
        throw SecretValidationError.value_error(
            "Account name must be a string of 1–256 characters and not contain a colon"
        )
    }

    // Resolve the issuer and reject conflicting or invalid values.
    let param_issuer = parameters["issuer"]
    if let param_issuer, !param_issuer.isEmpty,
       let label_issuer, param_issuer != label_issuer {
        throw SecretValidationError.value_error(
            "Issuer mismatch between label and query parameter"
        )
    }

    let issuer: String? = (param_issuer?.isEmpty == false ? param_issuer : nil) ?? label_issuer
    if let issuer,
       (issuer.unicodeScalars.count > 256 || issuer.contains(":")) {
        throw SecretValidationError.value_error(
            "Issuer must be a string of up to 256 characters and cannot contain a colon"
        )
    }

    // Extract the secret.
    let secret = parameters["secret"] ?? ""

    // Check the secret type.
    let secret_type = try check_secret_type_func(secret: secret)

    // Check if there was a type mismatch.
    if (secret_type != uri_type) {
        throw SecretValidationError.value_error(
            "URI-secret type mismatch"
        )
    }

    // Construct the decoded parameters.
    var decoded_parameters: [String: Any] = [
        "Type": secret_type,
        "Name": name,
        "Secret": secret
    ]

    if let issuer {
        decoded_parameters["Issuer"] = issuer
    }

    if (secret_type == "totp") {
        let algorithm = parameters["algorithm"] ?? "SHA1"
        if (!["SHA1", "SHA256", "SHA512"].contains(algorithm)) {
            throw SecretValidationError.value_error(
                "Unsupported algorithm. SHA1, SHA256, and SHA512 are supported"
            )
        }

        let digits = parameters["digits"] ?? "6"
        if (digits != "6" && digits != "8") {
            throw SecretValidationError.value_error(
                "Unsupported password length. 6 and 8 are supported"
            )
        }

        let period = parameters["period"] ?? "30"
        if (period != "15" && period != "30" && period != "60") {
            throw SecretValidationError.value_error(
                "Unsupported period. 15, 30 and 60 seconds are supported"
            )
        }

        decoded_parameters["Algorithm"] = algorithm
        decoded_parameters["Digits"] = digits == "8" ? 8 : 6
        decoded_parameters["Period"] = period == "15" ? 15 : period == "60" ? 60 : 30
    }

    return decoded_parameters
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

    // Decode percent escapes as bytes, preserving malformed escapes like urllib.unquote.
    let input = Array(value.utf8)
    var decoded_bytes: [UInt8] = []
    var index = 0

    while index < input.count {
        if (query && input[index] == 43) {
            decoded_bytes.append(32)
            index += 1
        } else if (input[index] == 37 && index + 2 < input.count),
                  let high = _uri_hex_value_func(input[index + 1]),
                  let low = _uri_hex_value_func(input[index + 2]) {
            decoded_bytes.append(high * 16 + low)
            index += 3
        } else {
            decoded_bytes.append(input[index])
            index += 1
        }
    }

    guard let decoded_value = String(bytes: decoded_bytes, encoding: .utf8) else {
        throw SecretValidationError.value_error("Invalid URI encoding")
    }

    // Return the decoded value.
    return decoded_value
}

private func _uri_hex_value_func(_ byte: UInt8) -> UInt8? {
    switch byte {
    case 48...57:
        return byte - 48
    case 65...70:
        return byte - 55
    case 97...102:
        return byte - 87
    default:
        return nil
    }
}
