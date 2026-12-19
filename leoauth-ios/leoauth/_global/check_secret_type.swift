//
//  check_secret_type.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation
import CryptoKit

// Define the supported error types.
enum SecretValidationError: LocalizedError {

    case type_error(String)
    case value_error(String)

    var errorDescription: String? {

        switch self {

        case .type_error(let message):
            return message

        case .value_error(let message):
            return message
        }
    }
}

/// This function is meant to check the type of secret that was provided.
///
/// - Parameter secret: The LeoAuth or standard TOTP secret.
/// - Returns: The type of secret. This can be leoauth or totp.
func check_secret_type_func(secret: Any) throws -> String {

    // Check if the provided secret is a string.
    guard let secret = secret as? String else {

        // Raise an error.
        throw SecretValidationError.type_error(
            "Secret must be a string"
        )
    }

    // Check if the secret is too long.
    if (secret.unicodeScalars.count > 296) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret is longer than 296 characters"
        )
    }

    // Check if the secret is LeoAuth type.
    if (secret.utf8.contains(58)) {

        // Validate the LeoAuth secret.
        _ = try _validate_leoauth_secret_func(secret: secret)

        // Return LeoAuth type.
        return "leoauth"
    }

    // Validate the TOTP secret.
    _ = try _validate_totp_secret_func(secret: secret)

    // Return TOTP type.
    return "totp"
}

/// This function is meant to validate a LeoAuth secret.
///
/// - Parameter secret: The provided secret.
/// - Returns: True if the secret is validated.
func _validate_leoauth_secret_func(
    secret: String
) throws -> Bool {

    // Set the supported versions and algorithms.
    let supported_secret_versions = [1]
    let supported_algorithm_types = [1, 2, 3]

    // Check if no secret was provided.
    if (secret.isEmpty) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret cannot be empty and must be a string"
        )
    }

    // Check if the secret follows the LeoAuth format.
    if (secret.utf8.first != 58 || secret.utf8.last != 58) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret is not a compatible LeoAuth type"
        )
    }

    // Split the LeoAuth secret into its components.
    let secret_parts = secret.utf8
        .split(separator: 58, omittingEmptySubsequences: false)
        .dropFirst()
        .dropLast()
        .map { String(decoding: $0, as: UTF8.self) }

    // Check if all required components are provided.
    if (secret_parts.count != 8) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid LeoAuth secret structure"
        )
    }

    // Extract the components.
    let version = secret_parts[0]
    let algorithm = secret_parts[1]
    let secret_key = secret_parts[2]
    let rak = secret_parts[3]
    let password_type = secret_parts[4]
    let interval = secret_parts[5]
    let epoch = secret_parts[6]
    let checksum = secret_parts[7]

    // Check if the checksum follows the required format.
    if (_fullmatch_func(
        pattern: "[a-f0-9]{8}",
        value: checksum
    ) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid checksum format"
        )
    }

    // Grab the part that the checksum needs to check.
    let secret_to_check = ":" +
        secret_parts.dropLast().joined(separator: ":") + ":"

    // Generate the checksum.
    let created_checksum = String(
        SHA256.hash(data: Data(secret_to_check.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
            .prefix(8)
    )

    // Check if the checksums do not match.
    if (!_compare_digest_func(checksum, created_checksum)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Checksum failed"
        )
    }

    // Check if the version follows the required format.
    if (_fullmatch_func(pattern: "[0-9]+", value: version) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid LeoAuth version"
        )
    }

    // Convert the version into an integer and validate its range.
    guard let version_value = Int(version), (1..<100).contains(version_value) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Version is not legal. Must be from 1-99"
        )
    }

    // Check if the version is supported.
    if (!supported_secret_versions.contains(version_value)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Version is not supported"
        )
    }

    // Check if the algorithm follows the required format.
    if (_fullmatch_func(pattern: "[0-9]+", value: algorithm) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid LeoAuth algorithm"
        )
    }

    // Convert the algorithm into an integer and validate its range.
    guard let algorithm_value = Int(algorithm), (1..<100).contains(algorithm_value) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Algorithm is not legal. Must be from 1-99"
        )
    }

    // Check if the algorithm is supported.
    if (!supported_algorithm_types.contains(algorithm_value)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Algorithm is not supported"
        )
    }

    // Check if the secret key is valid Base32.
    if (_fullmatch_func(
        pattern: "[A-Z2-7]{32,128}",
        value: secret_key
    ) == nil || secret_key.utf8.count % 8 != 0) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret key must contain 32-128 Base32 characters and be divisible by 8"
        )
    }

    // Check if the RAK is valid Base32.
    if (_fullmatch_func(
        pattern: "[A-Z2-7]{32,128}",
        value: rak
    ) == nil || rak.utf8.count % 8 != 0) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "RAK must contain 32-128 Base32 characters and be divisible by 8"
        )
    }

    // Check if the secret key and RAK are identical.
    if (_compare_digest_func(secret_key, rak)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret key and RAK must be different"
        )
    }

    // Attempt to decode the secret key.
    if (_base32_decode_func(secret: secret_key) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret key is an invalid Base32 encoding"
        )
    }

    // Attempt to decode the RAK.
    if (_base32_decode_func(secret: rak) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "RAK is an invalid Base32 encoding"
        )
    }

    // Check if the password type follows the required format.
    guard let password_type_match = _fullmatch_func(
        pattern: "([LUIS]{1,4})([3-9]|[12][0-9]|30)",
        value: password_type
    ) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid password type"
        )
    }

    // Extract the password character requirements.
    let password_characters = String(
        password_type[
            Range(
                password_type_match.range(at: 1),
                in: password_type
            )!
        ]
    )

    // Check if duplicate character requirements were provided.
    if (Set(password_characters).count != password_characters.count) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Duplicate password character requirements"
        )
    }

    // Extract the requested password length.
    let password_length = Int(
        password_type[
            Range(
                password_type_match.range(at: 2),
                in: password_type
            )!
        ]
    )!

    // Check if the password length is illegal.
    if (password_length < 4 || password_length > 30) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Password length must be between 4 - 30 characters"
        )
    }

    // Check if the interval follows the required format.
    if (_fullmatch_func(
        pattern: "[1-9][0-9]{1,7}",
        value: interval
    ) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid interval format"
        )
    }

    // Convert the interval into an integer.
    let interval_value = Int(interval)!

    // Check if the requested interval is valid.
    if (interval_value < 10 || interval_value > 31536000) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Interval must be between 10 and 31536000 seconds"
        )
    }

    // Check if the epoch follows the required format.
    if (_fullmatch_func(
        pattern: "0|[1-9][0-9]{0,11}",
        value: epoch
    ) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid epoch format"
        )
    }

    // Convert the epoch into an integer.
    let epoch_value = Int64(epoch)!

    // Get the current Unix timestamp.
    let current_time = Int64(Date().timeIntervalSince1970)

    // Check if the requested epoch is valid.
    if (epoch_value < 0 ||
        epoch_value >= 253402300800 ||
        epoch_value > current_time) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Epoch must be a valid Unix timestamp and cannot be in the future"
        )
    }

    // Return True if all validation checks passed.
    return true
}

/// This function is meant to validate a standard TOTP secret.
///
/// - Parameter secret: The provided secret.
/// - Returns: True if the secret is validated.
func _validate_totp_secret_func(
    secret: String
) throws -> Bool {

    // Check if the secret is empty.
    if (secret.isEmpty) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "TOTP secret cannot be empty and should be a string"
        )
    }

    // Check if the secret is too long.
    if (secret.unicodeScalars.count > 296) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret cannot exceed 296 characters"
        )
    }

    // Check if the secret follows the required Base32 format.
    if (_fullmatch_func(
        pattern: "[A-Z2-7]+",
        value: secret
    ) == nil) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid TOTP Base32 format"
        )
    }

    // Check if the Base32 length is valid.
    if (![0, 2, 4, 5, 7].contains(secret.utf8.count % 8)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid TOTP Base32 length"
        )
    }

    // Calculate the required Base32 padding.
    let padded_secret = secret + String(
        repeating: "=",
        count: (8 - secret.utf8.count % 8) % 8
    )

    // Attempt to decode the secret.
    guard let decoded_secret = _base32_decode_func(
        secret: padded_secret
    ) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid TOTP Base32 encoding"
        )
    }

    // Check if the secret uses canonical Base32 encoding.
    if (_base32_encode_func(data: decoded_secret) != secret) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Non-canonical TOTP Base32 encoding"
        )
    }

    // Check if the secret contains at least 128 bits.
    if (decoded_secret.count < 16) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "TOTP secret must contain at least 128 bits"
        )
    }

    // Return True if all validation checks passed.
    return true
}

// MARK: - Helper Functions

/// This function replicates Python's re.fullmatch().
func _fullmatch_func(
    pattern: String,
    value: String
) -> NSTextCheckingResult? {

    // Create the regular expression.
    guard let expression = try? NSRegularExpression(
        pattern: "\\A(?:\(pattern))\\z"
    ) else {
        return nil
    }

    // Return the matching result.
    return expression.firstMatch(
        in: value,
        range: NSRange(value.startIndex..., in: value)
    )
}

/// This function compares two strings without an early
/// exit when individual bytes do not match.
private func _compare_digest_func(
    _ first: String,
    _ second: String
) -> Bool {

    // Convert the strings into bytes.
    let first_bytes = Array(first.utf8)
    let second_bytes = Array(second.utf8)

    // Check if the lengths do not match.
    if (first_bytes.count != second_bytes.count) {
        return false
    }

    var difference: UInt8 = 0

    // Compare all bytes.
    for (first_byte, second_byte) in zip(
        first_bytes,
        second_bytes
    ) {

        difference |= first_byte ^ second_byte
    }

    // Return the comparison result.
    return difference == 0
}

/// This function decodes a standard Base32 secret.
func _base32_decode_func(secret: String) -> Data? {

    // Convert the secret into bytes.
    let secret_bytes = Array(secret.utf8)

    // Check if the Base32 length is valid.
    if (secret_bytes.count % 8 != 0) {
        return nil
    }

    // Determine the padding length.
    let unpadded_count = secret_bytes.firstIndex(of: 61)
        ?? secret_bytes.count

    let padding_count = secret_bytes.count - unpadded_count

    // Define the valid Base32 padding requirements.
    let padding_requirements = [
        0: 0,
        2: 6,
        4: 4,
        5: 3,
        7: 1
    ]

    // Check if the padding length is valid.
    guard let required_padding =
        padding_requirements[unpadded_count % 8],
        required_padding == padding_count else {

        return nil
    }

    // Check if all padding characters are valid.
    if (!secret_bytes.dropFirst(unpadded_count)
        .allSatisfy({ $0 == 61 })) {

        return nil
    }

    // Define the decoding variables.
    var decoded_secret = Data()
    var buffer: UInt16 = 0
    var bit_count = 0

    // Decode the Base32 characters.
    for character in secret_bytes.prefix(unpadded_count) {

        let value: UInt16

        switch character {

        // Characters A-Z.
        case 65...90:
            value = UInt16(character - 65)

        // Characters 2-7.
        case 50...55:
            value = UInt16(character - 50 + 26)

        default:
            return nil
        }

        // Add the decoded value to the buffer.
        buffer = (buffer << 5) | value
        bit_count += 5

        // Extract a complete byte.
        if (bit_count >= 8) {

            bit_count -= 8

            decoded_secret.append(
                UInt8(buffer >> bit_count)
            )

            buffer &= (1 << bit_count) - 1
        }
    }

    // Return the decoded secret.
    return decoded_secret
}

/// This function encodes data into unpadded Base32.
private func _base32_encode_func(data: Data) -> String {

    // Define the Base32 alphabet.
    let alphabet = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8
    )

    // Define the encoding variables.
    var encoded_secret: [UInt8] = []
    var buffer: UInt16 = 0
    var bit_count = 0

    // Encode each byte.
    for byte in data {

        buffer = (buffer << 8) | UInt16(byte)
        bit_count += 8

        // Extract complete Base32 characters.
        while (bit_count >= 5) {

            bit_count -= 5

            let index = Int((buffer >> bit_count) & 31)

            encoded_secret.append(alphabet[index])
        }

        // Remove the processed bits.
        buffer &= (1 << bit_count) - 1
    }

    // Encode the remaining bits.
    if (bit_count > 0) {

        let index = Int(
            (buffer << (5 - bit_count)) & 31
        )

        encoded_secret.append(alphabet[index])
    }

    // Return the encoded secret without padding.
    return String(decoding: encoded_secret, as: UTF8.self)
}
