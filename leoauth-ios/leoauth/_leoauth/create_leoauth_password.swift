//
//  create_leoauth_password.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation
import CryptoKit
import CoreFoundation

/// Extract the LeoAuth credential components.
///
/// - Parameter secret: The provided LeoAuth secret.
/// - Returns: The decoded and parsed information from the secret.
func parse_secret_func(secret: String) throws -> (
    Data, Data, String, String, Int, Int64, Int64
) {

    // Validate the secret.
    _ = try _validate_leoauth_secret_func(secret: secret)

    // Split the LeoAuth secret into its components.
    let secret_parts = secret
        .dropFirst()
        .dropLast()
        .components(separatedBy: ":")

    // Extract the components.
    let secret_key = secret_parts[0]
    let rak = secret_parts[1]
    let password_type = secret_parts[2]
    let interval = secret_parts[3]
    let epoch = secret_parts[4]

    // Check if the password type follows the required format.
    guard let password_type_match = _fullmatch_func(
        pattern: "([LIUS]{1,4})([3-9]|[12][0-9]|30)",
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

    // Extract the requested password length.
    let password_length = Int(
        password_type[
            Range(
                password_type_match.range(at: 2),
                in: password_type
            )!
        ]
    )!

    // Decode the Base32 secret key.
    guard let decoded_secret_key = _base32_decode_func(
        secret: secret_key
    ) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Secret key is an invalid Base32 encoding"
        )
    }

    // Decode the Base32 RAK.
    guard let decoded_rak = _base32_decode_func(
        secret: rak
    ) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "RAK is an invalid Base32 encoding"
        )
    }

    // Convert the interval into an integer.
    let interval_value = Int64(interval)!

    // Convert the epoch into an integer.
    let epoch_value = Int64(epoch)!

    // Return the decoded components and password policy.
    return (
        decoded_secret_key,
        decoded_rak,
        password_type,
        password_characters,
        password_length,
        interval_value,
        epoch_value
    )
}

/// This function is meant to generate the password using a LeoAuth secret.
///
/// - Parameters:
///   - secret: The LeoAuth secret.
///   - timestamp: An optional Unix timestamp used to generate the password.
/// - Returns: The generated LeoAuth password.
func create_leoauth_password_func(
    secret: String,
    timestamp: Any? = nil
) throws -> String {

    // Validate and extract the LeoAuth credential components.
    let (
        decoded_secret,
        decoded_rak,
        password_type,
        password_characters,
        password_length,
        interval,
        epoch
    ) = try parse_secret_func(secret: secret)

    // Define the timestamp.
    let timestamp_value: Double

    // Check if a timestamp was provided.
    if let provided_timestamp = timestamp {

        // Check if the timestamp is valid.
        guard let numeric_timestamp = provided_timestamp as? NSNumber,
              CFGetTypeID(numeric_timestamp) != CFBooleanGetTypeID(),
              !(numeric_timestamp is NSDecimalNumber) else {

            // Raise an error.
            throw SecretValidationError.type_error(
                "Timestamp must be an integer or float"
            )
        }

        // Convert the timestamp into a numeric value.
        timestamp_value = numeric_timestamp.doubleValue

    } else {

        // Set the current timestamp.
        timestamp_value = Date().timeIntervalSince1970
    }

    // Check if the timestamp is within the valid range.
    if (!(timestamp_value >= 0 &&
          timestamp_value < 253402300800)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid timestamp"
        )
    }

    // Check if the timestamp is before the credential epoch.
    if (timestamp_value < Double(epoch)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Timestamp cannot be before the credential epoch"
        )
    }

    // Calculate the current time window using the interval and epoch.
    let current_time = (
        Int64(timestamp_value) - epoch
    ) / interval

    // Convert the time window into bytes.
    let time_bytes = _integer_to_bytes_func(
        value: UInt64(current_time)
    )

    // Convert the interval into bytes.
    let interval_bytes = _integer_to_bytes_func(
        value: UInt64(interval)
    )

    // Convert the epoch into bytes.
    let epoch_bytes = _integer_to_bytes_func(
        value: UInt64(epoch)
    )

    // Generate the rotating authentication key.
    let randomized_rak = _hmac_sha256_func(
        key: decoded_rak,
        data: Data("LeoAuth-v1-RAK:".utf8)
            + time_bytes
            + interval_bytes
            + epoch_bytes
    )

    // Derive the password generation key.
    let password_key = _hmac_sha256_func(
        key: decoded_secret,
        data: Data("LeoAuth-v1-Password:".utf8)
            + randomized_rak
            + Data(password_type.utf8)
    )

    // Define the password criteria.
    let password_criteria: [Character: String] = [
        "L": "abcdefghijklmnopqrstuvwxyz",
        "U": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "I": "0123456789",
        "S": "!@#$%^&*()-_=+.,?"
    ]

    // Check if the password can satisfy all requirements.
    if (password_length < password_characters.count) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Password length cannot satisfy all character requirements"
        )
    }

    // Build the allowed character set.
    let charset = Array(
        password_characters.map {
            password_criteria[$0]!
        }.joined()
    )

    // Set the initial counter.
    var counter: UInt64 = 0

    // Initialize the cryptographic block.
    var generated_block: [UInt8] = []
    var block_index = 0

    // Initialize the deterministic byte generator.
    func generate_bytes_func() -> UInt8 {

        // Check if a new cryptographic block is required.
        if (block_index >= generated_block.count) {

            // Generate a new cryptographic block.
            generated_block = Array(
                _hmac_sha256_func(
                    key: password_key,
                    data: Data("LeoAuth-v1-Stream:".utf8)
                        + _integer_to_bytes_func(value: counter)
                )
            )

            // Reset the block index.
            block_index = 0

            // Increase the counter.
            counter += 1
        }

        // Grab the next cryptographic byte.
        let generated_byte = generated_block[block_index]

        // Increase the block index.
        block_index += 1

        // Return the generated byte.
        return generated_byte
    }

    // Calculate the rejection sampling limit.
    let sampling_limit = 256 - (256 % charset.count)

    // Generate a password matching the requested criteria.
    while (true) {

        // Initialize the password character list.
        var generated_characters: [Character] = []

        // Generate the requested number of characters.
        while (generated_characters.count < password_length) {

            // Grab the next cryptographic byte.
            let generated_byte = Int(generate_bytes_func())

            // Reject bytes that would introduce modulo bias.
            if (generated_byte >= sampling_limit) {

                // Continue.
                continue
            }

            // Add the generated character.
            generated_characters.append(
                charset[generated_byte % charset.count]
            )
        }

        // Join the generated characters.
        let generated_password = String(generated_characters)

        // Check if the password meets all requested character requirements.
        if (password_characters.allSatisfy { criteria in

            generated_password.contains { character in

                password_criteria[criteria]!.contains(character)
            }
        }) {

            // Return the generated password.
            return generated_password
        }
    }
}

// This function converts an integer into 8 big-endian bytes.
private func _integer_to_bytes_func(value: UInt64) -> Data {

    // Convert the integer into big-endian format.
    var big_endian_value = value.bigEndian

    // Return the converted bytes.
    return withUnsafeBytes(of: &big_endian_value) {
        Data($0)
    }
}

// This function generates an HMAC-SHA256 digest.
private func _hmac_sha256_func(
    key: Data,
    data: Data
) -> Data {

    // Create the symmetric key.
    let symmetric_key = SymmetricKey(data: key)

    // Generate the HMAC-SHA256 digest.
    let digest = HMAC<SHA256>.authenticationCode(
        for: data,
        using: symmetric_key
    )

    // Return the generated digest.
    return Data(digest)
}
