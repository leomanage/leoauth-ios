//
//  create_totp_password.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation
import CryptoKit
import CoreFoundation

/// Decode and validate the Base32 secret used for standard TOTP.
///
/// - Parameter secret: The Base32 secret used to generate the OTP.
/// - Returns: The raw bytes of the secret.
private func _decode_secret_func(
    secret: String
) throws -> Data {

    // Check if the secret is valid.
    _ = try _validate_totp_secret_func(secret: secret)

    // Normalize the secret.
    var unpadded_secret = secret

    while (unpadded_secret.hasSuffix("=")) {
        unpadded_secret.removeLast()
    }

    unpadded_secret = unpadded_secret.uppercased()

    // Calculate the required Base32 padding.
    let padded_secret = unpadded_secret + String(
        repeating: "=",
        count: (8 - unpadded_secret.utf8.count % 8) % 8
    )

    // Decode the Base32 secret.
    guard let decoded_secret = _base32_decode_func(
        secret: padded_secret
    ) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid TOTP Base32 encoding"
        )
    }

    // Return the decoded secret.
    return decoded_secret
}

/// This function generates a TOTP password compatible with Google Authenticator.
///
/// - Parameters:
///   - secret: The Base32 secret used to generate the OTP.
///   - algorithm: The HMAC algorithm. Supported values are SHA1, SHA256, and SHA512.
///   - digits: The password length. Supported values are 6 and 8.
///   - period: The time period in seconds. Supported values are 30 and 60.
///   - timestamp: An optional Unix timestamp.
/// - Returns: The generated TOTP password.
func create_totp_password_func(
    secret: String,
    algorithm: Any? = "SHA1",
    digits: Any? = 6,
    period: Any? = 30,
    timestamp: Any? = nil
) throws -> String {

    // Decode and validate the provided secret.
    let decoded_secret = try _decode_secret_func(
        secret: secret
    )

    // Apply defaults when optional values are explicitly nil.
    let algorithm_value: String
    if let provided_algorithm = algorithm {
        guard let provided_algorithm = provided_algorithm as? String else {

            // Raise an error.
            throw SecretValidationError.value_error(
                "Unsupported algorithm. SHA1, SHA256, and SHA512 are supported"
            )
        }
        algorithm_value = provided_algorithm
    } else {
        algorithm_value = "SHA1"
    }

    if (!["SHA1", "SHA256", "SHA512"].contains(algorithm_value)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Unsupported algorithm. SHA1, SHA256, and SHA512 are supported"
        )
    }

    let digits_value: Int
    if let provided_digits = digits {
        guard type(of: provided_digits) == Int.self,
              let provided_digits = provided_digits as? Int,
              [6, 8].contains(provided_digits) else {

            // Raise an error.
            throw SecretValidationError.value_error(
                "Unsupported password length. 6 and 8 are supported"
            )
        }
        digits_value = provided_digits
    } else {
        digits_value = 6
    }

    let period_value: Int
    if let provided_period = period {
        guard type(of: provided_period) == Int.self,
              let provided_period = provided_period as? Int,
              [15, 30, 60].contains(provided_period) else {

            // Raise an error.
            throw SecretValidationError.value_error(
                "Unsupported period. 15, 30 and 60 seconds are supported"
            )
        }
        period_value = provided_period
    } else {
        period_value = 30
    }

    // Define the timestamp.
    let timestamp_value: Double

    // Check if a timestamp was provided.
    if let provided_timestamp = timestamp {

        // Check if the timestamp is of a valid type.
        guard let numeric_timestamp = provided_timestamp as? NSNumber,
              CFGetTypeID(numeric_timestamp) != CFBooleanGetTypeID(),
              !(numeric_timestamp is NSDecimalNumber) else {

            // Raise an error.
                        throw SecretValidationError.value_error(
                "Timestamp must be an integer or float"
            )
        }

        // Convert the timestamp into a numeric value.
        timestamp_value = numeric_timestamp.doubleValue

    } else {

        // Set the current timestamp.
        timestamp_value = Date().timeIntervalSince1970
    }

    // Check if the timestamp is valid.
    if (!(timestamp_value >= 0 &&
          timestamp_value < 253402300800)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid timestamp"
        )
    }

    // Calculate the requested time window.
    let current_time = Int64(timestamp_value) / Int64(period_value)

    // Check if the calculated time window is valid.
    if (current_time < 0) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid time window"
        )
    }

    // Convert the time window into bytes.
    var big_endian_time = UInt64(current_time).bigEndian

    let time_bytes = withUnsafeBytes(of: &big_endian_time) {
        Data($0)
    }

    // Generate the digest using the requested algorithm.
    let symmetric_key = SymmetricKey(data: decoded_secret)
    let digest: [UInt8]
    switch algorithm_value {
    case "SHA1":
        digest = Array(
            HMAC<Insecure.SHA1>.authenticationCode(
                for: time_bytes,
                using: symmetric_key
            )
        )
    case "SHA256":
        digest = Array(
            HMAC<SHA256>.authenticationCode(
                for: time_bytes,
                using: symmetric_key
            )
        )
    default:
        digest = Array(
            HMAC<SHA512>.authenticationCode(
                for: time_bytes,
                using: symmetric_key
            )
        )
    }

    // Calculate the dynamic offset.
    let offset = Int(digest[digest.count - 1] & 0x0F)

    // Extract the 31-bit integer.
    let code = (
        (UInt32(digest[offset]) << 24) |
        (UInt32(digest[offset + 1]) << 16) |
        (UInt32(digest[offset + 2]) << 8) |
        UInt32(digest[offset + 3])
    ) & 0x7FFFFFFF

    // Return the password padded to the requested length.
    let modulus: UInt32 = digits_value == 6 ? 1000000 : 100000000
    return String(format: "%0\(digits_value)d", Int(code % modulus))
}
