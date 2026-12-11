//
//  create_otp_password.swift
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

/// This function generates a 6-digit OTP compatible with Google Authenticator.
///
/// - Parameters:
///   - secret: The Base32 secret used to generate the OTP.
///   - timestamp: An optional Unix timestamp.
/// - Returns: The generated 6-digit OTP.
func create_otp_password_func(
    secret: String,
    timestamp: Any? = nil
) throws -> String {

    // Decode and validate the provided secret.
    let decoded_secret = try _decode_secret_func(
        secret: secret
    )

    // Define the timestamp.
    let timestamp_value: Double

    // Check if a timestamp was provided.
    if let provided_timestamp = timestamp {

        // Check if the timestamp is of a valid type.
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

    // Check if the timestamp is valid.
    if (!(timestamp_value >= 0 &&
          timestamp_value < 253402300800)) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Invalid timestamp"
        )
    }

    // Calculate the requested 30-second time window.
    let current_time = Int64(timestamp_value) / 30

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

    // Generate the HMAC-SHA1 digest.
    let digest = Array(
        HMAC<Insecure.SHA1>.authenticationCode(
            for: time_bytes,
            using: SymmetricKey(data: decoded_secret)
        )
    )

    // Calculate the dynamic offset.
    let offset = Int(digest[digest.count - 1] & 0x0F)

    // Extract the 31-bit integer.
    let code = (
        (UInt32(digest[offset]) << 24) |
        (UInt32(digest[offset + 1]) << 16) |
        (UInt32(digest[offset + 2]) << 8) |
        UInt32(digest[offset + 3])
    ) & 0x7FFFFFFF

    // Return the generated 6-digit OTP.
    return String(format: "%06u", code % 1000000)
}
