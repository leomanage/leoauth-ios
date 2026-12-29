//
//  time_remaining.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import Foundation

/// This function checks how much time is left until the next time window.
///
/// - Parameters:
///   - type: The type of password. This can be totp or leoauth.
///   - secret: The full secret. Required only for LeoAuth.
///   - totp_period: The TOTP interval, must be 15, 30 or, 60 seconds.
///   - timestamp: An optional Unix timestamp used for deterministic calculations.
/// - Returns: The remaining time in seconds.
func time_remaining_func(
    type: Any,
    secret: Any? = nil,
    totp_period: Any = 30,
    timestamp provided_timestamp: Int64? = nil
) throws -> Int64 {

    // Check if the provided type is valid.
    guard let type = type as? String,
          ["totp", "leoauth"].contains(type) else {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Type is not supported"
        )
    }

    // Define the interval and epoch.
    let interval: Int64
    let epoch: Int64

    // Check if the secret type is LeoAuth.
    if (type == "leoauth") {

        // Check if the secret is legal.
        guard let secret = secret as? String,
              !secret.isEmpty else {

            // Raise an error.
            throw SecretValidationError.value_error(
                "Secret cannot be empty and must be a string"
            )
        }

        // Validate and extract the LeoAuth credential components.
        (_, _, _, _, _, interval, epoch, _) = try parse_secret_func(
            secret: secret
        )

    // Check if the secret type is TOTP.
    } else {

        // Check if the TOTP period is supported.
        guard Swift.type(of: totp_period) == Int.self,
              let totp_period = totp_period as? Int,
              [15, 30, 60].contains(totp_period) else {

            // Raise an error.
            throw SecretValidationError.value_error(
                "Unsupported period. 15, 30 and 60 seconds are supported"
            )
        }

        // Set the standard TOTP interval.
        interval = Int64(totp_period)

        // Set the standard TOTP epoch.
        epoch = 0
    }

    // Get the current timestamp.
    let timestamp = provided_timestamp ?? Int64(Date().timeIntervalSince1970)

    // Check if the timestamp is before the credential epoch.
    if (timestamp < epoch) {

        // Raise an error.
        throw SecretValidationError.value_error(
            "Timestamp cannot be before the credential epoch"
        )
    }

    // Calculate the remaining time until the next time window.
    let remaining_time = interval - ((timestamp - epoch) % interval)

    // Return the remaining time.
    return remaining_time
}
