//
//  scan_qr.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import SwiftUI
import VisionKit
import Vision

struct scan_qr: UIViewControllerRepresentable {

    // Define the scan completion callback.
    let on_result: (Result<String, Error>) -> Void

    func makeCoordinator() -> Coordinator {
        return Coordinator(on_result: on_result)
    }

    func makeUIViewController(
        context: Context
    ) -> DataScannerViewController {

        // Configure the QR code scanner.
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )

        let coordinator = context.coordinator
        scanner.delegate = coordinator

        // Start scanning.
        Task { @MainActor in

            guard !coordinator.has_finished else {
                return
            }

            do {
                try scanner.startScanning()
            } catch {
                coordinator.finish(scanner, result: .failure(error))
            }
        }

        return scanner
    }

    func updateUIViewController(
        _ scanner: DataScannerViewController,
        context: Context
    ) {}

    static func dismantleUIViewController(
        _ scanner: DataScannerViewController,
        coordinator: Coordinator
    ) {

        // Stop scanning when the view is dismissed.
        coordinator.has_finished = true
        scanner.stopScanning()
    }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {

        let on_result: (Result<String, Error>) -> Void
        var has_finished = false

        init(on_result: @escaping (Result<String, Error>) -> Void) {
            self.on_result = on_result
        }

        func dataScanner(
            _ scanner: DataScannerViewController,
            didAdd addedItems: [RecognizedItem],
            allItems: [RecognizedItem]
        ) {

            // Extract the scanned QR code.
            for item in addedItems {

                if case .barcode(let barcode) = item {

                    guard let uri = barcode.payloadStringValue else {
                        finish(
                            scanner,
                            result: .failure(
                                SecretValidationError.value_error(
                                    "Invalid QR code"
                                )
                            )
                        )
                        return
                    }

                    finish(scanner, result: .success(uri))
                    return
                }
            }
        }

        func dataScanner(
            _ scanner: DataScannerViewController,
            becameUnavailableWithError error:
                DataScannerViewController.ScanningUnavailable
        ) {
            finish(scanner, result: .failure(error))
        }

        func finish(
            _ scanner: DataScannerViewController,
            result: Result<String, Error>
        ) {

            // Prevent multiple scan results.
            guard !has_finished else {
                return
            }

            has_finished = true

            // Stop scanning and return the result.
            scanner.stopScanning()
            on_result(result)
        }
    }
}
