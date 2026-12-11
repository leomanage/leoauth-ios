//
//  howto_screen.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import SwiftUI
import WebKit

struct howto_screen: View {

    var body: some View {

        Group {

            // Check if the instructions file exists.
            if let url = Bundle.main.url(
                forResource: "howto",
                withExtension: "html"
            ) {

                howto_webview(url: url)

            } else {

                Text("Instructions are unavailable.")
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("How to Use")
        .navigationBarTitleDisplayMode(.inline)
        .background(Color.white)
    }
}

// Display the local HTML instructions.
private struct howto_webview: UIViewRepresentable {

    let url: URL

    func makeUIView(context: Context) -> WKWebView {

        // Define the web view configuration.
        let configuration = WKWebViewConfiguration()

        configuration.defaultWebpagePreferences
            .allowsContentJavaScript = false

        // Create the web view.
        let webview = WKWebView(
            frame: .zero,
            configuration: configuration
        )

        // Load the local instructions.
        webview.loadFileURL(
            url,
            allowingReadAccessTo: url
        )

        return webview
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
