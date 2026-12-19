//
//  about_screen.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import SwiftUI
import WebKit

struct about_screen: View {

    @Environment(\.dismiss) private var dismiss

    // Define the application version.
    private let app_version = Bundle.main.object(
        forInfoDictionaryKey: "CFBundleShortVersionString"
    ) as? String ?? "0.0.0"

    var body: some View {

        NavigationStack {

            Form {

                // Display the application information.
                Section {

                    VStack(spacing: 8) {

                        Image("LeoAuthLogo")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 80, height: 80)

                        Text("LeoAuth")
                            .font(.title)
                            .fontWeight(.bold)

                        Text("Developed by LeoManage")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)

                        Text("Version \(app_version)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
                }
                .listRowBackground(Color.clear)

                // Display the application resources.
                Section("Resources") {

                    NavigationLink {

                        howto_screen()

                    } label: {

                        Label("How to Use", systemImage: "book")
                    }

                    Link(destination: URL(
                        string: "https://leomanage.com"
                    )!) {
                        Label("LeoManage", systemImage: "globe")
                    }

                    Link(destination: URL(
                        string: "https://github.com/leomanage/leoauth-ios"
                    )!) {
                        Label("LeoAuth for iOS", systemImage: "chevron.left.forwardslash.chevron.right")
                    }

                    Link(destination: URL(
                        string: "https://github.com/leomanage/leoauth"
                    )!) {
                        Label("LeoAuth Library", systemImage: "chevron.left.forwardslash.chevron.right")
                    }
                }

                // Display the support options.
                Section("Support") {

                    Link(destination: URL(
                        string: "mailto:hello@leomanage.com"
                    )!) {
                        Label("Contact Support", systemImage: "envelope")
                    }
                }

                // Display the legal information.
                Section("Legal") {

                    Link(destination: URL(
                        string: "https://leomanage.github.io/leoauth-ios/privacy"
                    )!) {
                        Label("Privacy Policy", systemImage: "hand.raised")
                    }

                    Link(destination: URL(
                        string: "https://leomanage.github.io/leoauth-ios/terms"
                    )!) {
                        Label("Terms of Use", systemImage: "doc.text")
                    }
                }

                // Display the copyright information.
                Section {

                    Text("© 2026 LeoManage. All rights reserved.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                }
                .listRowBackground(Color.clear)
            }
            .navigationTitle("About")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {

                ToolbarItem(placement: .confirmationAction) {

                    Button("Done") {
                        dismiss()
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color.white)
        }
        .tint(.red)
        .preferredColorScheme(.light)
    }
}
