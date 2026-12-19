//
//  main_app.swift
//  leoauth-ios
//
//  Created by Adam Nofa on 10/12/2026.
//

import SwiftUI
import UIKit
import LocalAuthentication
import VisionKit
import AVFoundation

// Define the processed credential structure.
struct AuthCode: Identifiable {

    let id: UUID
    let name: String
    let code: String
    let interval: Int64
    let remaining: Int64
    let expires_at: Date
}

struct main_app: View {

    // Define the saved credentials.
    @State private var secrets: [UUID: SavedSecret] = [:]

    // Define the authentication context.
    let authentication_context: LAContext

    // Define the loading states.
    @State private var has_loaded = false
    @State private var load_error = ""

    // Define the clipboard states.
    @State private var copied_id: UUID?
    @State private var copied_until: Date?
    @State private var copy_reset_id = UUID()

    // Define the manual entry states.
    @State private var show_manual = false
    @State private var save_error = ""
    @State private var input_issuer = ""
    @State private var input_name = ""
    @State private var input_secret = ""
    @State private var input_algorithm = "SHA1"
    @State private var input_digits = 6
    @State private var input_period = 30
    @State private var show_advanced = false
    
    // Define the QR scanning states.
    @State private var show_scanner = false
    @State private var scan_result: Result<String, Error>?
    @State private var show_scan_error = false
    @State private var scan_error = ""

    // Define the credential deletion states.
    @State private var delete_title = ""
    @State private var delete_id: UUID?
    @State private var show_delete_confirmation = false
    @State private var show_delete_error = false
    @State private var delete_error = ""
    
    
    // Define the about screen state.
    @State private var show_about = false

    private var manual_secret_type: String? {
        guard !input_secret.isEmpty else {
            return nil
        }
        return try? check_secret_type_func(secret: input_secret)
    }
    
    var body: some View {

        NavigationStack {

            VStack {

                VStack(spacing: 12) {

                    if (!load_error.isEmpty) {

                        Text(load_error)
                            .foregroundStyle(.red)
                            .font(.caption)

                        Button("Retry") {
                            load_secrets()
                        }

                    } else if (!has_loaded) {

                        ProgressView()

                    } else if (secrets.isEmpty) {

                        // Display the empty credentials screen.
                        VStack(spacing: 15) {

                            Image("LeoAuthLogo")
                                .resizable()
                                .scaledToFit()
                                .frame(width: 80, height: 80)

                            Text("No credentials")
                                .font(.headline)

                            Text("Press + to add a credential.")
                                .foregroundStyle(.secondary)
                                .font(.caption)
                        }
                        .padding(.top, 100)
                        .transition(.opacity)

                    } else {

                        // Update the credentials every second.
                            List {

                                ForEach(secrets.keys.sorted {
                                    let first = secrets[$0]?.title ?? ""
                                    let second = secrets[$1]?.title ?? ""

                                    return first == second
                                        ? $0.uuidString < $1.uuidString
                                        : first < second
                                }, id: \.self) { id in
                                    if let entry = secrets[id] {
                                        
                                        TimelineView(.periodic(from: .now, by: 1)) { timeline in

                                            credential_view(
                                                id: id,
                                                title: entry.title,
                                                secret: entry.secret,
                                                type: entry.type,
                                                algorithm: entry.algorithm,
                                                digits: entry.digits,
                                                period: entry.period,
                                                current_date: timeline.date
                                            )
                                        }
                                        .listRowSeparator(.hidden)
                                        .listRowBackground(Color.clear)
                                        .listRowInsets(
                                            EdgeInsets(
                                                top: 6,
                                                leading: 0,
                                                bottom: 6,
                                                trailing: 0
                                            )
                                        )
                                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {

                                            Button {

                                                delete_id = id
                                                delete_title = entry.title
                                                show_delete_confirmation = true

                                            } label: {

                                                Label("Delete", systemImage: "trash")
                                            }
                                            .tint(.red)
                                        }
                                    }
                                }
                            }
                            .listStyle(.plain)
                            .scrollContentBackground(.hidden)
                            .background(Color.clear)
                            .transition(.opacity)
                        
                        Text("Tap a credential to copy")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 0.5)
                    }
                }
                .padding(.horizontal)
            }
            .background(Color.white)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar {

                ToolbarItem(placement: .topBarLeading) {

                    Button {

                        show_about = true

                    } label: {

                        Image(systemName: "info.circle")
                            .font(.system(size: 25))
                            .foregroundStyle(.red)
                    }
                    .accessibilityLabel("About LeoAuth")
                }
                
                ToolbarItem(placement: .topBarTrailing) {

                    Menu {

                        Button {

                            open_scanner()

                        } label: {

                            Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                        }

                        Button {

                            // Reset the manual entry fields.
                            reset_manual_fields()
                            show_manual = true

                        } label: {

                            Label("Manual Entry", systemImage: "keyboard")
                        }

                    } label: {

                        Image(systemName: "plus.circle.fill")
                            .font(.system(size: 28))
                            .foregroundStyle(.red)
                    }
                    .disabled(!has_loaded)
                }
            }
            .sheet(isPresented: $show_manual, onDismiss: {

                // Clear the manual entry fields.
                reset_manual_fields()
                show_manual = false

            }) {
                manual_entry_view
            }
            .task {

                // Retrieve the saved credentials.
                load_secrets()
            }
            
            .sheet(isPresented: $show_about) {
                about_screen()
            }
            
            .sheet(isPresented: $show_scanner, onDismiss: {

                process_scan_result()

            }) {

                NavigationStack {

                    scan_qr { result in
                        
                        // Check if the scanner is still active.
                        guard show_scanner else {
                            return
                        }
                        
                        // Store the scan result and dismiss the scanner.
                        scan_result = result
                        show_scanner = false
                    }
                    .navigationTitle("Scan QR Code")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {

                        ToolbarItem(placement: .cancellationAction) {

                            Button("Cancel") {
                                show_scanner = false
                            }
                        }
                    }
                }
                .tint(.red)
            }
            .alert("Unable to Scan Credential", isPresented: $show_scan_error) {

                Button("OK", role: .cancel) {}

            } message: {

                Text(scan_error)
            }
            
            .alert("Delete Credential", isPresented: $show_delete_confirmation) {

                Button("Cancel", role: .cancel) {
                    delete_id = nil
                    delete_title = ""
                }

                Button("Delete", role: .destructive) {
                    delete_credential()
                }

            } message: {

                Text("Are you sure you want to delete \(delete_title)?")
            }
            .alert("Unable to Delete Credential", isPresented: $show_delete_error) {

                Button("OK", role: .cancel) {}

            } message: {

                Text(delete_error)
            }
        }
        .tint(.red)
        .preferredColorScheme(.light)
        .onReceive(NotificationCenter.default.publisher(
            for: UIScene.willDeactivateNotification
        )) { notification in
            set_privacy_screen(notification, hidden: false)
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIScene.didEnterBackgroundNotification
        )) { notification in
            set_privacy_screen(notification, hidden: false)
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIScene.didActivateNotification
        )) { notification in
            load_secrets()
            set_privacy_screen(notification, hidden: true)
        }
    }

    // MARK: - Screen Privacy

    // Hide sensitive information when the application becomes inactive.
    private func set_privacy_screen(
        _ notification: Notification,
        hidden: Bool
    ) {

        guard let scene = notification.object as? UIWindowScene else {
            return
        }

        for window in scene.windows {

            // Remove the existing privacy screen.
            window.viewWithTag(902101)?.removeFromSuperview()

            if (!hidden) {

                // Create the privacy screen.
                let privacy_screen = UIView(frame: window.bounds)

                privacy_screen.tag = 902101
                privacy_screen.backgroundColor = .white
                privacy_screen.autoresizingMask = [
                    .flexibleWidth,
                    .flexibleHeight
                ]
                
                // Create the privacy screen message.
                let privacy_label = UILabel()

                privacy_label.text = "LeoAuth\nBy LeoManage"
                privacy_label.numberOfLines = 2
                privacy_label.textColor = .darkGray
                privacy_label.font = .systemFont(ofSize: 18, weight: .semibold)
                privacy_label.textAlignment = .center
                privacy_label.translatesAutoresizingMaskIntoConstraints = false

                // Display the privacy screen message.
                privacy_screen.addSubview(privacy_label)

                NSLayoutConstraint.activate([
                    privacy_label.centerXAnchor.constraint(
                        equalTo: privacy_screen.centerXAnchor
                    ),
                    privacy_label.centerYAnchor.constraint(
                        equalTo: privacy_screen.centerYAnchor
                    )
                ])
                
                // Cover the application window.
                window.addSubview(privacy_screen)
            }
        }
    }
    
    // MARK: - Credential Retrieval

    // Retrieve all saved credentials from the Keychain.
    private func load_secrets() {

        has_loaded = false
        load_error = ""

        do {

            // Retrieve the saved secrets.
            secrets = try grab_secrets_func(
                context: authentication_context
            )

            // Set the loading status.
            has_loaded = true

        } catch {

            // Clear the credentials if retrieval failed.
            secrets = [:]

            // Display the error.
            load_error = error.localizedDescription
        }
    }

    // MARK: - Credential Processing

    // Validate the secret and generate the requested password.
    private func process_secret_func(
        id: UUID,
        title: String,
        secret: String,
        type: String? = nil,
        algorithm: String? = nil,
        digits: Int? = nil,
        period: Int? = nil,
        current_date: Date
    ) throws -> AuthCode {

        // Get the current Unix timestamp.
        let timestamp = Int64(
            current_date.timeIntervalSince1970
        )

        // Check the provided secret type.
        let secret_type = try check_secret_type_func(
            secret: secret
        )
        if let type, type != secret_type {
            throw SecretValidationError.value_error(
                "Credential type does not match secret"
            )
        }

        // Define the generated password and interval.
        let password: String
        let interval: Int64

        // Check if the secret type is LeoAuth.
        if (secret_type == "leoauth") {

            // Extract the LeoAuth credential components.
            (_, _, _, _, _, interval, _) = try parse_secret_func(
                secret: secret
            )

            // Generate the LeoAuth password.
            password = try create_leoauth_password_func(
                secret: secret,
                timestamp: timestamp
            )

        } else {

            // Set the TOTP interval.
            let totp_period = period ?? 30
            interval = Int64(totp_period)

            // Generate the TOTP password.
            password = try create_totp_password_func(
                secret: secret,
                algorithm: algorithm ?? "SHA1",
                digits: digits ?? 6,
                period: totp_period,
                timestamp: timestamp
            )
        }

        // Calculate the remaining time.
        let remaining = try time_remaining_func(
            type: secret_type,
            secret: secret,
            totp_period: period ?? 30,
            timestamp: timestamp
        )

        // Calculate when the password expires.
        let expires_at = Date(
            timeIntervalSince1970: Double(timestamp + remaining)
        )

        // Return the processed credential.
        return AuthCode(
            id: id,
            name: title,
            code: password,
            interval: interval,
            remaining: remaining,
            expires_at: expires_at
        )
    }

    // MARK: - Credential Display

    // Process and display an individual saved secret.
    @ViewBuilder
    private func credential_view(
        id: UUID,
        title: String,
        secret: String,
        type: String?,
        algorithm: String?,
        digits: Int?,
        period: Int?,
        current_date: Date
    ) -> some View {

        // Attempt to process the saved secret.
        let result: Result<AuthCode, Error> = Result {

            try process_secret_func(
                id: id,
                title: title,
                secret: secret,
                type: type,
                algorithm: algorithm,
                digits: digits,
                period: period,
                current_date: current_date
            )
        }

        switch result {

        case .success(let credential):

            // Display the processed credential.
            credential_row(credential)

        case .failure:

            // Display an error for an invalid credential.
            VStack(alignment: .leading, spacing: 10) {

                Text(title)
                    .font(.headline)

                Text("Unable to generate password")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .overlay {

                RoundedRectangle(cornerRadius: 14)
                    .stroke(Color.red.opacity(0.2), lineWidth: 1)
            }
        }
    }

    // Display an individual credential.
    private func credential_row(
        _ credential: AuthCode
    ) -> some View {
        let issuer = secrets[credential.id]?.issuer ?? ""
        return Button {

            // Check if the displayed password is still valid.
            guard Date() < credential.expires_at else {
                return
            }

            // Copy the password to the local clipboard.
            UIPasteboard.general.setItems(
                [["public.utf8-plain-text": credential.code]],
                options: [
                    .localOnly: true,
                    .expirationDate: credential.expires_at
                ]
            )

            // Update the clipboard status.
            copied_id = credential.id
            copied_until = credential.expires_at

            // Reset the clipboard indicator after 3 seconds.
            let reset_id = UUID()
            copy_reset_id = reset_id

            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {

                // Check if another password was copied.
                guard copy_reset_id == reset_id else {
                    return
                }

                copied_id = nil
                copied_until = nil
            }
            
        } label: {

            VStack(alignment: .leading, spacing: 10) {

                HStack {

                    VStack(alignment: .leading, spacing: 4) {

                        Text(issuer.isEmpty ? credential.name : issuer)
                            .font(.headline)
                            .foregroundStyle(.primary)

                        if (!issuer.isEmpty) {

                            Text(credential.name)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer()

                    Image(systemName:
                        copied_id == credential.id &&
                        copied_until == credential.expires_at
                        ? "checkmark"
                        : "doc.on.doc"
                    )
                    .foregroundStyle(.red)
                    .contentTransition(.symbolEffect(.replace))
                    .animation(
                        .easeInOut(duration: 0.25),
                        value: copied_id == credential.id &&
                               copied_until == credential.expires_at
                    )
                }

                // Display the generated password.
                Text(credential.code)
                    .font(.system(
                        size: 32,
                        weight: .semibold,
                        design: .monospaced
                    ))
                    .foregroundStyle(.red)
                    .lineLimit(1)
                    .minimumScaleFactor(0.35)

                // Display the remaining time.
                HStack {

                    Text("Expires in")

                    Spacer()

                    Text(format_time(credential.remaining))
                        .monospacedDigit()
                }
                .font(.caption)
                .foregroundStyle(.secondary)

                // Display the remaining interval progress.
                ProgressView(
                    timerInterval: credential.expires_at.addingTimeInterval(
                        -Double(credential.interval)
                    )...credential.expires_at,
                    countsDown: true
                ) {
                    EmptyView()
                } currentValueLabel: {
                    EmptyView()
                }
                .progressViewStyle(.linear)
                .tint(.red)
                .tint(.red)
            }
            .padding(16)
            .background(Color.clear)
            .overlay {

                RoundedRectangle(cornerRadius: 14)
                    .stroke(Color.gray.opacity(0.2), lineWidth: 1)
            }
        }
        .buttonStyle(.plain)
    }

    // Format the remaining time into days, hours, minutes and seconds.
    private func format_time(_ seconds: Int64) -> String {

        let days = seconds / 86400
        let hours = (seconds % 86400) / 3600
        let minutes = (seconds % 3600) / 60
        let seconds = seconds % 60

        if (days > 0) {

            return "\(days)d \(hours)h \(minutes)m \(seconds)s"
        }

        if (hours > 0) {

            return "\(hours)h \(minutes)m \(seconds)s"
        }

        return "\(minutes)m \(seconds)s"
    }

    // MARK: - Credential Deletion

    // Delete the selected credential.
    private func delete_credential() {

        guard let id = delete_id else {
            return
        }

        defer {
            delete_id = nil
            delete_title = ""
        }

        do {

            try delete_secret_func(
                id: id,
                context: authentication_context
            )

            withAnimation(.easeInOut(duration: 0.3)) {
                secrets[id] = nil
            }

        } catch {

            delete_error = error.localizedDescription
            show_delete_error = true

        }
    }
    
    // MARK: - Credential Saving

    // Validate and securely save the provided credential.
    private func save_credential(
        issuer: String? = nil,
        type: String? = nil,
        algorithm: String? = nil,
        digits: Int? = nil,
        period: Int? = nil
    ) {

        save_error = ""

        // Normalize the provided title.
        let title = input_name.trimmingCharacters(
            in: .whitespacesAndNewlines
        )
        let issuer_value = (issuer ?? input_issuer).trimmingCharacters(
            in: .whitespacesAndNewlines
        )

        // Check if the title is empty.
        if (title.isEmpty) {

            save_error = "Name cannot be empty"
            return
        }

        if (!(1...256).contains(title.unicodeScalars.count) || title.contains(":")) {
            save_error = "Name must be 1-256 characters and cannot contain a colon"
            return
        }

        if (issuer_value.unicodeScalars.count > 256 || issuer_value.contains(":")) {
            save_error = "Issuer must be up to 256 characters and cannot contain a colon"
            return
        }

        do {
            let id = UUID()
            let secret_type = try check_secret_type_func(secret: input_secret)
            if let type, type != secret_type {
                throw SecretValidationError.value_error(
                    "Credential type does not match secret"
                )
            }

            // Validate the secret and verify password generation.
            _ = try process_secret_func(
                id: id,
                title: title,
                secret: input_secret,
                type: secret_type,
                algorithm: algorithm,
                digits: digits,
                period: period,
                current_date: Date()
            )

            // Securely save the credential.
            try save_secret(
                title: title,
                secret: input_secret,
                issuer: issuer_value,
                id: id,
                type: secret_type,
                algorithm: algorithm,
                digits: digits,
                period: period
            )

            // Animate the addition of the credential.
            withAnimation(.easeInOut(duration: 0.3)) {
                secrets[id] = SavedSecret(
                    id: id,
                    title: title,
                    issuer: issuer_value,
                    secret: input_secret,
                    type: secret_type,
                    algorithm: secret_type == "totp" ? (algorithm ?? "SHA1") : nil,
                    digits: secret_type == "totp" ? (digits ?? 6) : nil,
                    period: secret_type == "totp" ? (period ?? 30) : nil
                )
            }
            show_manual = false
        } catch let error as SecretValidationError {

            save_error = error.localizedDescription

        } catch {

            save_error = error.localizedDescription
        }
    }

    // MARK: - QR Scanning

    // Check if the scanner is available and open it.
    private func open_scanner() {

        scan_result = nil
        scan_error = ""

        // Check if the device supports scanning.
        guard DataScannerViewController.isSupported else {

            scan_error = "QR scanning is not supported on this device"
            show_scan_error = true
            return
        }

        Task { @MainActor in

            // Request camera access.
            let authorized = await AVCaptureDevice.requestAccess(
                for: .video
            )

            // Check if camera access was granted.
            guard authorized else {

                scan_error = "Camera access was denied"
                show_scan_error = true
                return
            }

            // Check if the scanner is available.
            guard DataScannerViewController.isAvailable else {

                scan_error = "Camera is unavailable"
                show_scan_error = true
                return
            }

            // Display the scanner.
            show_scanner = true
        }
    }


    // Decode and save the scanned credential.
    private func process_scan_result() {

        // Check if a scan result was provided.
        guard let result = scan_result else {
            return
        }

        scan_result = nil

        // Clear the credential fields after processing.
        defer {
            input_issuer = ""
            input_name = ""
            input_secret = ""
            save_error = ""
        }

        do {

            // Retrieve the scanned URI.
            let uri = try result.get()

            // Decode the provided URI.
            let parameters = try decode_uri_func(uri: uri)

            // Extract the credential parameters.
            guard let name = parameters["Name"] as? String,
                let secret = parameters["Secret"] as? String,
                let type = parameters["Type"] as? String else {

                throw SecretValidationError.value_error(
                    "Invalid credential parameters"
                )
            }

            // Set the credential fields.
            input_name = name
            input_secret = secret

            // Validate and securely save the credential.
            save_credential(
                issuer: parameters["Issuer"] as? String ?? "",
                type: type,
                algorithm: parameters["Algorithm"] as? String,
                digits: parameters["Digits"] as? Int,
                period: parameters["Period"] as? Int
            )

            // Check if saving failed.
            if (!save_error.isEmpty) {

                scan_error = save_error
                show_scan_error = true
            }

        } catch {

            // Display the error.
            scan_error = error.localizedDescription
            show_scan_error = true
        }
    }
    
    // MARK: - Manual Entry

    private func reset_manual_fields() {
        input_issuer = ""
        input_name = ""
        input_secret = ""
        input_algorithm = "SHA1"
        input_digits = 6
        input_period = 30
        show_advanced = false
        save_error = ""
    }

    // Display the manual credential addition screen.
    private var manual_entry_view: some View {

        NavigationStack {

            Form {

                Section("Manual Entry") {

                    TextField("Issuer (Optional)", text: $input_issuer)
                        .textInputAutocapitalization(.words)

                    TextField("Name (Required)", text: $input_name)

                    SecureField("Secret (Required)", text: $input_secret)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }

                if (manual_secret_type == "totp") {
                    Section {
                        Button {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                show_advanced.toggle()
                            }
                        } label: {
                            Label(
                                "Advanced",
                                systemImage: show_advanced ? "chevron.up" : "chevron.down"
                            )
                            .font(.footnote)
                        }
                        .buttonStyle(.plain)
                        .padding(.vertical, 6)
                    }

                    if (show_advanced) {
                        Section("TOTP Options") {
                            Picker("Hash Algorithm", selection: $input_algorithm) {
                                Text("SHA-1").tag("SHA1")
                                Text("SHA-256").tag("SHA256")
                                Text("SHA-512").tag("SHA512")
                            }
                            .pickerStyle(.segmented)

                            Picker("Code Length", selection: $input_digits) {
                                Text("6").tag(6)
                                Text("8").tag(8)
                            }
                            .pickerStyle(.segmented)

                            Picker("Time Interval", selection: $input_period) {
                                Text("15s").tag(15)
                                Text("30s").tag(30)
                                Text("60s").tag(60)
                            }
                            .pickerStyle(.segmented)
                        }
                        .tint(.red)
                    }
                }
            }
            .navigationTitle("Add Credential")
            .navigationBarTitleDisplayMode(.inline)
            .alert("Unable to Add Credential", isPresented: Binding(
                get: { !save_error.isEmpty },
                set: { if (!$0) { save_error = "" } }
            )) {

                Button("OK", role: .cancel) {
                    save_error = ""
                }

            } message: {

                Text(save_error)
            }
            .toolbar {

                ToolbarItem(placement: .cancellationAction) {

                    Button("Cancel") {

                        show_manual = false
                    }
                }

                ToolbarItem(placement: .confirmationAction) {

                    Button("Add") {

                        save_credential(
                            issuer: input_issuer,
                            algorithm: input_algorithm,
                            digits: input_digits,
                            period: input_period
                        )
                    }
                    .disabled(
                        input_name.isEmpty ||
                        input_secret.isEmpty
                    )
                }
            }
        }
        .tint(.red)
    }
}

#Preview {

    lock_screen()
}
