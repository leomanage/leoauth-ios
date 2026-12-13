import SwiftUI
import LocalAuthentication

struct lock_screen: View {
    
    @State private var is_unlocked = false
    @State private var is_authenticating = false
    @State private var error_message = ""
    @State private var authentication_context = LAContext()
    @State private var show_passcode_error = false
    @State private var show_about = false
    
    var body: some View {

        if (is_unlocked) {

            // Show the main page.
            main_app(authentication_context: authentication_context)

        } else {

            NavigationStack {

                VStack(spacing: 20) {

                    Image("LeoAuthLogo")
                        .resizable()
                        .scaledToFit()
                        .frame(width: 100, height: 100)

                    Text("LeoAuth")
                        .font(.largeTitle)
                        .fontWeight(.bold)

                    Text("Please unlock LeoAuth")
                        .foregroundStyle(.secondary)

                    Button("Unlock") {
                        authenticate_user()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(is_authenticating)

                    if (!error_message.isEmpty) {

                        Text(error_message)
                            .foregroundStyle(.red)
                            .font(.caption)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding()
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
                }
                .sheet(isPresented: $show_about) {
                    about_screen()
                }
                .alert("Device Passcode Required", isPresented: $show_passcode_error) {

                    Button("OK", role: .cancel) {}

                } message: {

                    Text("For your security, LeoAuth requires a device passcode. Please enable a passcode in your device's Settings and try again.")
                }
            }
            .tint(.red)
            .preferredColorScheme(.light)
            .onAppear {
                authenticate_user()
            }
        }
    }
    // Authenticate using biometrics or the device passcode.
    private func authenticate_user() {
        
        guard !is_authenticating && !is_unlocked else {
            return
        }
        
        authentication_context.invalidate()
        authentication_context = LAContext()
        
        let context = authentication_context
        
        var error: NSError?
        
        error_message = ""
        
        // Check whether device authentication is available.
        guard context.canEvaluatePolicy(
            .deviceOwnerAuthentication,
            error: &error
        ) else {
            
            // Check if the device has a passcode configured.
            if (error as? LAError)?.code == .passcodeNotSet {
                show_passcode_error = true
            } else {
                error_message = "Device authentication is unavailable."
            }
            
            return
        }
        
        is_authenticating = true
        
        // Request authentication from the operating system.
        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: "Unlock LeoAuth"
        ) { success, authentication_error in
            
            DispatchQueue.main.async {
                
                is_authenticating = false
                is_unlocked = success
                
                if !success {
                    
                    // Check if the device passcode is unavailable.
                    if (authentication_error as? LAError)?.code == .passcodeNotSet {
                        show_passcode_error = true
                    } else {
                        error_message = "Authentication failed."
                    }
                }
            }
        }
    }
}
#Preview {
    lock_screen()
}
