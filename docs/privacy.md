---
title: LeoAuth-IOS Privacy Policy
layout: default
permalink: /privacy/
---

# LeoAuth — Privacy Policy

**Effective Date: December 11, 2026**

## 1. Introduction

LeoAuth for iOS (the "Application") is developed and provided by LeoManage ("we," "us," or "our").

We are committed to protecting your privacy and maintaining the confidentiality of your authentication credentials.

This Privacy Policy explains what information the Application accesses, how that information is processed and stored, and how you can manage or delete your information.

## 2. Data Collection

LeoAuth is designed to operate locally on your device without requiring a user account or transmitting authentication information to LeoManage servers.

The Application does not collect or transmit:

- Personal identification information.
- Authentication secrets or generated passwords.
- Biometric information or facial recognition data.
- Camera images or video recordings.
- Device identifiers for tracking purposes.
- Location information.
- Application usage analytics.
- Advertising information.

Authentication credentials are processed on your device solely to provide the Application's authentication functionality.

## 3. Face ID and Biometric Authentication

LeoAuth uses Apple's LocalAuthentication framework to protect access to the Application and stored authentication credentials.

Depending on your device's capabilities and configuration, authentication may involve Face ID, Touch ID, or another supported device authentication mechanism.

Biometric authentication is performed and managed entirely by Apple's operating system.

LeoAuth receives the authentication result necessary to determine whether access should be granted.

The Application does not:

- Access or collect facial images, facial maps, or facial recognition templates.
- Access or collect fingerprints or fingerprint templates.
- Store, process, or retain raw biometric information.
- Transmit biometric information to LeoManage, external servers, or third parties.
- Use biometric information for identification, advertising, analytics, profiling, or tracking.

Biometric information remains under the protection and management of Apple's device security infrastructure.

Because LeoAuth does not receive or retain biometric information, no biometric data retention period applies.

You may manage or revoke Face ID permissions through your device's system settings. Restricting biometric authentication may affect your ability to access the Application.

## 4. Camera Access and QR Code Scanning

LeoAuth requests camera permission exclusively to allow users to scan authentication QR codes when adding credentials.

Camera access is initiated when you select the QR code scanning feature and is subject to your permission.

The Application uses Apple's VisionKit framework to recognize and decode supported authentication QR codes.

During scanning:

- Camera imagery is processed in real time on your device.
- Only the information necessary to interpret the authentication QR code is extracted.
- Photographs and video recordings are not saved.
- Camera imagery is not stored in your photo library or the Application's storage.
- Camera imagery and scanned credentials are not uploaded or transmitted to external servers.

The decoded authentication information may include an account name, issuer name, authentication secret, and supported authentication parameters.

This information is used exclusively to validate, create, and store the requested authentication credential.

Camera access is not required for manually adding credentials or generating authentication passwords.

You may deny or revoke camera permission at any time through your device's system settings.

## 5. Authentication Credentials and Apple Keychain

LeoAuth uses the Apple Keychain to store authentication credentials.

Information stored may include:

- Credential or account names.
- Issuer or service provider names.
- Authentication secrets.
- Authentication parameters required to generate passwords.

The Apple Keychain provides operating system-managed security protections for sensitive information.

Stored authentication secrets are retrieved and processed locally when required to generate authentication passwords.

The Application does not maintain a remote credential database or transmit stored credentials to LeoManage.

LeoManage does not have remote access to your stored authentication credentials.

## 6. Authentication Password Generation

LeoAuth generates supported time-based authentication passwords locally on your device.

The Application uses the stored authentication secret, relevant authentication parameters, and your device's current time to generate passwords.

Password generation does not require an internet connection or communication with LeoManage servers.

Generated passwords are displayed temporarily according to their configured validity period.

LeoAuth does not maintain a persistent history of previously generated passwords.

## 7. Clipboard Usage

When you tap a credential, LeoAuth copies its currently valid authentication password to the system clipboard.

The Application uses Apple's clipboard controls to:

- Restrict copied authentication passwords to the current device.
- Set an expiration time corresponding to the password's validity period.

Copied passwords are not intentionally synchronized to other devices through Universal Clipboard.

The Application does not monitor or collect unrelated clipboard contents.

When you paste an authentication password into another application or website, its subsequent handling is governed by that application or website and its respective privacy practices.

## 8. Screen Privacy

LeoAuth incorporates screen privacy protections intended to reduce the exposure of sensitive authentication information.

When the Application becomes inactive or enters the background, it displays a privacy screen over its contents to reduce exposure through the iOS application switcher.

This mechanism does not involve capturing, recording, storing, or transmitting screen images.

These protections do not prevent every possible method of screen capture or observation while the Application is actively displayed.

## 9. Data Sharing and Third Parties

LeoAuth does not sell, rent, disclose, or transfer authentication credentials, biometric information, camera imagery, or generated passwords to third parties.

The Application does not use third-party advertising networks, analytics services, or tracking technologies.

Apple system frameworks are used to provide functionality such as biometric authentication, credential storage, camera scanning, and clipboard management.

Information processed independently by Apple through its operating system or services is subject to Apple's applicable privacy practices.

## 10. Data Retention

Authentication credentials are retained in the Apple Keychain until you delete them or they are removed through applicable operating system mechanisms.

Authentication secrets may be held temporarily in application memory when required for credential validation and password generation.

Generated passwords remain valid according to their configured authentication interval.

Copied authentication passwords are assigned a clipboard expiration time corresponding to their validity period.

Camera images, video recordings, and biometric information are not retained by the Application.

LeoManage does not maintain remote copies of your authentication credentials.

## 11. Data Deletion

You may permanently remove individual authentication credentials directly from the Application.

To delete a credential:

1. Locate the credential on the main screen.
2. Swipe left on the credential.
3. Select Delete.
4. Confirm the deletion.

The Application removes the selected credential from its Apple Keychain storage.

To remove all stored authentication credentials, delete each credential through the Application.

Uninstalling the Application alone may not remove all associated Keychain entries due to Apple's operating system behavior. To ensure credentials are removed, delete them from within the Application before uninstalling it.

Deleting a credential from LeoAuth does not remove or modify the associated account or authentication settings maintained by an external service provider.

## 12. Permissions and Withdrawal of Consent

LeoAuth requests access to protected device capabilities only when required for its functionality.

You may manage or withdraw applicable permissions through your iPhone's system settings, including camera and Face ID permissions.

Withdrawing camera permission prevents QR code scanning but does not prevent manual credential entry.

Withdrawing biometric permissions may affect protected access to the Application.

You may stop using the Application and delete your stored credentials at any time.

Because LeoAuth does not require a registered user account or maintain a remote credential database, no separate online account deletion process is required.

## 13. Data Security

LeoAuth uses operating system-provided security mechanisms and local processing to protect sensitive authentication information.

Security measures include Apple Keychain storage, device authentication, local password generation, clipboard expiration, and screen privacy protections.

Although reasonable measures are implemented to protect your information, no software or storage mechanism can guarantee absolute security.

We recommend maintaining an updated operating system, protecting your device with a secure passcode, and keeping authentication recovery methods available.

## 14. Children's Privacy

LeoAuth does not require users to provide their age, date of birth, or personal identification information.

The Application does not knowingly collect personal information from children and does not contain targeted advertising or behavioral tracking.

Device authentication and permission controls remain subject to Apple's operating system settings and applicable parental restrictions.

## 15. External Websites and Support

The Application may provide links to the official LeoManage website or other external resources.

External websites operate under their respective privacy policies.

If you voluntarily contact LeoManage for technical support, we may receive information you choose to provide, such as your name, email address, and details concerning your support request.

This information is used to respond to your request and is retained only as reasonably necessary for that purpose or to comply with applicable legal obligations.

Authentication secrets, QR codes, generated passwords, and biometric information are not required when requesting technical support.

## 16. Your Privacy Rights

Subject to applicable law, you may have rights concerning access, correction, deletion, and restriction of the processing of your personal information.

Authentication credentials can be managed and deleted directly within the Application.

For privacy-related requests concerning information voluntarily provided to LeoManage, you may contact us through our official website.

## 17. Changes to This Privacy Policy

We may update this Privacy Policy to reflect changes in the Application's functionality, privacy practices, or applicable legal requirements.

Updated versions will be made available through the Application or the official LeoManage website, together with a revised effective date.

Where required by applicable law, additional notice or consent will be provided before material changes take effect.

## 18. Contact Information

For questions, privacy concerns, or requests relating to this Privacy Policy, please contact LeoManage through its official website:

**Developer:** LeoManage

**Application:** LeoAuth for iOS

**Website:** https://leomanage.com

---

© 2026 LeoManage. All rights reserved.
