# PSSO IdP Proxy Server (Java)

[![Maven Build and Release](https://github.com/Muthu-Opensource-Solutions/psso-idp-proxy-server-java/actions/workflows/release.yml/badge.svg)](https://github.com/Muthu-Opensource-Solutions/psso-idp-proxy-server-java/actions/workflows/release.yml)

---

## 1. Introduction & Requirements

### Overview
This project is a server-side proxy implementation designed to work with Apple's **macOS Platform Single Sign-On (Platform SSO / PSSO)** framework.

Prominent Identity Providers like Okta, Microsoft, PingIdentity have already Supported Platform SSO from their Side. This Project can be utilized with Identity Providers who doesn't support PSSO Still and have no tools to sync Password from iDP to macOS  / Login to macOS using OIDC( Eg : Auth0, OneLogin etc. )

While Apple's PSSO framework is often used for full device-level SSO, the primary goal of this proxy server is to utilize the **Password Synchronization** feature of the framework. It enables users' local macOS account passwords to synchronize seamlessly with your Identity Provider (IdP) without requiring full device-level SSO enrollment.

> **Companion macOS Client**:  
> This server requires the companion client application running on macOS:  
> 👉 [psso-client-swiftui](https://github.com/Muthu-Opensource-Solutions/psso-client-swiftui)

---

### Prerequisites & Requirements

1. **Network Accessibility**:
   - The server must be accessible over HTTPS on port `443`.
   - It must be reachable via a domain name (`<DOMAIN_FQDN>`, e.g., `psso.example.com`) either over the public internet or within the local network accessible by the test macOS client devices. Consider Running in a VPS like Amazon, DigitalOcean

2. **TLS / SSL Certificate Trust (Apple System Root CA)**:
   - The server **must have TLS enabled** on port `443`.
   - **Crucial Apple Platform SSO Requirement**: The Certificate Authority (CA) that signs your server's certificate **must be trusted in the macOS System Root Keychain** (see [Apple's List of Available Trusted Root Certificates](https://support.apple.com/en-in/103272)).
   - ⚠️ **Important**: Apple's Platform SSO framework **rejects** self-signed certificates and certificates whose CAs were installed via MDM configuration profiles. A publicly trusted CA certificate (such as Let's Encrypt, DigiCert, Sectigo, etc.) is strictly required.

3. **Identity Provider (IdP) Support**:
   - **For Password Sync Workflow**: Your Identity Provider must support standard OpenID Connect (OIDC) with:
     - **Authorization Code Flow** (`grant_type: authorization_code`) for user registration.
     - **Resource Owner Password Credentials Flow** (`grant_type: password` / ROPG) for password verification and synchronization.
   - **For OpenID Workflow**: Your Identity Provider only needs to support standard OIDC Web Authentication (`grant_type: authorization_code`). ROPG is not needed, and `PSSO_AUTH_CODE_GRANT_OIDC_*` variables can be omitted.
---

## 2. Setup Guidelines

Before configuring the server, refer to the companion macOS client repository [**`psso-client-swiftui`**](https://github.com/Muthu-Opensource-Solutions/psso-client-swiftui) to determine the best workflow for your organization based on your Identity Provider's capabilities:

- 🔑 **[Setup Guidelines PSSO‐IdP‐Proxy Tool ( Password Synchronization Workflow )](https://github.com/Muthu-Opensource-Solutions/psso-idp-proxy-server-java/wiki/Setup-Guidelines-PSSO%E2%80%90IdP%E2%80%90Proxy-Tool-(-Password-Synchronization-Workflow-))**  
  *Use this guide if your Identity Provider supports the **Resource Owner Password Credentials Grant** (`grant_type: password` / ROPG). This workflow enables local account password synchronization, keychain unlocking with the same password, on-demand local account creation (`EnableCreateUserAtLogin`), and zero-touch Setup Assistant enrollment.*

- 🌐 **[Setup Guidelines PSSO‐IdP‐Proxy Tool ( OpenID Connect ‐ OIDC Workflow )](https://github.com/Muthu-Opensource-Solutions/psso-idp-proxy-server-java/wiki/Setup-Guidelines-PSSO%E2%80%90IdP%E2%80%90Proxy-Tool-(-OpenID-Connect-%E2%80%90-OIDC-Workflow-))**  
  *Use this guide if your Identity Provider does **not** support ROPG (such as Google Workspace, Microsoft Entra ID, Okta, etc.) or if you want users to log in to macOS using interactive OIDC web authentication (supporting MFA, Passkeys/FIDO2, and Conditional Access) with Platform SSO 2.0 key service unlock.*

---

## Repositories & References

- **Companion Client**: [Muthu-Opensource-Solutions/psso-client-swiftui](https://github.com/Muthu-Opensource-Solutions/psso-client-swiftui)
- **Server Releases & Docker Images**: [psso-idp-proxy-server-java Releases](https://github.com/Muthu-Opensource-Solutions/psso-idp-proxy-server-java/releases)
- **Apple Documentation**: [Platform Single Sign-On (SSO)](https://developer.apple.com/documentation/authenticationservices/platform-single-sign-on-sso)

---

## Commercials & Consultation

For any commercial inquiries, custom deployments, or professional consultation, please reach out at:  
📧 **[muthurajwork@zohomail.in](mailto:muthurajwork@zohomail.in)**
