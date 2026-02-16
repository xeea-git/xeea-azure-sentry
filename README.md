# XEEA Azure Sentry 🛡️

**XEEA Azure Sentry** is an offensive security tool designed to identify privilege escalation paths within Microsoft Entra ID (formerly Azure AD) by analyzing Service Principal permissions and App Role assignments.

## ✨ Features

- **Permission Auditing**: Automatically identifies Service Principals with high-risk AppRoles (e.g., `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`).
- **Owner Analysis**: Checks for Service Principals that own other highly privileged applications, creating indirect attack paths.
- **Graph Mapping**: Reveals hidden transitive permissions that can lead to Global Admin equivalent access.
- **Rich Interface**: Beautiful terminal output with detailed risk tables.
- **Flexible Auth**: Supports both Device Code Flow (interactive) and direct Access Token usage.

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://git.cxntz0ne.eu.org/xeea-arsenal/xeea-azure-sentry.git
cd xeea-azure-sentry

# Install dependencies
pip install msal requests rich

# Run the scanner
python xeea-azure-sentry.py --device-code
```

## 🔍 Dangerous Permissions Tracked

XEEA Azure Sentry flags the following "Critical" permissions:
- `RoleManagement.ReadWrite.Directory` (Full RBAC control)
- `AppRoleAssignment.ReadWrite.All` (Can grant permissions to any SP)
- `User.ReadWrite.All` (Password reset/account takeover)
- `Group.ReadWrite.All` (Modify sensitive groups)
- `Application.ReadWrite.All` (Update app credentials)

### 🔄 Redundancy & Backup
Primary Forgejo Node: [https://git.cxntz0ne.eu.org/megamind-bot/xeea-azure-sentry](https://git.cxntz0ne.eu.org/megamind-bot/xeea-azure-sentry)

---
© 2026 XEEA SECURITY | *Precision in Persistence. Excellence in Execution.*
