# Commercial & Open-Core Licensing for CodePulse

CodePulse is dual-licensed with transparent Open-Core governance:

1. **Community / Open-Source Edition (`AGPL-3.0-only`):**
   Free and open-source under the [GNU Affero General Public License v3.0](./LICENSE) for solo developers, open-source maintainers, desktop users, CLI CI/CD pipelines, GitHub PR reviews, SARIF/CycloneDX/SPDX exports, and local MCP/LSP integrations across `packages/core`, `packages/cli`, `packages/github`, `packages/mcp`, `apps/web`, and `apps/desktop`. If you modify CodePulse and provide it over a network as a hosted service, you must disclose the corresponding source code under AGPL-3.0.

2. **Commercial / Enterprise License (`Ed25519` Offline Keys):**
   Designed for organizations that want to:
   - Embed or host modified CodePulse instances inside proprietary SaaS platforms or multi-tenant internal portals without AGPL-3.0 disclosure obligations.
   - Enable organization-wide enterprise governance features via 100% offline Ed25519 signed keys (`CODEPULSE_LICENSE_KEY`, `CODEPULSE_OFFLINE=1` compatible — zero phone-home license servers):
     - **SSO / SAML / OIDC & SCIM** user directory adapters (`enterprise_sso_saml`, `enterprise_scim_rbac`)
     - **Team Role-Based Access Control** (`Admin`, `Security Lead`, `Reviewer`, `Viewer`)
     - **Immutable Cryptographic Override Audit Log** & multi-tenant audit exports (`enterprise_multi_tenant_audit`)
     - **Signed Enterprise Compliance Evidence Packs** (`enterprise_compliance_packs`: SOC2 / ISO-27001 / HIPAA / PCI-DSS / NCA ECC)

## Permissive Exceptions (`MIT`)
Lightweight integration templates (`templates/`), GitHub Action wrappers (`action.yml`), and the client SDK (`packages/mcp-client-sdk/`) are licensed under **MIT** so you can connect CodePulse to any proprietary codebase or IDE with zero copyleft friction.

## Contact
For commercial evaluation or enterprise agreements, contact `opensource@codepulse-oss.dev` or open a private inquiry via the repository security/licensing channels.
