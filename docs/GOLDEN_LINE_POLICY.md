# Enterprise Firewall Golden Line Policy (Security Standard v1.0)

## 1. Objective

This document defines the strict, non-negotiable security baselines (The Golden Line) for all network firewalls and Access Control Lists (ACLs) within the corporate infrastructure. Any deviation from this baseline will trigger an immediate compliance alert.

## 2. Fundamental Security Principles

### 2.1 Implicit Deny (Deny All)

- **Rule:** Every firewall zone and ACL must terminate with an explicit or implicit "Deny All" rule.
- **Rationale:** Anything that is not explicitly permitted must be inherently blocked to prevent unauthorized lateral movement or data exfiltration.

### 2.2 Secure Administrative Management

- **Protocols Allowed:** Only secure, encrypted protocols are permitted for firewall management.
  - Command Line Interface (CLI): **SSHv3** (or SSHv2 with strong cipher suites).
  - Web User Interface (WebUI): **HTTPS with TLS 1.3** minimum.
- **Source Restriction:** Management interfaces must not be exposed to the public internet or general corporate subnets. Access is restricted exclusively to the Management Jump Box IP address range.

### 2.3 Prohibited and Insecure Protocols

No inbound or outbound traffic directly to/from the internet is allowed for legacy, unencrypted protocols. The following ports are strictly banned at the perimeter:

- **Port 23 (Telnet):** Unencrypted clear-text management.
- **Port 21 (FTP):** Clear-text credentials and data transfer.
- **Port 80 (HTTP):** Unencrypted web traffic (must be upgraded to HTTPS/443).
- **Port 445 (SMB):** High risk of exploitation (e.g., EternalBlue, ransomware propagation).

### 2.4 Rule Hygiene and Metadata Auditing

Every active rule in the firewall configuration must contain metadata for accountability. Rules missing any of the following fields will fail compliance:

1.  **Description:** A clear business justification for the rule.
2.  **Owner:** The specific team or individual responsible for the rule (e.g., `sec-ops`, `db-team`).
3.  **Expiration Date:** Temporary rules must have a defined lifecycle. Permanent rules must have a mandatory annual review date tag.

---

## 3. Compliance Verification Metrics

- **Compliant Rule:** Follows the metadata format and matches allowed ports/sources.
- **Critical Violation:** Presence of `any` keyword in inbound source or destination fields for sensitive zones.
