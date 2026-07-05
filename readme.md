# MediChain E-MedicVault Audit & Secure Refactoring

>Created by Ahmad Nabil bin Ahmad Nazril (B23CS0020)

This repository contains the forensic audit and secure refactoring of the **MediChain E-MedicVault** system. This project was developed as part of the **SECR4483 Secure Programming** course to remediate critical security vulnerabilities found in a legacy PHP medical records system.

## 🛡️ Project Overview
The MediChain E-MedicVault previously suffered from a cascading security failure, where a single SQL injection vulnerability propagated through the system to expose sensitive patient data, compromise staff credentials, and allow for dosage tampering.

This audit report and refactoring effort document the transition from a vulnerable system to one that enforces structural security at the interpreter and protocol level, ensuring compliance with the **PDPA 2010**.

## 🚀 Key Refactoring Highlights
The system has been refactored to prioritize **Defense in Depth**:

* **Data/Command Separation:** Replaced insecure SQL concatenation with **PDO Prepared Statements** to eliminate SQL Injection.
* **Context-Aware Output Encoding:** Implemented `htmlspecialchars()` at all sinks to mitigate Reflected XSS.
* **Authentication Hardening:** Migrated from insecure MD5 hashing to **Argon2id** with constant-time comparison to prevent offline cracking.
* **Cryptographic Upgrades:** Replaced AES-128-ECB with **AES-256-GCM (AEAD)**, providing both confidentiality and integrity, with keys externalized to runtime environment variables.
* **Input Validation:** Upgraded length constraints from byte-counting to code-point counting (`mb_strlen`) to prevent buffer/memory exhaustion.

## 🧪 Forensic Validation
Operational health is verified through an automated **PHPUnit** testing suite. The suite simulates malicious payload injection and validates that the system correctly traps exceptions (such as AEAD tag mismatches) without crashing the interpreter.

```bash
# Run the test suite
./vendor/bin/phpunit tests/VaultTest.php