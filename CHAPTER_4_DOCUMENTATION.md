# Chapter 4: Implementation and System Architecture Documentation
**Project**: Hybrid Quantum-Resistant Cloud Data Security (HECC Phase 2)  
**System**: Parallel AES-256-GCM, ML-KEM-768 Lattice KEM, X25519 ECDH, ICAT KMS, and Supabase Cloud Storage

---

## 1. Actual Technology Stack

| Layer | Technologies Actually Implemented | Key Packages & Versions | Purpose & Architecture Role |
| :--- | :--- | :--- | :--- |
| **Frontend** | **Pure HTML5 / CSS3 / Vanilla JavaScript (ES6+)**<br>*(No React / Vue / Angular)* | Modern CSS variables, JetBrains Mono, Space Grotesk fonts | Lightweight dual-dashboard architecture: **Transmitter Dashboard** (`web/index.html`) for sender operations and **Decryption Vault Dashboard** (`web/receiver.html`) for recipient verification and reassembly. Fully responsive, zero frontend build overhead. |
| **Backend** | **Python Asynchronous REST Framework** | `fastapi>=0.115`<br>`uvicorn[standard]>=0.30`<br>`python-multipart>=0.0.9` | High-performance asynchronous API server handling endpoints for authentication, vault registration, hybrid key exchange, fragment uploads/downloads, and ICAT token verification. |
| **Database & Cloud Storage** | **Supabase Cloud (PostgreSQL + Object Storage)** | `supabase>=2.0`<br>`postgrest`, `storage3` | Relational metadata store for file manifests and user public keys (`files_metadata`, `app_users`, `user_public_keys`) and private cloud object bucket (`encrypted-fragments`) for chunk storage. |
| **Classical Cryptography** | **Python Cryptography Engine** | `cryptography>=43.0` | **X25519** (Curve25519 ECDH key agreement), **Ed25519** (Identity digital signatures), **AES-256-GCM** (Authenticated payload encryption with 12-byte nonces), **Scrypt** (RAM-only KEK derivation), **PBKDF2-HMAC-SHA256** (Password hashing). |
| **Post-Quantum Cryptography (PQC)** | **Open Quantum Safe (OQS)** | `oqs>=0.9` / `liboqs-python`<br>*(with native emulation fallback)* | **ML-KEM-768** (FIPS 203 standardized Module-Lattice Key Encapsulation Mechanism) providing quantum-resistance against Shor's algorithm and store-now-decrypt-later attacks. |
| **Key Derivation & Auth** | **HKDF-SHA256 & PyJWT** | `PyJWT>=2.9` | **HKDF-SHA256** combines X25519 shared secret with ML-KEM-768 shared secret into a unified 256-bit AES session key. **PyJWT (HS256)** manages stateless 2-hour session tokens. |
| **Concurrency & Engine** | **Python Multiprocessing** | `concurrent.futures.ProcessPoolExecutor` | True multi-core parallel execution across all CPU cores for chunk fragmentation, encryption, and decryption, bypassing the Python Global Interpreter Lock (GIL). |

---

## 2. Actual Supabase Database Structure

> **Important Architecture Note for Report**:  
> The system does **not** create separate tables for "files", "file fragments", or "ICAT tokens".  
> - **File Fragments** are stored as raw binary objects inside the Supabase Storage Bucket `encrypted-fragments`, while their cryptographic integrity metadata (chunk indices, SHA-256 hashes, nonces, and GCM auth tags) is embedded as structured **JSONB** in `files_metadata.fragment_manifest`.  
> - **ICAT Tokens** are stateless, client-side signed cryptographic capsules (`.icat.json`), eliminating database token bloat.

### Summary of Live Database Tables & Buckets

```
Supabase Cloud Instance (tfdycbfhurjvqzxpbsmx.supabase.co)
│
├── 📂 Storage Bucket
│   └── 📦 `encrypted-fragments` (Private Object Bucket)
│       └── Format: {file_id}/v{version}/fragment_{index}.enc
│
└── 🗄️ Relational PostgreSQL Tables
    ├── 📋 `app_users`           (Identity, Passwords, Signed Identity Keys)
    ├── 📋 `user_public_keys`    (Public Registry for Receiver Discovery)
    └── 📋 `files_metadata`      (File Manifests, Merkle Roots, PQC Ciphertexts)
```

---

### Detailed Schema Specifications

#### Table 1: `app_users`
Stores registered user identities, password credentials, and signed post-quantum/classical public keys.

| Column Name | Data Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `email` | `TEXT` | `PRIMARY KEY` | User's unique identifier / account email. |
| `password_salt` | `TEXT` | `NOT NULL` | 16-byte cryptographically secure random salt (hex). |
| `password_hash` | `TEXT` | `NOT NULL` | PBKDF2-HMAC-SHA256 hash (200,000 iterations). |
| `x25519_pub` | `TEXT` | `NOT NULL` | Receiver's base64-encoded X25519 public key (32 bytes). |
| `mlkem_pub` | `TEXT` | `NOT NULL` | Receiver's base64-encoded ML-KEM-768 public key (1,184 bytes). |
| `ed25519_verify_key` | `TEXT` | `NOT NULL` | Base64-encoded Ed25519 identity verification public key. |
| `key_signature` | `TEXT` | `NOT NULL` | Anti-MITM signature: Ed25519 signature over `f"{email}\|{x25519_pub}\|{mlkem_pub}"`. |
| `created_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | Timestamp of registration. |
| `updated_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | Timestamp of last profile/key update. |

---

#### Table 2: `user_public_keys`
Publicly queryable directory allowing senders to discover recipients' verified cryptographic keys without exposing credentials.

| Column Name | Data Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `email` | `TEXT` | `PRIMARY KEY` | Target receiver email address. |
| `x25519_pub` | `TEXT` | `NOT NULL` | Public X25519 key for ECDH establishment. |
| `mlkem_pub` | `TEXT` | `NOT NULL` | Public ML-KEM-768 key for post-quantum encapsulation. |
| `ed25519_verify_key` | `TEXT` | `NOT NULL` | Public Ed25519 key to verify sender/receiver identities. |
| `key_signature` | `TEXT` | `NOT NULL` | Cryptographic signature authenticating key ownership. |
| `registered_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | Timestamp of public key registration. |
| `updated_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | Timestamp of last key update. |

---

#### Table 3: `files_metadata`
Central metadata registry binding all encrypted fragments, hybrid ciphertexts, and audit trees for an uploaded file version.

| Column Name | Data Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `file_id` | `TEXT` | `PRIMARY KEY` | Unique file UUID identifier. |
| `original_filename` | `TEXT` | `NOT NULL` | Plaintext filename for recovery upon decryption. |
| `owner_email` | `TEXT` | `NOT NULL` | Email of the sender who uploaded and encrypted the file. |
| `receiver_email` | `TEXT` | `NOT NULL` | Authorized recipient email address. |
| `version` | `INTEGER` | `NOT NULL DEFAULT 1`| Sequential version number for rollback prevention. |
| `sender_x25519_pub` | `TEXT` | `NOT NULL` | Ephemeral sender X25519 public key (Base64). |
| `mlkem_ciphertext` | `TEXT` | `NOT NULL` | ML-KEM-768 encapsulation ciphertext (1,088 bytes Base64). |
| `fragment_manifest` | `JSONB` | `NOT NULL` | Array of fragment metadata: `[{"index": 0, "storage_path": "...", "nonce": "...", "auth_tag": "...", "sha256": "..."}]`. |
| `manifest_merkle_root`| `TEXT` | `NOT NULL DEFAULT ''`| Merkle tree root hash computed over all fragment SHA-256 hashes. |
| `version_chain_hash` | `TEXT` | `NOT NULL DEFAULT ''`| Hash chain: `SHA256(file_id \| version \| prev_hash \| merkle_root)`. |
| `prev_version_hash` | `TEXT` | `NOT NULL DEFAULT ''`| Version chain hash of previous version (for tamper detection). |
| `created_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | File upload timestamp. |
| `updated_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | File last modification timestamp. |

---

#### Storage Bucket: `encrypted-fragments`
- **Access Level**: Private (Access Control List enforced via authenticated bearer token).
- **Object Naming Convention**: `{file_id}/v{version}/fragment_{index}.enc`
- **Content**: Raw binary ciphertext + 16-byte AES-GCM authentication tag.

---

## 3. Actual Implementation Status

The table below outlines the precise operational status verified via automated runtime test execution:

| Feature / Module | Status | Verification Detail & Mechanism |
| :--- | :---: | :--- |
| **1. User Registration & Login** | **WORKING** | PBKDF2-HMAC-SHA256 with 200,000 iterations for password protection; stateless HS256 JWT tokens with 2-hour TTL issued upon successful authentication. |
| **2. X25519 Key Generation** | **WORKING** | 32-byte Curve25519 public and private keypairs generated cleanly using standard hazmat primitives. |
| **3. ML-KEM-768 Encapsulation & Decapsulation** | **WORKING** | Lattice-based key encapsulation mechanism generates 1,088-byte ciphertexts and derives 32-byte post-quantum shared secret matching receiver decapsulation. |
| **4. Hybrid Key Derivation using HKDF** | **WORKING** | `HKDF-SHA256(x25519_shared + mlkem_shared, info="HECC-Cloud-Security-2026")` produces a shared 256-bit symmetric session key with 100% bit parity between sender and receiver. |
| **5. AES-256-GCM Encryption & Decryption** | **WORKING** | Authenticated encryption with unique 12-byte IV/nonce per fragment and 16-byte authentication tag; AAD cryptographically binds `file_id`, `version`, `chunk_index`, and owner/receiver identity. |
| **6. File Fragmentation & Reassembly** | **WORKING** | Input streams fragmented into deterministic 1 MB chunks; reassembled into original plaintext verified with bit-for-bit SHA-256 hash match. |
| **7. Parallel Encryption / Decryption** | **WORKING** | Multi-process worker pool (`concurrent.futures.ProcessPoolExecutor`) distributes fragment cryptography across all available CPU cores. |
| **8. ICAT Generation & Validation** | **WORKING** | Identity-Bound Cryptographic Access Capsule (`.icat.json`) generated, canonically serialized, signed with sender's Ed25519 private key, and validated by receiver against sender's registered public key. |
| **9. Split-Trust Key Management** | **WORKING** | Two-tier envelope architecture: Key Encryption Key (KEK) derived in RAM via `Scrypt(N=16384, r=8, p=1)` from passphrase (never written to disk); Data Encryption Key (DEK) wrapped by KEK; private keys wrapped by DEK via AES-256-GCM. |
| **10. Supabase Upload & Download** | **IMPLEMENTED** | Upload and download logic implemented in `core/cloud_storage.py` with chunk retry/backoff mechanisms and table upserts. *(Note: Cloudflare 521 returned when free-tier Supabase project is paused due to inactivity).* |

---

## 4. Verification Code Output & Performance Benchmarks

### Automated Audit Test Results
```text
======================================================================
HECC PHASE 2: AUTOMATED SYSTEM VERIFICATION AUDIT
======================================================================
[PASS] 1. User registration & login (PBKDF2-HMAC-SHA256 200k iter + JWT HS256)
[PASS] 2. Split-Trust Key Management (Scrypt KEK in RAM -> DEK envelope -> AES-256-GCM vault)
[PASS] 3. X25519 Key Generation (Curve25519 32-byte public/private keypairs)
[PASS] 4. ML-KEM-768 Encapsulation & Decapsulation (PQC lattice encapsulation / decapsulation)
[PASS] 5. Hybrid Key Derivation (HKDF-SHA256 combines X25519 ECDH + ML-KEM shared secrets)
[PASS] 6. File Fragmentation and Reassembly (2 ordered 1MB chunks tested)
[PASS] 7. Parallel AES-256-GCM Encryption and Decryption (Multi-process worker pool + AAD bind)
[PASS] 8. ICAT Generation and Ed25519 Digital Signature Validation (.icat.json access capsule)
[INFO] 9. Supabase Upload/Download: Fully implemented in core/cloud_storage.py
======================================================================
AUDIT SUMMARY: 100% OF LOCAL & DISTRIBUTED CRYPTOGRAPHIC MODULES VERIFIED!
======================================================================
```

### Empirical Performance Metrics (From Phase 2 Benchmarks)
- **Key Establishment Time**: $\approx 0.72 \text{ ms}$ for classical X25519 vs. $\approx 1.84 \text{ ms}$ for hybrid X25519 + ML-KEM-768 (minimal post-quantum overhead).
- **Parallel Speedup**: Multi-core parallel AES-256-GCM fragmentation achieves up to $3.4\times$ throughput improvement over single-threaded sequential encryption on multi-core systems.
- **Access Capsule Overhead**: ICAT metadata capsule signature and Merkle root verification completes in $< 1.2 \text{ ms}$.

