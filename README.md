# Secure File Storage with End-to-End Encryption

A web-based secure file storage application that encrypts files in the browser before uploading them to the backend. It uses AES-256-GCM, PBKDF2, RSA-OAEP and SHA-256 to provide file encryption, key management and integrity verification. The application also supports encrypted file sharing between registered users.

## Project Information

- **Project Domain:** Cryptography and Cloud Security
- **Frontend:** React.js, Vite
- **Backend:** Node.js, Express.js
- **Database:** MongoDB
- **Current Storage:** Backend Local Storage
- **Planned Storage:** AWS S3

## 1. Introduction

The main purpose of this project is to provide a secure way to store and share files over the internet.

In traditional file storage systems, files may be stored in readable form on the server. This can create privacy risks if unauthorized people gain access to the storage system.

In this application, files are encrypted in the browser before they are uploaded. The backend stores encrypted file data instead of the original readable files.

The application also provides user authentication, encryption key management, file integrity verification and secure file sharing.

## 2. Features

### User Authentication
- User registration and login.
- Logout and session restoration.
- Google Sign-In.
- JWT-based authentication using HttpOnly cookies.
- Existing account linking with verified Google accounts.

### File Encryption
- Browser-side file encryption using Web Crypto API.
- AES-256-GCM encryption.
- PBKDF2-SHA256 with 310,000 iterations.
- Random salt and initialization vector.
- Custom `.sfs` encrypted file format.

### RSA-Based Key Management
- RSA 2048-bit key pair generation.
- RSA-OAEP with SHA-256.
- Encrypted private-key storage using SFSK1.
- Vault password-based private key unlocking.
- Private key kept in browser memory while unlocked.

### Hybrid Encryption (SFS2)
- A fresh AES-256 key for every file.
- File encryption using AES-256-GCM.
- AES key wrapping using the user's RSA public key.
- Browser-side decryption using the user's private key.

### File Management
- Encrypted file upload and download.
- Stored file listing.
- File search and filtering.
- Sorting and pagination.
- File deletion.
- File activity records.
- Maximum file size of 20 MB.

### File Integrity Verification
- SHA-256 hash generation.
- Encrypted file integrity verification.
- Plaintext integrity verification after decryption.
- Download blocking when stored ciphertext does not match its recorded hash.

### Secure File Sharing (SFS3)
- Recipient lookup using registered email addresses.
- Recipient public-key fingerprint display.
- Encrypted key-envelope generation.
- Outgoing Shares management.
- Shared With Me page.
- Recipient-side decryption and download.
- Share revocation.
- Maximum 25 active shares per file.

SFS3 sharing works with SFS2 encrypted files. Existing SFS1 files are not supported by the current sharing workflow.

## 3. Technologies Used

| Component | Technology |
|---|---|
| Frontend | React.js, Vite |
| Backend | Node.js, Express.js |
| Database | MongoDB |
| Cryptography | Web Crypto API |
| Symmetric Encryption | AES-256-GCM |
| Asymmetric Encryption | RSA-OAEP |
| Key Derivation | PBKDF2-SHA256 |
| Integrity Verification | SHA-256 |
| Authentication | Google Sign-In, JWT |
| File Upload | Multer |
| Frontend Hosting | Vercel |
| Backend Hosting | Render |
| Planned Cloud Storage | AWS S3 |

## 4. Encryption Formats

### SFS1 – Password-Based Encryption

SFS1 uses a password to derive an encryption key through PBKDF2-SHA256. The file is then encrypted using AES-256-GCM.

### SFS2 – Hybrid Encryption

SFS2 generates a random AES-256 key for each file. The file is encrypted using AES-GCM, and the AES key is wrapped using the user's RSA public key.

### SFS3 – Secure File Sharing

SFS3 is used for sharing SFS2 files with another registered user. The sender's browser creates an encrypted envelope containing the file's AES key and file-binding information. The envelope is encrypted using the recipient's RSA public key.

The recipient uses their private key to recover the AES key and decrypt the original file.

## 5. System Architecture

The application follows a browser-to-backend architecture.

1. The user logs in through the React frontend.
2. The browser encrypts the selected file.
3. The encrypted file is uploaded to the Express backend.
4. The backend validates and stores the encrypted file.
5. MongoDB stores file metadata and user information.
6. During download, the browser verifies the file and decrypts it.
7. During sharing, the browser creates a recipient-specific encrypted key envelope.
8. The recipient decrypts the envelope and recovers the original file.

The backend does not receive the original plaintext file or vault password during the normal encryption and decryption workflow.

## 6. Security Implementation

The project includes the following security measures:

- Browser-side encryption before upload.
- HttpOnly authentication cookies.
- File ownership verification.
- Server-generated stored filenames.
- Input validation.
- Origin checking for protected requests.
- Rate limits on selected authentication and sharing APIs.
- SHA-256 integrity verification.
- Private key protection using a vault password.
- Encrypted key envelopes for file sharing.
- Temporary file cleanup on failed operations.

## 7. Testing

The latest reported automated test results are:

| Test | Result |
|---|---|
| Backend Tests | 151/151 Passed |
| Frontend Tests | 115/115 Passed |
| Frontend Lint | Passed |
| Production Build | Passed |

The main sharing workflow was also manually tested:

- New PDF upload using SFS2.
- Recipient lookup.
- Share creation.
- Shared file visibility in the recipient account.
- Recipient-side decryption.
- Original PDF download.

Real AWS S3 integration, live Google Sign-In testing and complete automated browser testing are still pending.

## 8. Current Deployment

**Frontend:** https://minor-project-green.vercel.app

**Backend:** https://minor-project-7ef7.onrender.com

The application is currently deployed using Vercel and Render.

The backend currently uses local file storage. The S3 storage driver has been implemented and tested with a fake in-memory client, but real AWS S3 bucket integration has not yet been completed.

## 9. Current Limitations

- Password-based registration does not currently verify email ownership.
- JWT logout clears the browser cookie, but a copied token can remain valid until expiry.
- Per-user storage quotas and dedicated upload/download limits are not implemented.
- There is no vault password recovery mechanism.
- Revocation cannot remove files already downloaded by recipients.
- The stored SHA-256 reference is maintained by the same backend.
- S3 integration has not yet been tested against a real AWS bucket.
- Complete browser UI and mobile viewport testing is pending.

## 10. Future Improvements

- Complete AWS S3 integration.
- Improve responsive UI for desktop and mobile.
- Add better storage management and monitoring.
- Perform additional security and performance testing.
- Improve account email verification.
- Add storage quotas and additional rate limits.
- Improve deployment reliability.

## 11. Conclusion

The project has developed from a basic file encryption application into a multi-user secure file storage and sharing system.

It currently supports password-based encryption, RSA-based key management, hybrid encryption, file integrity verification, user authentication and encrypted file sharing.

The main encryption, upload, download and sharing workflows have been implemented and tested. The next development stage will focus on improving the user interface and integrating real AWS S3 cloud storage.

---

**Project Status:** Core application and encrypted sharing implemented. UI improvements and real AWS S3 integration are the next development priorities.