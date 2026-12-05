# MINOR PROJECT PROGRESS REPORT

## Secure File Storage with End-to-End Encryption

**Submitted by:** Madhavi Porte  
**Roll Number:** 2023UG1102  
**Programme:** B.Tech – Computer Science and Engineering  
**Institute:** Indian Institute of Information Technology, Ranchi  
**Project Domain:** Cryptography and Cloud Security  
**Academic Year:** 2026–2027

---

## 1. Introduction

Secure File Storage with End-to-End Encryption is a web-based application designed to protect users' files through encryption before storing them on a server.

In traditional file storage systems, files may be stored in readable form, which can create privacy and security risks if unauthorized people gain access to the storage system.

The proposed application encrypts files in the browser before uploading them. The server stores encrypted data and does not require access to the original file contents or encryption passwords.

The application also provides user authentication, secure key management, encrypted file storage, downloading and decryption functionality.

## 2. Objectives

The main objectives of this project are:

1. To develop a secure web-based file storage application.
2. To encrypt files before uploading them to the server.
3. To implement AES-256-GCM for file encryption.
4. To use PBKDF2 with SHA-256 for password-based key derivation.
5. To implement RSA-OAEP for secure encryption key management.
6. To ensure that the backend stores encrypted file data instead of readable original files.
7. To provide secure user authentication and file management.
8. To allow authorized users to download and recover their original files.

## 3. Technologies Used

| Component | Technology |
|---|---|
| Frontend | React.js, Vite |
| Backend | Node.js, Express.js |
| Database | MongoDB |
| Encryption | Web Crypto API |
| Symmetric Encryption | AES-256-GCM |
| Asymmetric Encryption | RSA-OAEP |
| Key Derivation | PBKDF2-SHA256 |
| Authentication | Google Sign-In, JWT |
| File Upload | Multer |
| Backend Hosting | Render |
| Frontend Hosting | Vercel |

## 4. System Implementation

### 4.1 User Authentication

User authentication has been implemented to provide controlled access to the application.

The system supports:
- User registration using email and password.
- Login and logout functionality.
- JWT-based authentication using an HttpOnly cookie.
- Google Sign-In using verified Google ID tokens.
- Linking an existing password-based account with its verified Google account.

### 4.2 File Encryption

File encryption is performed in the browser using the Web Crypto API.

The initial encryption format, SFS1, uses:
- AES-256-GCM encryption.
- PBKDF2 with SHA-256.
- 310,000 PBKDF2 iterations.
- A random 16-byte salt.
- A random 12-byte initialization vector (IV).

Encrypted files are stored using the custom `.sfs` file format.

### 4.3 RSA-Based Key Management

An RSA-OAEP key management mechanism has been implemented.

- RSA 2048-bit key pair is generated in the browser.
- The public key is stored on the server.
- The private key is encrypted using a key derived from the vault password.
- The encrypted private key is stored on the server.
- The private key is unlocked in browser memory when required.

### 4.4 Hybrid File Encryption (SFS2)

The SFS2 format uses hybrid encryption.

- A new random AES-256 key is generated for each file.
- The file is encrypted using AES-256-GCM.
- The AES key is wrapped using the user's RSA public key.
- During decryption, the RSA private key unwraps the AES key.

This approach allows individual files to use separate encryption keys while maintaining account-level key management.

### 4.5 File Storage and Management

The application supports:
- Uploading encrypted files.
- Displaying stored files.
- Showing file names, sizes and upload dates.
- Downloading encrypted files.
- Decrypting downloaded files.
- Recovering original file contents.

The backend validates encrypted file structures before accepting uploads.

### 4.6 Decryption Password Protection

An additional password verification flow has been implemented.

The application asks for the vault password every time the user initiates SFS2 decryption.

After the decryption operation, the unlocked private key is cleared from application memory using the implemented cleanup mechanism.

Incorrect passwords are rejected, and successful decryption recovers the original file.

## 5. Work Completed

The following work has been completed:

1. Frontend and backend project setup.
2. User registration and authentication.
3. Google Sign-In integration.
4. Existing account linking with verified Google email.
5. Browser-side AES-256-GCM encryption.
6. PBKDF2-based password key derivation.
7. Custom SFS1 encrypted file format.
8. RSA-OAEP key pair generation and management.
9. Hybrid encryption using the SFS2 format.
10. Encrypted file upload and storage.
11. Stored file listing.
12. Encrypted file download.
13. Original file decryption and recovery.
14. Vault password verification for each decryption.
15. Frontend and backend testing.
16. Deployment of the application using Vercel and Render.

## 6. Testing and Preliminary Results

The application has been tested locally and on the deployed website.

| Test Case | Result |
|---|---|
| User registration | Successful |
| Email/password login | Successful |
| User logout | Successful |
| Session persistence | Successful |
| Google account linking | Successful |
| Vault lock and unlock | Successful |
| File encryption | Successful |
| Encrypted file upload | Successful |
| Stored file listing | Successful |
| Encrypted file download | Successful |
| Correct password decryption | Successful |
| Incorrect password rejection | Successful |
| Repeated decryption password verification | Successful |
| Original file recovery | Successful |
| Dashboard access after logout | Successful |

Automated test results reported during development:

- Backend: 87/87 tests passed after Google account linking changes.
- Frontend: 44/44 tests passed after decryption password protection changes.
- Frontend lint: Passed.
- Frontend production build: Passed.

These results indicate that the implemented functionality is working in the tested environment.

## 7. Current Progress

The main application workflow has been implemented and deployed.

Users can register, log in, encrypt files in the browser, upload encrypted files, view stored files, download them and recover the original files through decryption.

The RSA-based key management and hybrid encryption mechanisms have also been implemented.

The application is currently using local file storage on the backend. The actual AWS S3 integration and production testing are still pending.

## 8. Challenges Faced

During development, the following challenges were addressed:

1. Implementing browser-side file encryption using the Web Crypto API.
2. Designing a custom encrypted file format.
3. Managing encryption keys securely.
4. Integrating AES-GCM encryption with RSA-OAEP key wrapping.
5. Handling incorrect passwords and decryption errors.
6. Maintaining secure authentication between frontend and backend.
7. Configuring cross-origin requests and authentication cookies during deployment.
8. Ensuring that existing encrypted files remain compatible after implementation changes.

## 9. Future Work

The following improvements are planned:

1. Complete and test AWS S3 cloud storage integration.
2. Improve long-term file storage reliability.
3. Perform additional security and performance testing.
4. Improve file management and user experience.
5. Add further security monitoring and access controls.
6. Evaluate the application under different file sizes and network conditions.

## 10. Conclusion

The project has successfully implemented the major components of a secure file storage application using browser-side encryption.

AES-256-GCM, PBKDF2-SHA256 and RSA-OAEP are used to provide file encryption and encryption key management.

The application allows users to securely upload, store, download and recover encrypted files. The major functionality has been tested locally and on the deployed application.

Further work will focus on cloud storage integration, reliability and additional security testing.