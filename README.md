# SecureVault — Secure File Storage with End-to-End Encryption

**Application name:** SecureVault  
**Academic project title:** Secure File Storage with End-to-End Encryption  
**Project type:** B.Tech minor project

SecureVault is a web application I built for storing files in a safer way. The main idea is simple: the file is encrypted in the browser before upload. The server stores only the encrypted `.sfs` file, not the original file.

Registered users can also share an encrypted file with another SecureVault account.

---

## 1. Project Overview

SecureVault lets a user:

- create an account and log in,
- select a file (up to 20 MB) and encrypt it in the browser,
- upload only the encrypted bytes to the server,
- see, search, sort and download stored encrypted files,
- decrypt a file in the browser with the correct password or key,
- delete a stored file,
- share an encrypted file with another registered user,
- revoke a share later.

The browser does the encryption and decryption using the Web Crypto API. The backend is built with Node.js and Express. It handles accounts, file metadata, storage, integrity checks and sharing rules. MongoDB stores metadata and user records. Encrypted file bytes are stored in AWS S3 on the deployed backend. Local disk storage is also available for development and testing.

## 2. Problem Statement

In many simple file storage systems, the server keeps the actual file. If someone gets access to the server or storage, they may be able to read those files.

This project tries to reduce that risk. The file is encrypted on the user's device before upload, so the server only receives encrypted data.

## 3. Objectives

1. Encrypt files in the browser before upload using standard algorithms and the Web Crypto API.
2. Store only encrypted file bytes on the server or cloud storage.
3. Keep the user's password, private key and raw file encryption key out of network requests.
4. Provide user accounts with secure sessions (HttpOnly cookie) and optional Google Sign-In.
5. Provide a key vault so hybrid-encrypted files can be decrypted with RSA keys.
6. Detect modified or corrupted files using SHA-256 checks.
7. Allow secure sharing of encrypted files between registered users.
8. Provide a simple dashboard with light and dark themes.

## 4. Key Features

### Accounts and sessions
- Registration and login with email and password.
- Passwords are stored only as bcrypt hashes.
- Session token is stored in an HttpOnly cookie.
- Google Sign-In support using Google Identity Services. The client secret is not used.
- If `GOOGLE_CLIENT_ID` is empty, the Google button is hidden and Google sign-in is switched off.
- Logout clears the session cookie.

### Encryption and decryption in the browser
- **Password-based encryption (`SFS1`)**: AES-256-GCM with a key derived by PBKDF2-SHA256 (310,000 iterations and a random salt).
- **Hybrid encryption (`SFS2`)**: a random AES-256-GCM key for each file, wrapped with the user's RSA-OAEP 2048-bit public key.
- **Key vault**: RSA-OAEP 2048-bit key pair generated in the browser. The private key is stored on the server only as an encrypted `SFSK1` blob (PBKDF2-SHA256, 310,000 iterations, AES-256-GCM).
- A wrong password or a modified file fails the AES-GCM authentication check and shows a clear error.

### File management
- Upload any file up to 20 MB. Only the encrypted `.sfs` file is sent to the server.
- Real upload progress from browser upload events.
- File listing with search, type filter, sorting and pagination.
- Download of the encrypted `.sfs` file with an integrity check before saving.
- Decrypt and download the original file.
- Delete a stored file.

### Integrity checks
- The server computes SHA-256 of the encrypted bytes at upload and checks it again before download.
- The browser computes SHA-256 of the original file before encryption and checks it again after decryption.
- The browser also hashes downloaded bytes and compares them with the hash reported by the server.

### File sharing
- Sharing works for **SFS2** files.
- The sender looks up a recipient by exact email address.
- The recipient's public-key fingerprint is shown before sharing.
- The browser creates an encrypted key envelope (`SFS3`) for the recipient.
- Shared Files page shows received files and outgoing shares.
- The sender can revoke a share.

### Interface
- Dashboard with account totals, quick upload, recent activity and recent files.
- Pages: Dashboard, My Files, Upload Files, Shared Files, Security, Settings.
- Light theme by default, dark theme available, saved in the browser.
- Responsive layout with a sidebar on desktop and a slide-in menu on small screens.

## 5. Technology Stack

| Part | Technology |
|---|---|
| Frontend | React 19, Vite 8, React Router 7, plain CSS |
| Backend | Node.js (22 or newer), Express 5 |
| Database | MongoDB with Mongoose |
| Browser encryption | Web Crypto API (AES-256-GCM, RSA-OAEP, PBKDF2-SHA256, SHA-256) |
| Authentication | JWT in an HttpOnly cookie, bcrypt, Google Identity Services |
| File upload | Multer (temporary file) |
| Cloud storage | AWS S3 using `@aws-sdk/client-s3` |
| Local storage option | Server disk folder (`STORAGE_DIR`) |
| Tests | Node.js built-in test runner, Supertest, mongodb-memory-server |
| Frontend hosting | Vercel |
| Backend hosting | Render |

## 6. System Architecture

```mermaid
flowchart LR
    U[User] --> F[React frontend SecureVault]
    F --> B[Browser encryption in Web Crypto]
    B -->|encrypted .sfs bytes| A[Express API on Render]
    A -->|encrypted file bytes| S[(AWS S3 bucket or local folder)]
    A -->|metadata, hashes, share envelopes| M[(MongoDB)]
    F -->|HttpOnly session cookie| A
```

The browser does all encryption and decryption. The Express API receives only encrypted file bytes and metadata.

- **Encrypted file content** goes to the storage driver: an AWS S3 bucket when `STORAGE_DRIVER=s3`, or a local folder when `STORAGE_DRIVER=local`. Downloads are streamed back through the API.
- **Metadata** goes to MongoDB: user accounts, file details, activity rows and share records.

The server does receive some metadata in normal use: original file name, file size, MIME type, SHA-256 of the encrypted bytes, SHA-256 of the original file (sent by the browser), upload time, and on sharing the sender and recipient emails. It does not receive the original file contents, the encryption password, the vault password, the raw AES key or the unlocked private key.

## 7. Encryption and Decryption Workflow

All file encryption happens in the browser with the Web Crypto API before upload.

### Password-based encryption (`SFS1`)

1. The user selects a file and types a password (at least 8 characters).
2. The browser derives an AES-256-GCM key from the password with PBKDF2-SHA256 (310,000 iterations) and a random 16-byte salt.
3. The browser encrypts the file with AES-256-GCM and a random 12-byte IV.
4. The output is a `.sfs` file: a small `SFS1` header (version and original name, also authenticated), the salt, the IV and the ciphertext with its 16-byte tag.
5. To decrypt, the same password and salt rebuild the key. A wrong password or changed bytes fails the GCM check.

SFS1 does not need the key vault. It is used by "Encrypt & download copy" and by "Encrypt & upload" when the account has no key pair.

### Hybrid encryption (`SFS2`)

1. The account has an RSA-OAEP 2048-bit key pair. The browser creates it and stores only the public key on the server plus the private key encrypted as an `SFSK1` blob.
2. For each uploaded file, the browser makes a fresh random AES-256-GCM file key and encrypts the file with it.
3. The browser wraps that file key with the user's RSA public key.
4. The `.sfs` file holds an authenticated `SFS2` header (wrapped key, original name, MIME type, original size), the IV and the ciphertext with its tag.
5. To decrypt, the user enters the vault password. The browser downloads the encrypted private key blob, unlocks it in memory, unwraps the file key and decrypts the file. The private key is removed from memory after the operation.

In simple words: SFS1 uses a password to protect a file. SFS2 uses a random key for each file and protects that key with the user's RSA key pair. The private key is protected by a vault password. Normal uploads use SFS2 when the account has a key pair.

### Download and decrypt

1. The browser downloads the stored `.sfs` bytes. The browser hashes the bytes and compares that hash with the server's `X-Content-SHA256` header.
2. For SFS1, the browser asks for the file password. For SFS2, it asks for the vault password to unlock the private key for that one operation.
3. Decryption runs in the browser. If the original file's SHA-256 was recorded at upload, the browser checks the decrypted file against it.
4. The file is saved only when every check passes.

## 8. File Storage

The backend supports two storage drivers, selected with `STORAGE_DRIVER`:

| Driver | Where the encrypted bytes go | When to use |
|---|---|---|
| `local` (default) | A folder on the server (`STORAGE_DIR`, default `./uploads`) | Local development and automated tests |
| `s3` | A private AWS S3 bucket (`S3_BUCKET`, `S3_REGION`, `S3_PREFIX`) | The deployed backend |

Important points:

- The deployed backend uses **AWS S3**.
- Local storage is available for development and testing.
- Both drivers store the same encrypted `.sfs` bytes. The backend does not decrypt them.
- For S3, downloads are streamed through the API. No presigned URLs are used.
- The S3 driver supports optional settings from `.env.example`: `S3_PREFIX` (default `files`), `S3_SSE` (`AES256` or `aws:kms`, optional), `S3_MAX_ATTEMPTS`, and `S3_ENDPOINT` / `S3_FORCE_PATH_STYLE` for local S3-compatible test tools such as MinIO.
- AWS credentials are not stored in the repository or in `render.yaml`. The AWS SDK reads them from the environment or from an IAM role.
- The automated S3 tests use a fake in-memory S3 client. They do not touch a real bucket. Not every optional S3 setting has been tested against real AWS.

MongoDB keeps the file metadata: a random stored file name, original name, original size, encrypted size, MIME type, both hashes, upload date and owner user id. Activity rows keep action type, file name and time. Share rows keep file, owner, recipient, encrypted envelope, key fingerprint and status.

## 9. Secure File Sharing

Sharing works with **SFS2 files only**. SFS1 files do not have a wrapped file key, so they cannot be shared.

1. The sender opens Share on a stored file and types the recipient's exact email address.
2. The server returns the recipient's public key and fingerprint. No account list is exposed. An unknown email and an account without a key both give the same "not found" answer.
3. The sender enters the vault password. The browser downloads the encrypted file, checks its SHA-256, unlocks the private key for this one task, unwraps the file's AES key and builds an 81-byte `SFS3` payload (file id, ciphertext SHA-256 and AES key).
4. The browser encrypts that payload with the recipient's RSA public key and sends only the encrypted envelope to the server.
5. The server stores the envelope and the share row. It cannot read the envelope.
6. The recipient opens Shared Files, enters the vault password, and the browser checks that the share is active, opens the envelope with the recipient's private key, checks the payload against the file id and ciphertext hash, decrypts the file and verifies the original hash.
7. The sender can revoke a share. The recipient list and download path only accept active shares. A file can have at most 25 active shares.

## 10. Project Structure

```text
Minor-Project/
├── README.md
├── render.yaml                  Render blueprint for the backend
├── Backend/
│   ├── server.js                Starts the server after MongoDB connects
│   ├── app.js                   Express app: security, CORS, routes
│   ├── config/                  env.js, db.js, upload.js
│   ├── routes/                  auth, files, keys, users, shares, activities
│   ├── controllers/             request handlers
│   ├── middleware/              auth, validation, rate limits, origin check
│   ├── models/                  User, File, Share, Activity
│   ├── services/                storage drivers, activity, Google auth
│   ├── utils/                   SFS formats, hashes, validation
│   ├── tests/                   Node test files (in-memory DB, fake S3)
│   ├── .env.example
│   └── package.json
└── Frontend/
    ├── index.html
    ├── vercel.json              Sends all routes to index.html
    ├── src/
    │   ├── App.jsx              Routes
    │   ├── components/          layout, file manager, upload panel, dialogs
    │   ├── context/             AuthProvider, KeyProvider
    │   ├── pages/               Dashboard, Files, Upload, Shared, Security, Settings
    │   ├── services/            API calls
    │   ├── styles/              App.css, dashboard.css
    │   └── utils/               encryption, decryption, sharing, integrity
    ├── .env.example
    └── package.json
```

## 11. Local Installation and Setup

### Requirements

- Node.js 22 or newer (the backend requires Node 22+)
- MongoDB (local MongoDB or a MongoDB Atlas connection string)

### Backend setup

```bash
git clone <repository-url>
cd Minor-Project/Backend
npm install
cp .env.example .env
```

Edit `Backend/.env` and set at least `MONGODB_URI` and a long random `JWT_SECRET` (at least 32 characters). For simple local use, keep `STORAGE_DRIVER=local`.

Start the backend:

```bash
npm run dev
```

`npm run dev` uses nodemon. `npm start` runs `node server.js`. The default backend address is `http://localhost:3000`.

### Frontend setup

Open a second terminal:

```bash
cd Minor-Project/Frontend
npm install
cp .env.example .env
```

Edit `Frontend/.env` if needed. The default `VITE_API_URL=http://localhost:3000` works with the local backend.

Start the frontend:

```bash
npm run dev
```

Vite serves the app at `http://localhost:5173`. The backend default `CLIENT_ORIGIN` is `http://localhost:5173`, so no CORS change is needed for local use.

### Run checks

Frontend (from `Frontend/`):

```bash
npm test
npm run lint
npm run build
```

Backend (from `Backend/`). The tests use an in-memory MongoDB and a fake S3 client. They do not use your real database or real AWS bucket.

Git Bash / Linux / macOS:

```bash
STORAGE_DRIVER=local npm test
```

Windows PowerShell:

```powershell
$env:STORAGE_DRIVER="local"; npm test
```

The test helper also defaults to `STORAGE_DRIVER=local`. A machine with internet access is needed once so `mongodb-memory-server` can download its test MongoDB binary.

## 12. Environment Configuration

Copy each `.env.example` to `.env` and fill in your own values. Do not commit the real `.env` file. No real secret values are shown here.

### Backend (`Backend/.env`)

| Variable | Purpose |
|---|---|
| `NODE_ENV` | `development`, `production` or `test` |
| `PORT` | Port for the API (default `3000`) |
| `MONGODB_URI` | MongoDB connection string |
| `JWT_SECRET` | Long random secret for login tokens (at least 32 characters) |
| `JWT_EXPIRES_IN` | Session length (default `1d`) |
| `CLIENT_ORIGIN` | Comma-separated frontend origins allowed by CORS and origin checks |
| `GOOGLE_CLIENT_ID` | Public Google OAuth client ID (optional; empty switches Google sign-in off) |
| `COOKIE_SAME_SITE` | `lax` for local same-site use, `none` for cross-site deployment |
| `COOKIE_SECURE` | `false` locally, `true` when `COOKIE_SAME_SITE=none` |
| `STORAGE_DIR` | Folder for local storage (default `./uploads`) |
| `STORAGE_DRIVER` | `local` (default) or `s3` |
| `S3_BUCKET` | Private S3 bucket name (needed for `s3`) |
| `S3_REGION` | Bucket region, for example `ap-south-1` (needed for `s3`) |
| `S3_PREFIX` | Key prefix inside the bucket (default `files`) |
| `S3_SSE` | Optional S3 server-side encryption: `AES256` or `aws:kms` |
| `S3_MAX_ATTEMPTS` | Optional retry count for S3 calls (default `3`) |
| `S3_ENDPOINT` | Optional endpoint for S3-compatible test tools |
| `S3_FORCE_PATH_STYLE` | Optional path-style setting for test tools (default `false`) |

AWS credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optionally `AWS_SESSION_TOKEN`) are read by the AWS SDK from the environment or from an IAM role. They are not part of the example file.

### Frontend (`Frontend/.env`)

| Variable | Purpose |
|---|---|
| `VITE_API_URL` | Base URL of the backend API (no trailing slash) |
| `VITE_GOOGLE_CLIENT_ID` | Public Google OAuth client ID (optional; empty hides the Google button) |

`VITE_GOOGLE_CLIENT_ID` is public and should match the backend `GOOGLE_CLIENT_ID` value.

## 13. Testing

These are the automated test results from the final verification run:

| Check | Result |
|---|---|
| Frontend tests (`npm test`) | 115 passed, 0 failed, 0 skipped |
| Frontend lint (`npm run lint`) | Passed |
| Frontend production build (`npm run build`) | Passed |
| Backend tests (`STORAGE_DRIVER=local npm test`) | 151 passed, 0 failed, 0 skipped |
| Backend syntax checks (`node --check` on backend files) | Passed |

What the automated tests cover:

- **Frontend:** SFS1 encryption and decryption, wrong password handling, key pair generation, SFSK1 private key encryption, SFS2 hybrid encryption, SFS3 share envelopes and recipient decryption, integrity helpers, vault session handling, and upload format choice.
- **Backend:** registration, login, sessions, Google token verification (mocked in tests), file upload, listing, download, delete, key vault endpoints, activity records, SFS2 validation, integrity checks, S3 driver using a fake client, and sharing rules.

Manual checks and limits:

- A full browser click-through of every screen and every mobile size was not completed automatically.
- Live Google Sign-In with a real Google account has not been verified.
- Complete production browser testing has not been verified.
- Visual checks of the UI are still useful before final submission.

## 14. Deployment

| Service | URL | Notes |
|---|---|---|
| Frontend (Vercel) | https://minor-project-green.vercel.app | `Frontend/vercel.json` sends all paths to `index.html` so page reloads work with React Router routes |
| Backend (Render) | https://minor-project-7ef7.onrender.com | The deployed backend uses AWS S3 storage |

Deployment notes:

- The frontend is built from `Frontend/` with `npm run build`. Set `VITE_API_URL` to the Render backend URL and `VITE_GOOGLE_CLIENT_ID` if Google sign-in is needed.
- The backend runs from `Backend/` with `npm start`. Render needs `MONGODB_URI`, `JWT_SECRET`, `CLIENT_ORIGIN` (the Vercel URL), `COOKIE_SAME_SITE=none`, `COOKIE_SECURE=true`, and the storage settings in its dashboard.
- `render.yaml` keeps the S3 block commented out on purpose. The deployed service's actual storage settings are set in the Render dashboard. This is why the blueprint file itself keeps local storage defaults.
- The deployed backend uses AWS S3. Local storage is still available in the code for development and testing.
- The deployed backend health endpoint (`/api/health`) returned `{"status":"ok","storage":"s3"}` during the final verification.
- That health check and the frontend page load were checked. File upload/download against the production bucket or production database was not fully tested from a browser.

## 15. Security Limitations

SecureVault is a B.Tech academic project. It uses common security practices, but it should not be described as perfectly secure or production-ready.

- **Metadata is visible to the server.** The server can see account details, file names, sizes, types, upload times, hashes, recipient emails and activity records. It does not see file contents or passwords.
- **The integrity baseline is stored on the same backend.** The server computes and stores the encrypted-file SHA-256. The browser checks help detect corruption and tampering between upload and download, but they do not protect against a fully compromised server that changes both the file and its stored hash.
- **Password accounts do not verify email ownership.** A user can register with an email address they do not own.
- **Google Sign-In is implemented but not live-verified.** The code path exists and has automated tests with mock verification. A real Google account sign-in still needs manual testing.
- **Logout is cookie-based.** Clearing the cookie ends the browser session, but a copied token can remain valid until it expires (default 1 day).
- **The vault password cannot be recovered.** If it is lost, SFS2 files and shares cannot be decrypted.
- **Revoking a share is not retroactive.** A recipient who already downloaded and decrypted a copy still keeps that copy.
- **SFS1 files cannot be shared.** Only SFS2 files can be shared.
- **Limits:** 20 MB per original file and 25 active shares per file. There are no per-user storage quotas, password change flow or key rotation.
- **Local storage on free hosting is temporary.** This is why the deployed backend uses S3.
- **Browser testing is partial.** Automated tests cover the crypto logic and API, but not every screen and browser case.

## 16. Future Enhancements

- Email verification during registration.
- Account password change and a safe way to change the vault password.
- Key rotation and re-encryption of old files.
- Share expiry dates and share access notifications.
- Folder support and larger file support with chunked encryption.
- Per-user storage quotas and better rate limits.
- More complete automated browser tests across desktop and mobile screen sizes.
- More S3 production checks, such as KMS settings and lifecycle rules.
- Better monitoring and backup for metadata and files.

## 17. Project Status

The core application is implemented. This includes password login, optional Google Sign-In support, browser-side encryption, key vault, integrity checks, AWS S3 storage support in the backend, local storage support, and encrypted file sharing. The automated checks listed above passed. The deployed frontend and backend are online. The remaining work is mainly manual browser verification and the future improvements listed above.
