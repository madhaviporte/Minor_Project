# SecureVault — Secure File Storage with End-to-End Encryption

SecureVault is the application name. **Secure File Storage with End-to-End Encryption** is the academic project title for this B.Tech minor project.

SecureVault is a web application that encrypts files in the browser before they are uploaded. The server stores only the encrypted `.sfs` file. Registered users can also share an encrypted file with another account.

---

## 1. Project Overview

SecureVault lets a user:

- create an account and log in,
- select any file (up to 20 MB) and encrypt it in the browser,
- upload only the encrypted bytes to the server,
- list, search, sort and download the stored encrypted files,
- decrypt a file in the browser with the correct password or key,
- delete a stored file,
- share an encrypted file with another registered user,
- revoke a share later.

The browser does the encryption and decryption with the Web Crypto API. The backend (Node.js and Express) handles accounts, file metadata, moderation checks, storage and sharing rules. MongoDB stores metadata, and the encrypted file bytes are stored in AWS S3 (or on local disk during development).

## 2. Problem Statement

Most simple file storage systems keep files on the server in readable form. Anyone who gets access to the server or storage can read every file. A normal password on a file download link also does not protect the file once it is stored.

This project studies a simple way to reduce that risk: encrypt the file on the user's own device before it is uploaded, so the server only ever holds encrypted bytes that it cannot read.

## 3. Objectives

1. Encrypt files in the browser before upload using standard algorithms and the Web Crypto API.
2. Store only encrypted file bytes on the server and in cloud storage.
3. Keep the user's password, private key and raw file encryption key out of network requests.
4. Provide user accounts with secure sessions (HttpOnly cookie) and Google Sign-In (optional).
5. Provide a key vault so hybrid-encrypted files can be decrypted with RSA keys.
6. Detect modified or corrupted files with SHA-256 checks.
7. Allow secure sharing of encrypted files between registered users.
8. Provide a clear dashboard interface with light and dark themes.

## 4. Key Features

### Accounts and sessions
- Registration and login with email and password.
- Passwords stored only as bcrypt hashes.
- Session token stored in an HttpOnly cookie.
- Google Sign-In support (Google Identity Services). The client secret is not used. If `GOOGLE_CLIENT_ID` is empty, the button is hidden and Google sign-in is switched off.
- Logout clears the session cookie.

### Encryption and decryption in the browser
- Password-based encryption (`SFS1`): AES-256-GCM with a key derived by PBKDF2-SHA256 (310,000 iterations and a random salt).
- Hybrid encryption (`SFS2`): a random AES-256-GCM key for each file, wrapped with the user's RSA-OAEP 2048-bit public key.
- Key vault: RSA-OAEP 2048-bit key pair generated in the browser. The private key is stored on the server only as an encrypted `SFSK1` blob (PBKDF2-SHA256 310,000 iterations, AES-256-GCM).
- Wrong password or a modified file fails the AES-GCM authentication check and gives a clear error.

### File management
- Upload any file up to 20 MB. Only the encrypted `.sfs` file is sent to the server.
- Real upload progress (from the browser's upload events).
- Listing with search, type filter, sorting and pagination.
- Download of the encrypted `.sfs` file, integrity check before saving.
- Decrypt and download the original file.
- Delete a stored file.

### Integrity
- The server computes SHA-256 of the encrypted bytes at upload and checks it again before download.
- The browser computes SHA-256 of the original file before encryption and checks it again after decryption.
- The browser also hashes downloaded bytes and compares them with the hash the server reports.

### Sharing
- Look up a recipient by exact email address.
- Show the recipient's public-key fingerprint before sharing.
- Create an encrypted key envelope (`SFS3`) for the recipient.
- Received files page and outgoing shares page with revoke.

### Interface
- Dashboard with real account totals, quick upload, recent activity and recent files.
- Pages: Dashboard, My Files, Upload Files, Shared Files, Security, Settings.
- Light theme by default, dark theme available, saved in the browser.
- Responsive layout with a sidebar on desktop and a slide-in menu on small screens.

## 5. Technology Stack

| Part | Technology |
|---|---|
| Frontend | React 19, Vite 8, React Router 7, plain CSS |
| Backend | Node.js (22 or newer), Express 5 |
| Database | MongoDB with Mongoose |
| Encryption in browser | Web Crypto API (AES-256-GCM, RSA-OAEP, PBKDF2-SHA256, SHA-256) |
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

The browser does all encryption and decryption. The Express API receives only encrypted file bytes and metadata, and it stores them in two different places:

- **Encrypted file content** goes to the storage driver: an AWS S3 bucket when `STORAGE_DRIVER=s3`, or a local folder when `STORAGE_DRIVER=local`. Downloads are streamed back through the API, so the browser never gets direct bucket access.
- **Metadata** goes to MongoDB: user accounts, file details, activity rows and share records.

The server does receive some metadata in normal use: the original file name, file size, MIME type, the SHA-256 of the encrypted bytes (computed by the server), the SHA-256 of the original file (sent by the browser), upload time, and on sharing the sender and recipient emails. It never receives the original file contents, the encryption password, the vault password, the raw AES key or the unlocked private key.

## 7. Encryption and Decryption Workflow

All file encryption happens in the browser with the Web Crypto API before anything is uploaded. There are two encryption modes.

### Password-based encryption (`SFS1`) — simple and portable

1. The user selects a file and types a password (at least 8 characters).
2. The browser derives an AES-256-GCM key from the password with PBKDF2-SHA256 (310,000 iterations) and a random 16-byte salt.
3. The browser encrypts the file with AES-256-GCM and a random 12-byte IV.
4. The output is a `.sfs` file: a small `SFS1` header (version and original name, also authenticated), the salt, the IV and the ciphertext with its 16-byte tag.
5. To decrypt, the same password and salt rebuild the key. A wrong password or changed bytes fails the GCM check.

SFS1 does not need the key vault. It is used by "Encrypt & download copy" and by "Encrypt & upload" when the account has no key pair.

### Hybrid encryption (`SFS2`) — uses the user's key pair

1. The account has an RSA-OAEP 2048-bit key pair. The browser creates it and stores only the public key on the server plus the private key encrypted as an `SFSK1` blob.
2. For each uploaded file, the browser makes a fresh random AES-256-GCM file key and encrypts the file with it.
3. The browser wraps that file key with the user's RSA public key.
4. The `.sfs` file holds an authenticated `SFS2` header (wrapped key, original name, MIME type, original size), the IV and the ciphertext with its tag.
5. To decrypt, the user enters the vault password. The browser downloads the encrypted private key blob, unlocks it in memory, unwraps the file key and decrypts the file. The private key is removed from memory after the operation.

In simple words: SFS1 uses a password to protect a file. SFS2 uses a random key for each file and protects that key with the user's RSA key pair, which is itself protected by a vault password. Normal uploads use SFS2 when the account has a key pair.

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

- The deployed backend uses **AWS S3**. Its health endpoint (`/api/health`) returned `{"status":"ok","storage":"s3"}` in the final verification.
- Both drivers store exactly the same encrypted `.sfs` bytes. The backend does not decrypt them.
- For S3, downloads are streamed through the API. No presigned URLs are used.
- The S3 driver supports optional settings from `.env.example`: `S3_PREFIX` (default `files`), `S3_SSE` (server-side encryption, `AES256` or `aws:kms`, optional), `S3_MAX_ATTEMPTS`, and `S3_ENDPOINT` / `S3_FORCE_PATH_STYLE` for local S3-compatible test tools such as MinIO.
- AWS credentials are not stored in the repository or in `render.yaml`. The SDK reads them from the standard AWS environment or an IAM role.
- The automated S3 tests use a fake in-memory S3 client. They do not touch a real bucket. Not every optional S3 setting has been tested against real AWS.

MongoDB keeps the file metadata: a random stored file name, the original name, original size, encrypted size, MIME type, both hashes, upload date and the owner's user id. Activity rows keep the action type, file name and time. Share rows keep the file, owner, recipient, encrypted envelope, key fingerprint and status.

## 9. Secure File Sharing

Sharing works with **SFS2 files only**. SFS1 files have no wrapped file key and cannot be shared.

1. The sender opens Share on a stored file and types the recipient's exact email address.
2. The server returns the recipient's public key and fingerprint. No account list is exposed; unknown email and account-without-key both give the same "not found" answer.
3. The sender enters the vault password. The browser downloads the encrypted file, checks its SHA-256, unlocks the private key for this one task, unwraps the file's AES key and builds an 81-byte `SFS3` payload (file id, ciphertext SHA-256 and AES key).
4. The browser encrypts that payload with the recipient's RSA public key and sends only the encrypted envelope to the server.
5. The server stores the envelope and the share row. It cannot read the envelope.
6. The recipient opens Shared files, enters the vault password, and the browser checks the share is active, opens the envelope with the recipient's private key, checks the payload against the file id and ciphertext hash, decrypts the file and verifies the original hash.
7. The sender can revoke a share. The recipient list and download path only accept active shares. A file can have at most 25 active shares.

## 10. Project Structure

```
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

Requirements: Node.js 22 or newer (the backend needs 22+) and MongoDB (a local server or a MongoDB Atlas connection string). For the local S3 option, an AWS account is optional; local storage needs no AWS account.

Start the backend:

```bash
git clone <repository-url>
cd Minor-Project/Backend
npm install
cp .env.example .env
```

Edit `Backend/.env` and set at least `MONGODB_URI` and a long random `JWT_SECRET` (at least 32 characters). For simple local use, keep `STORAGE_DRIVER=local`. Then start it:

```bash
npm run dev
```

`npm run dev` uses nodemon. `npm start` runs `node server.js`. The default address is `http://localhost:3000`.

Start the frontend in a second terminal:

```bash
cd Minor-Project/Frontend
npm install
cp .env.example .env
```

Edit `Frontend/.env` if needed. The default `VITE_API_URL=http://localhost:3000` works with the local backend. Then start it:

```bash
npm run dev
```

Vite serves the app at `http://localhost:5173`. The backend's default `CLIENT_ORIGIN` is `http://localhost:5173`, so no change is needed locally.

Run frontend checks (from `Frontend/`):

```bash
npm test           # encryption and sharing unit tests
npm run lint       # eslint
npm run build      # production build into dist/
```

Run backend tests (from `Backend/`). The tests use an in-memory MongoDB and a fake S3 client, never your real database or bucket:

```bash
STORAGE_DRIVER=local npm test          # Git Bash, Linux or macOS
```

In Windows PowerShell, use:

```powershell
$env:STORAGE_DRIVER="local"; npm test
```

The test helper also defaults to `STORAGE_DRIVER=local`, so tests never use real AWS credentials. A machine with internet access is needed once so `mongodb-memory-server` can download its test MongoDB binary.

## 12. Environment Configuration

Copy each `.env.example` to `.env` and edit it. Never commit a `.env` file. The files below list every variable in the example files. No real values are shown here.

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

## 13. Testing

Results from the final verification run (automated tests only):

| Check | Result |
|---|---|
| Frontend tests (`npm test`) | 115 passed, 0 failed, 0 skipped |
| Frontend lint (`npm run lint`) | Passed |
| Frontend production build (`npm run build`) | Passed |
| Backend tests (`STORAGE_DRIVER=local npm test`) | 151 passed, 0 failed, 0 skipped |
| Backend syntax checks (`node --check` on backend files) | Passed |

What the tests cover:

- **Frontend:** SFS1 encryption and decryption, wrong password handling, key pair generation, SFSK1 private key encryption, SFS2 hybrid encryption, SFS3 share envelopes and recipient decryption, integrity helpers, vault session handling, upload format choice.
- **Backend:** registration, login, sessions, Google token verification, file upload, listing, download, delete, key vault endpoints, activity records, SFS2 validation, integrity checks, S3 driver using a fake client, and sharing rules.

Manual browser checks:

- A full browser click-through of every screen and every mobile size was not completed automatically. Visual checks of the redesigned pages are still recommended before submission.
- Live Google Sign-In with a real Google account has not been verified.

## 14. Deployment

| Service | URL | Notes |
|---|---|---|
| Frontend (Vercel) | https://minor-project-green.vercel.app | `Frontend/vercel.json` sends all paths to `index.html` so page reloads work with the React Router routes |
| Backend (Render) | https://minor-project-7ef7.onrender.com | Uses AWS S3 storage; health check at `/api/health` returned `{"status":"ok","storage":"s3"}` |

Deployment notes:

- The frontend is built from `Frontend/` with `npm run build`. Set `VITE_API_URL` to the Render backend URL and `VITE_GOOGLE_CLIENT_ID` if Google sign-in is wanted.
- The backend runs from `Backend/` with `npm start`. Render needs `MONGODB_URI`, `JWT_SECRET`, `CLIENT_ORIGIN` (the Vercel URL), `COOKIE_SAME_SITE=none`, `COOKIE_SECURE=true`, and the storage settings set in its dashboard. `render.yaml` lists the required variables; secrets are entered in the Render dashboard.
- `render.yaml` keeps the S3 block commented out on purpose. The deployed service's actual settings are in the Render dashboard, which is why the blueprint file itself uses local storage defaults.
- The audit only checked the deployed frontend page and the backend health endpoint. It did not upload or download files against the production bucket or database.

## 15. Security Limitations

SecureVault is a B.Tech academic project. It follows good basic practices, but it is not claimed to be perfectly secure, anonymous or production-grade.

- **Metadata is visible to the server.** The server sees account details, file names, sizes, types, upload times, hashes, recipient emails and activity records. It does not see file contents or passwords.
- **The integrity baseline lives on the same backend.** The server computes and stores the encrypted-file SHA-256. If the server itself were compromised, that reference could also be changed. The browser-side checks catch corruption and tampering between upload and download, not a malicious server that rewrites both.
- **Password accounts do not verify email ownership.** Anyone can register with an email address they do not own.
- **Google Sign-In is implemented but not live-verified.** The code path exists and has automated tests with mock verification. A real Google account sign-in still needs manual testing.
- **Logout is cookie-based.** Clearing the cookie ends the browser session, but a copied token can stay valid until it expires (default 1 day).
- **The vault password cannot be recovered.** If it is lost, SFS2 files and shares cannot be decrypted.
- **Revoking a share is not retroactive.** A recipient who already downloaded and decrypted a copy keeps that copy.
- **SFS1 files cannot be shared.** Only SFS2 files can be shared.
- **Limits:** 20 MB per original file, 25 active shares per file. There are no per-user storage quotas and no password change or key rotation.
- **Local storage on free hosting is temporary.** The deployed backend uses S3 for this reason.
- **Browser verification is partial.** Automated tests cover the crypto logic and API, not every screen.

## 16. Future Enhancements

- Email verification at registration.
- Account password change and a safe way to change the vault password (re-encrypt the private key).
- Key rotation and re-encryption of old files.
- Share expiry dates and share access notifications.
- Folder support and larger file support with chunked encryption.
- Per-user storage quotas and more granular rate limits.
- Complete automated browser tests across desktop and mobile screen sizes.
- More S3 production checks, such as KMS encryption and lifecycle rules.
- Better monitoring and backup for metadata and files.

---

**Project Status:** Core application, key vault, integrity checks, AWS S3 storage support and encrypted file sharing are implemented and covered by automated tests. The deployed frontend and backend are online. Remaining work is mainly manual browser verification and the future enhancements above.
