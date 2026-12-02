# Secure File Storage

A small full-stack web application where each registered user gets a private
space for encrypted files.

Files are encrypted **in the browser** before they are uploaded, so the server
only ever stores encrypted bytes. The server never receives your file contents,
your encryption password or your encryption key, and it has no way to decrypt
anything.

Each user has an account and can only see, download and delete their own files.
PostgreSQL/MySQL are not used - the project uses **MongoDB** for accounts and
file metadata, and the encrypted files themselves are stored on disk.

---

## Features

### Accounts

- Registration with name, email and password
- **Google Sign-In** next to the email/password login
- Login and logout
- Passwords hashed with **bcrypt** (12 rounds) - plain passwords are never stored
- Session handled with a **JWT in an HttpOnly cookie** (JavaScript cannot read it)
- Protected pages and protected APIs
- Duplicate email check and clear validation messages
- Login and registration rate limiting
- Dark theme by default, with a light theme switch

### Files

- Encrypt any file type in the browser (AES-256-GCM, PBKDF2 key derivation)
- Upload only the encrypted `.sfs` file
- Per-user file list with search, file-type filter, sorting and pagination
- Dashboard with your name, number of stored files and encrypted storage used
- Download the encrypted `.sfs` file, or download and decrypt it in one step
- Delete a file (with confirmation) - the database record and the stored file are
  both removed
- Original filename and content restored after decryption
- Empty states, loading states and clear success/error messages
- 20 MB limit per upload, checked in the browser and on the server

### Security

- Only the owner can list, download or delete a file (checked against the
  session user, never against a user id sent by the browser)
- Another user's file answers `404 File not found.` so ids cannot be probed
- ObjectId validation on every file id, plus a strict storage-path check
- Uploaded files must start with the real SFS1 header, not just end in `.sfs`
- Helmet security headers, CORS allowlist, origin check for writes (CSRF),
  JSON body limit, Multer size limit
- Passwords and password hashes never appear in API responses or logs

---

## Technology stack

| Part | Technology |
| --- | --- |
| Frontend | React 19, Vite, React Router, plain CSS |
| Backend | Node.js, Express 5, Multer |
| Database | MongoDB with Mongoose |
| Auth | bcrypt, JSON Web Tokens in HttpOnly cookies, express-rate-limit, Google Identity Services |
| Encryption | Browser Web Crypto API: AES-256-GCM + PBKDF2-SHA-256 (310,000 iterations) |

No UI framework and no state library - just React and CSS.

---

## How the project works

### Upload

1. The user selects a file and types an encryption password.
2. The browser reads the file as raw bytes.
3. PBKDF2 derives a 256-bit key from the password and a fresh random salt.
4. AES-256-GCM encrypts the bytes with a fresh random IV.
5. The browser builds the `.sfs` file (header + salt + IV + ciphertext + tag).
6. Only that `.sfs` file is uploaded, together with its display name, original
   size and MIME type.
7. The server checks the login session, verifies the SFS1 header, saves the
   encrypted bytes under a random name and stores the metadata in MongoDB.

The original file and the password never leave the browser.

### Download and decrypt

1. The user clicks **Download** (saves the encrypted `.sfs`) or **Decrypt**.
2. The server checks the session and that the file belongs to this user.
3. The encrypted bytes are sent to the browser.
4. The browser reads the SFS1 header, salt, IV and ciphertext.
5. It derives the key from the entered password and decrypts with AES-GCM.
6. AES-GCM authentication fails on a wrong password or modified data, so a clear
   error is shown and **nothing** is downloaded.
7. On success the original filename (stored inside the encrypted header) and the
   original content are restored.

There is no decryption code on the server, by design.

### Accounts

- Register/login return a JWT in an HttpOnly cookie (`sfs_session`).
- The frontend calls `GET /api/auth/me` on load to restore the session.
- Every file route runs `requireAuth` first, then filters by `req.userId`, which
  comes only from the verified token.

### Google Sign-In

1. The login and registration pages load Google Identity Services from Google.
2. Google shows its own account picker and gives the browser a signed **ID
   token**. No client secret and no redirect URI are involved.
3. The browser posts that token to `POST /api/auth/google`.
4. The backend fetches Google's public signing keys (5 second timeout), then
   checks the token's signature, issuer, audience and expiry with
   `google-auth-library`. It also requires `email_verified === true`.
5. A known `googleId` logs the user in. An unused email creates an account with
   no password. An email that already belongs to a password account is refused
   with **409** - Google accounts are never linked automatically.
6. The same `sfs_session` HttpOnly JWT cookie is set, so every other route works
   exactly as before.

Google Sign-In only replaces the *account* login. It has nothing to do with file
encryption: the vault password and the RSA private key still never leave the
browser.

---

## Encryption details

| Item | Value |
| --- | --- |
| Cipher | AES-256-GCM |
| Key derivation | PBKDF2, SHA-256, 310,000 iterations |
| Salt | 16 random bytes per file |
| IV | 12 random bytes per file |
| Authentication tag | 16 bytes (GCM) |
| Header | `SFS1` + version byte + 2-byte name length + original name |

The header is passed to AES-GCM as *additional authenticated data*, so changing
the stored filename or version makes decryption fail instead of returning a
corrupted file.

`.sfs` layout:

```text
"SFS1" | version(1) | name length(2, big-endian) | original name (UTF-8)
       | salt(16) | iv(12) | ciphertext + GCM tag(16)
```

Files created by the older version of this project (no header, salt + IV +
ciphertext) can still be decrypted by the browser. The `.sfs` format and all
cryptographic parameters are unchanged from the previous version.

---

## Project structure

```text
Minor-Project/
├── Backend/
│   ├── app.js                     Express app (middleware, routes)
│   ├── server.js                  start: connect MongoDB, then listen
│   ├── config/
│   │   ├── env.js                 all environment values, validated at startup
│   │   ├── db.js                  Mongoose connection
│   │   └── upload.js              Multer storage, 20 MB limit, .sfs filter
│   ├── models/
│   │   ├── User.js                name, email, bcrypt hash, googleId
│   │   └── File.js                file metadata, owner, indexes
│   ├── controllers/
│   │   ├── authController.js      register, login, googleLogin, logout, me
│   │   └── fileController.js      upload, list, download, delete (owner-checked)
│   ├── middleware/
│   │   ├── auth.js                requireAuth (JWT cookie)
│   │   ├── originCheck.js         CSRF origin check for POST/DELETE
│   │   ├── rateLimit.js           login and registration limiters
│   │   ├── validateEncryptedFile.js  checks the real SFS1 header
│   │   └── errorHandler.js        JSON 404 + central error handler
│   ├── routes/
│   │   ├── authRoutes.js
│   │   └── fileRoutes.js
│   ├── services/
│   │   ├── googleAuth.js          Google ID token check (keys, then token)
│   │   ├── storageService.js      driver facade: commit, stream, delete, cleanup
│   │   └── storage/
│   │       ├── storageName.js     the only allowed stored name (uuid.sfs)
│   │       ├── localDriver.js     encrypted files on disk (default)
│   │       └── s3Driver.js        private S3 bucket, streamed downloads
│   ├── utils/
│   │   ├── authToken.js           JWT sign/verify + cookie options
│   │   ├── validation.js          input validation and name cleanup
│   │   └── sfsFormat.js           SFS1 header constants and check
│   ├── tests/
│   │   ├── helpers.js             test database, SFS builder, decryptor
│   │   ├── auth.test.js
│   │   ├── googleAuth.test.js
│   │   └── files.test.js
│   ├── uploads/                   encrypted .sfs files (git-ignored)
│   ├── .env.example
│   └── package.json
│
├── Frontend/
│   ├── src/
│   │   ├── App.jsx                routes
│   │   ├── main.jsx
│   │   ├── context/
│   │   │   ├── authContext.js     context object + useAuth hook
│   │   │   └── AuthProvider.jsx   session loading, login, logout
│   │   ├── pages/
│   │   │   ├── Login.jsx
│   │   │   ├── Register.jsx
│   │   │   ├── Dashboard.jsx
│   │   │   ├── FilesPage.jsx
│   │   │   └── NotFound.jsx
│   │   ├── components/
│   │   │   ├── AppHeader.jsx      navigation, user chip, logout
│   │   │   ├── Layout.jsx
│   │   │   ├── ProtectedRoute.jsx
│   │   │   ├── AuthCard.jsx
│   │   │   ├── GoogleSignInButton.jsx  Google Identity Services button
│   │   │   ├── UploadPanel.jsx    encrypt & upload, decrypt, optional actions
│   │   │   ├── FileManager.jsx    search, sort, list, pagination
│   │   │   ├── DecryptDialog.jsx  password prompt for one stored file
│   │   │   ├── FileSelector.jsx
│   │   │   ├── PasswordInput.jsx
│   │   │   ├── FileActions.jsx
│   │   │   ├── ThemeToggle.jsx
│   │   │   └── Icon.jsx
│   │   ├── services/
│   │   │   ├── api.js             fetch wrapper (cookies, JSON, errors)
│   │   │   ├── authService.js
│   │   │   └── fileService.js
│   │   ├── utils/
│   │   │   ├── fileEncryption.js  encryption / decryption (unchanged)
│   │   │   ├── fileEncryption.test.js
│   │   │   ├── downloadFile.js
│   │   │   ├── fileType.js
│   │   │   └── formatFileSize.js
│   │   └── styles/App.css         light + dark theme
│   ├── .env.example
│   ├── vercel.json                SPA rewrites
│   └── package.json
│
├── render.yaml                    Render blueprint for the backend
└── README.md
```

---

## Database setup

The project needs a MongoDB database. Two options:

### Option A - MongoDB Atlas (no local install, works for deployment)

1. Create a free cluster at <https://www.mongodb.com/atlas>.
2. Create a database user (username + password).
3. Under *Network Access*, allow your IP address (or `0.0.0.0/0` for a quick test).
4. Copy the connection string (*Connect → Drivers*), for example:
   `mongodb+srv://USER:PASSWORD@cluster0.xxxxx.mongodb.net/secure_file_storage`
5. Put it in `Backend/.env` as `MONGODB_URI`.

### Option B - MongoDB installed locally

1. Install MongoDB Community Server and start it (it listens on
   `mongodb://127.0.0.1:27017` by default).
2. Keep `MONGODB_URI=mongodb://127.0.0.1:27017/secure_file_storage`.

The database and its collections are created automatically on first use.

Collections:

- `users` - `name`, `email` (unique), `password` (bcrypt hash, absent for a
  Google account), `googleId` (unique, sparse), timestamps
- `files` - `userId`, `originalName`, `storedName` (unique), `fileSize`,
  `encryptedFileSize`, `mimeType`, `uploadDate`, timestamps

Indexes: unique `email`, unique **sparse** `googleId`, unique `storedName`,
`userId`, `uploadDate`, and compound `{ userId, uploadDate }` /
`{ userId, originalName }` for the list and search queries.

### Database indexes

`server.js` awaits `User.init()` before `app.listen()`, and `config/db.js`
sets `autoIndex`, so indexes are created before the first request instead of
being built in the background. If they cannot be created the server stops with a
clear message rather than running without them (the database user needs the
`createIndex` permission).

The sparse `googleId` index is part of the security model: without it, two
requests could claim the same Google account for two different users. Check it
in any environment:

```bash
mongosh "$MONGODB_URI" --eval 'db.users.getIndexes()'
```

The entry to look for:

```json
{ "key": { "googleId": 1 }, "name": "googleId_1", "unique": true, "sparse": true }
```

Safe order when enabling Google Sign-In on a deployment: deploy first (the
endpoint answers 503 while `GOOGLE_CLIENT_ID` is empty), confirm the index,
then set `GOOGLE_CLIENT_ID` and redeploy.

No file contents, passwords, keys or salts are stored in MongoDB.

---

## Environment variables

### `Backend/.env` (copy from `Backend/.env.example`)

| Variable | Purpose | Example |
| --- | --- | --- |
| `NODE_ENV` | environment | `development` |
| `PORT` | API port | `3000` |
| `MONGODB_URI` | database connection | `mongodb://127.0.0.1:27017/secure_file_storage` |
| `JWT_SECRET` | signs login tokens (min 32 chars) | 96-character random hex |
| `JWT_EXPIRES_IN` | login lifetime | `1d` |
| `CLIENT_ORIGIN` | allowed frontend origins (comma-separated) | `http://localhost:5173` |
| `GOOGLE_CLIENT_ID` | public Google OAuth client ID; empty = Google sign-in off | `1234-abcd.apps.googleusercontent.com` |
| `COOKIE_SAME_SITE` | `lax` locally, `none` for cross-site deployment | `lax` |
| `COOKIE_SECURE` | `false` on http, `true` on https | `false` |
| `STORAGE_DIR` | where encrypted files live (local driver) | `./uploads` |
| `STORAGE_DRIVER` | `local` (default) or `s3` | `local` |
| `S3_BUCKET` | private bucket name (only when `s3`) | bucket name |
| `S3_REGION` | bucket region (only when `s3`) | `ap-south-1` |
| `S3_PREFIX` | key prefix inside the bucket | `files` |
| `S3_SSE` | optional at-rest encryption: `AES256` or `aws:kms` | empty |
| `S3_MAX_ATTEMPTS` | SDK retries for a failed call | `3` |
| `S3_ENDPOINT` | optional, MinIO/LocalStack only | empty |
| `S3_FORCE_PATH_STYLE` | optional, usually `true` with MinIO | `false` |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | only if the host has no IAM role - never committed | host secret settings |

Generate a secret with:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

### `Frontend/.env` (copy from `Frontend/.env.example`)

| Variable | Purpose | Example |
| --- | --- | --- |
| `VITE_API_URL` | backend base URL, no trailing slash | `http://localhost:3000` |
| `VITE_GOOGLE_CLIENT_ID` | same public client ID; empty = button hidden | `1234-abcd.apps.googleusercontent.com` |

Both real `.env` files are git-ignored. Only `.env.example` files are committed,
with placeholders.

---

## Storage drivers: local disk or AWS S3

Encrypted `.sfs` files can live on local disk (default) or in a private S3
bucket. Validation, metadata, ownership checks and the activity log are
identical in both cases, because the storage layer only ever handles opaque
ciphertext.

| `STORAGE_DRIVER` | Where the encrypted bytes live | Used by |
| --- | --- | --- |
| `local` (default) | `STORAGE_DIR` on disk | development and every automated test |
| `s3` | private bucket, object key `<S3_PREFIX>/<uuid>.sfs` | deployments without a persistent disk |

### How it is wired

`services/storageService.js` is the only module the controllers talk to. It
picks a driver once per process from `STORAGE_DRIVER`, and both drivers
implement the same five calls:

| Call | Local disk | S3 |
| --- | --- | --- |
| `saveUploadedFile(tempPath, name)` | move into `STORAGE_DIR` | `PutObject` |
| `storedFileExists(name)` | `fs.access` | `HeadObject` |
| `removeStoredFile(name)` | `fs.unlink` | `DeleteObject` |
| `sendStoredFile(res, name, downloadName)` | `res.download` | `GetObject` streamed to the response |
| `removeUploadedTempFile(path)` | `fs.unlink` | `fs.unlink` (the temp file is always local) |

Multer always writes the incoming upload to a temporary folder first
(`STORAGE_DIR/.tmp`, or the OS temp folder with `s3`). The header/metadata
validation runs against that file, and only then is it committed. A rejected or
failed upload therefore never becomes a stored file.

`STORAGE_DRIVER` is validated at startup: an unknown value, or `s3` without
`S3_BUCKET`/`S3_REGION`, stops the server immediately with a message naming the
variable. There is no silent fallback to disk.

### Why downloads are streamed, not presigned

The API streams the object back through `GET /api/files/:fileId`. Presigned URLs
are deliberately **not** used:

- ownership is still checked server-side on every request (a presigned URL would
  become a bearer token for the object),
- the bucket never has to be reachable from the browser, so no bucket CORS and no
  public endpoint,
- the response keeps `no-store`, `nosniff` and an `attachment` disposition,
- files are capped at 20 MB, so streaming costs nothing measurable.

Presigned URLs would only be worth revisiting if files grew to hundreds of MB.

### AWS setup

Bucket:

- Block all public access (all four settings), Object Ownership = bucket owner
  enforced, ACLs disabled.
- TLS-only bucket policy (`aws:SecureTransport = false` → deny).
- Default encryption on. `S3_SSE` is optional extra defence: the files are
  already encrypted in the browser, so this is not what protects them.
- Lifecycle rule to abort incomplete multipart uploads after one day.
- No CORS rule is needed - the browser never talks to S3.

IAM policy for the API (least privilege, scoped to the prefix):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::YOUR-BUCKET/files/*"
    }
  ]
}
```

Prefer an IAM role attached to the host over static keys. If the host cannot
assume a role, set `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` in its secret
store - never in the repository, `render.yaml`, `.env.example` or the frontend.

### Upload, download and delete with S3

1. **Upload:** JWT cookie → Multer temp file → SFS1/SFS2 header validation →
   `PutObject` of exactly those encrypted bytes → metadata row → temp file
   removed. If the database write fails, the object is deleted again so no
   unreachable file is left in the bucket.
2. **Download:** ownership check → `HeadObject` → activity row → `GetObject`
   streamed with `application/octet-stream`, `nosniff`, `no-store` and the
   original name plus `.sfs` as the attachment name.
3. **Delete:** ownership check → `DeleteObject` → metadata row → activity row.
   Deleting bytes first means a database failure leaves a listable file whose
   download reports 404, never a hidden orphan object.

A file that is missing from the bucket returns 404 "File not found in storage",
not a server error. `DeleteObject` is idempotent, so a retried delete is safe.

### Migration limitation (important)

Switching `STORAGE_DRIVER` to `s3` **does not move existing files**. Records in
MongoDB only know their `storedName`, so files uploaded while the local driver
was active stay in `STORAGE_DIR` and would report 404 once the driver is `s3`.
No migration script is included in this phase. Choose one of:

- start a fresh environment for S3 (recommended for a new deployment), or
- keep one driver per environment and migrate deliberately later (copy each
  `STORAGE_DIR/<uuid>.sfs` to `<S3_PREFIX>/<uuid>.sfs`, then switch).

### How this is tested without AWS

`tests/fakeS3Client.js` is an in-memory stand-in that accepts the real SDK
command objects. The driver is the real one; only the client is replaced, so key
building, streamed bodies, headers, error mapping and cleanup are all covered
with no network, no AWS account and no credentials. `storageS3.test.js` tests
the driver directly and `s3Files.test.js` runs the file routes with
`STORAGE_DRIVER=s3`. The default suite still runs entirely on the local driver.

---

## How to run

### 1. Backend

```bash
cd Backend
npm install
cp .env.example .env      # then edit MONGODB_URI and JWT_SECRET
npm run dev               # nodemon, or: npm start
```

The API starts on <http://localhost:3000> and prints the storage folder and
cookie settings. It refuses to start if `JWT_SECRET` is missing or a production
cookie configuration is inconsistent.

### 2. Frontend

```bash
cd Frontend
npm install
cp .env.example .env      # VITE_API_URL=http://localhost:3000
npm run dev
```

Open <http://localhost:5173>, create an account and upload a file.

> The frontend must be opened on `localhost` (not `127.0.0.1`) in local
> development, because `CLIENT_ORIGIN` is `http://localhost:5173`.

---

## API endpoints

All request and response bodies are JSON, except the upload (multipart) and the
download (binary).

### Authentication

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | no | `{ name, email, password }` → 201, sets session cookie |
| POST | `/api/auth/login` | no | `{ email, password }` → 200, sets session cookie |
| POST | `/api/auth/google` | no | `{ credential }` (Google ID token) → 200, sets session cookie |
| POST | `/api/auth/logout` | no | clears the session cookie |
| GET | `/api/auth/me` | yes | current user |

### Files (session required)

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/files/upload` | multipart: `encryptedFile` + `originalName`, `originalSize`, `mimeType` → 201 |
| GET | `/api/files` | list the current user's files; query `q`, `type`, `sort`, `order`, `page`, `limit` |
| GET | `/api/files/:fileId` | download one encrypted file the user owns |
| DELETE | `/api/files/:fileId` | delete one file the user owns |

`type` accepts `pdf`, `images`, `text`, `documents`, `audio`, `video` or
`archives` (anything else is ignored). `sort` accepts `uploadDate`, `fileSize`
or `originalName`; `order` accepts `asc` or `desc`.

`GET /api/files` returns:

```json
{
  "files": [
    {
      "fileId": "6712...",
      "originalName": "report.pdf",
      "fileSize": 12345,
      "encryptedFileSize": 12421,
      "mimeType": "application/pdf",
      "uploadDate": "2026-11-28T00:15:17.000Z"
    }
  ],
  "pagination": { "page": 1, "limit": 8, "total": 1, "totalPages": 1 },
  "summary": { "totalFiles": 1, "totalOriginalSize": 12345, "totalEncryptedSize": 12421 }
}
```

Common status codes:

- `400` invalid input, invalid file id, non-SFS upload
- `401` not logged in / session expired
- `403` blocked origin (CSRF check)
- `404` file not found (also used for another user's file)
- `409` email already registered, or a Google email that belongs to a password account
- `413` upload larger than 20 MB
- `429` too many login or registration attempts
- `500` unexpected server error
- `503` Google sign-in temporarily unavailable (Google keys unreachable, or
  `GOOGLE_CLIENT_ID` not configured)

---

## Testing

Backend tests use Node's built-in test runner, Supertest and
`mongodb-memory-server`, so they do **not** need a running MongoDB and do not
touch your real data or uploads folder.

```bash
cd Backend
npm test
```

Frontend crypto tests (real Web Crypto, SFS1 round-trips and compatibility):

```bash
cd Frontend
npm test
npm run lint
npm run build
```

### What was actually tested

Backend: **85 tests, 85 passing**

- register (cookie is HttpOnly + SameSite=Lax, no password in the response)
- duplicate email → 409
- invalid email / short password / long password / missing name → 400
- login success, wrong password → 401, unknown email → 401 (same message)
- `/api/auth/me` requires a session and returns the user
- logout clears the cookie and ends the session
- forged token → 401
- POST from a foreign origin → 403 (CSRF)
- Google: a valid token creates an account and sets the same HttpOnly cookie
- Google: unverified email, missing email, missing `sub`, a failed verification
  or a malformed token → 401, with a generic message and no token in the response
- Google: signing-key fetch failure, or a fetch that hangs past the 5 s timeout,
  → 503
- Google: an empty `GOOGLE_CLIENT_ID` → 503 while the server still starts
- Google: an existing password account → 409 and the account is left untouched
  (no `googleId` written)
- Google: a Google-only account cannot log in with a password
- Google: `googleId` index is unique and sparse, duplicate ids are rejected, and
  many password accounts without a `googleId` coexist
- anonymous access to every file route → 401
- upload stores the encrypted bytes and metadata only (plaintext marker absent
  from the stored bytes, original name not used as a filename)
- a user sees only their own files; per-user summary is correct
- another user's file cannot be downloaded or deleted (404), owner still can
- download returns the exact uploaded bytes and they decrypt to the original
- wrong password and a tampered ciphertext both fail authentication
- delete removes the database record and the file; second delete → 404;
  download after delete → 404
- invalid and traversal file ids are rejected, project files stay intact
- plain file, fake `.sfs` and malformed metadata are rejected and cleaned up
- upload over 20 MB → 413
- search, file-type filter, sorting and pagination
- PDF, PNG, TXT, DOCX and CSV files round-trip byte for byte through upload,
  download and decryption

Frontend: **39 tests passing**, ESLint clean, production build succeeds.

Manual browser check (local, temporary MongoDB): register → dashboard → encrypt
& upload → file row with name/size/date → decrypt with wrong password (error, no
download) → decrypt with correct password (original file restored) → delete →
empty state and stats back to zero → reload keeps session → `/files` page loads
→ search → logout → protected route redirects to login.

Responsive check at 375 px (phone), 768 px (tablet) and 1366 px (desktop) with
the real pages: no horizontal overflow, header/nav wrap cleanly, stacked buttons
and the decrypt dialog fit the screen. See the last audit notes below.

---

## Security notes

What is protected, and how:

- **Account passwords** are bcrypt hashes (12 rounds). The hash is never
  selected in normal queries (`select: false`) and is removed from JSON.
- **Sessions** are JWTs in HttpOnly cookies. `SameSite` and `Secure` are
  configurable; production refuses `SameSite=None` without `Secure`.
- **CSRF**: cookies alone are not enough for writes, so every POST/DELETE with an
  `Origin` header must come from an allowed frontend origin.
- **CORS** only allows the configured frontend origins, with credentials.
- **Ownership**: every file query filters by `req.userId` from the token. A
  request for someone else's file returns 404, not 403, to avoid confirming that
  an id exists.
- **Path traversal**: download and delete look files up by database record; the
  stored name must match `uuid.sfs` and resolve inside `STORAGE_DIR`.
- **Upload validation**: extension filter, 20 MB Multer limit, real SFS1 header
  check, metadata validation; rejected uploads are deleted from disk.
- **Rate limiting** on login and Google sign-in (10 failures per 15 min per IP)
  and on registration.
- **Google Sign-In** is verified on the server: signature, issuer, audience,
  expiry and a verified email. The ID token is never stored, logged or returned,
  and the API answers with fixed generic messages only.
- **Logging** never prints passwords, tokens, request bodies or file contents.

### Trade-off you should know about

The original filename, original size and MIME type are sent to the server as
metadata, because the dashboard lists and searches by filename and the file
model stores them. The **contents** and the **encryption password** remain
private. If filename privacy matters more than dashboard search, the server must
not receive the name (store a display label in `localStorage` instead).

### Google Sign-In token handling

The ID token is processed in request memory and is not persisted, but remains
replayable until it expires.

It is never written to the database, to a cookie or to a log. The session the
user receives is the project's own JWT - the Google token is only the proof used
to create or find the account. Log output for this route is a single generic
line, `Google sign-in unavailable`, with no error text.

**No automatic account linking.** A Google email that already belongs to a
password account returns 409. Linking automatically would let whoever controls
that Google address take over an existing account.

**Known limitation.** Key retrieval and token verification are two separate
steps. Normally the second step uses the keys cached by the first, but a second
fetch happens if Google's certificate cache expires between them. Any failure in
that second step is answered with **401**, not 503. The user retries, the retry
repopulates the cache and succeeds. Telling the two apart would mean inspecting
library error text, which this project deliberately does not do.

---

## Deployment

The project is **not deployed**; these are the prepared configurations.

### Google Sign-In (Google Cloud Console)

1. Pick or create a project at <https://console.cloud.google.com>.
2. **APIs & Services → OAuth consent screen**: choose *External*, set the app
   name and support email, and (while the app is in *Testing*) add your own
   Google account as a test user.
3. **APIs & Services → Credentials → Create credentials → OAuth client ID**,
   application type **Web application**.
4. Authorized JavaScript origins - exact scheme, host and port, no path and no
   trailing slash:
   - `http://localhost:5173` for local development
   - `https://your-app.vercel.app` for the deployed frontend
5. No authorized redirect URI is needed; the ID-token flow never redirects.
6. Copy the **client ID** (ends in `.apps.googleusercontent.com`). There is no
   client secret to copy - this project does not use one.
7. Set it as `GOOGLE_CLIENT_ID` in `Backend/.env` and as
   `VITE_GOOGLE_CLIENT_ID` in `Frontend/.env` (and in Render/Vercel for a
   deployment), then restart both servers.

If either value is missing the app still works normally: the Google button is
hidden, the endpoint answers 503, and email/password login is unaffected.

### Frontend on Vercel

1. Import the repository, set **Root Directory** to `Frontend`.
2. Build command `npm run build`, output directory `dist`.
3. Environment variables: `VITE_API_URL=https://your-api.onrender.com` and
   `VITE_GOOGLE_CLIENT_ID=<the same OAuth client ID>` (optional).
4. `Frontend/vercel.json` already rewrites all routes to `index.html` so React
   Router works on refresh.

### Backend on Render

1. Create a Web Service from the repository, **Root Directory** `Backend`.
2. Build `npm install`, start `npm start`, health check `/api/health`.
3. Environment variables: `NODE_ENV=production`, `MONGODB_URI` (Atlas),
   `JWT_SECRET`, `CLIENT_ORIGIN=https://your-app.vercel.app`,
   `COOKIE_SAME_SITE=none`, `COOKIE_SECURE=true`, and `GOOGLE_CLIENT_ID` if you
   want Google sign-in (leave it empty to keep the feature off).
   `NODE_VERSION=22.x` is required: `google-auth-library` v11 refuses older Node.
4. `render.yaml` describes the same service.

**Storage warning:** without a persistent disk, Render's filesystem is temporary,
so uploaded files disappear on redeploy/restart. Either attach a disk and set
`STORAGE_DIR` (for example `/var/data/uploads`), or set `STORAGE_DRIVER=s3` with
`S3_BUCKET`/`S3_REGION` and give the service access to the bucket (IAM role if
available, otherwise `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` as dashboard
secrets). Metadata stays in MongoDB either way. Switching to S3 does not migrate
files already on disk - see [Storage drivers](#storage-drivers-local-disk-or-aws-s3).

Use HTTPS in production. Both Vercel and Render provide it automatically.

**Important cross-site cookie caveat.** With the frontend on `*.vercel.app` and
the API on `*.onrender.com`, the session cookie is a *third-party* cookie. Safari
(ITP) and browsers that block third-party cookies will not send it back, so
login silently fails there. Two working options:

1. **Recommended:** use one site for both, for example a custom domain with
   `app.example.com` (Vercel) and `api.example.com` (Render). They share the
   same site, so set `COOKIE_SAME_SITE=lax` and no third-party cookie is needed.
2. Keep `COOKIE_SAME_SITE=none` + `COOKIE_SECURE=true` and accept that some
   browsers block the cookie until the site is on one domain.

---

## Current limitations

- Encrypted files live on the server's local disk by default. They are not
  replicated, and a temporary filesystem loses them on restart (see above).
  `STORAGE_DRIVER=s3` removes that risk but does not migrate files that are
  already on disk - see [Storage drivers](#storage-drivers-local-disk-or-aws-s3).
- With `STORAGE_DRIVER=s3` the bucket must already exist, stay private and be
  reachable with the IAM policy above; the backend never creates or configures
  it.
- The original filename/size/MIME type are visible to the server operator (see
  the trade-off above).
- A forgotten **encryption password** cannot be recovered - there is no key escrow
  by design.
- There is no account password reset or email verification.
- Google Sign-In answers 401 instead of 503 in the rare case where Google's
  certificate cache expires between the key fetch and the token check; a retry
  succeeds. See
  [Google Sign-In token handling](#google-sign-in-token-handling).
- A Google account and a password account with the same email are never merged;
  the 409 response tells the user to log in with the password instead.
- The Google button is drawn by Google's script, so it needs network access to
  `accounts.google.com`. The email/password form works without it.
- There is no file sharing between users.
- No refresh tokens or token revocation list: logout clears the cookie, but a
  stolen token stays valid until it expires (`JWT_EXPIRES_IN`).
- Login rate limiting is stored in memory: it resets when the server restarts
  and is not shared between multiple instances.
- Uploads are handled one file at a time; there is no resumable upload.
- Deletion is permanent (no trash/undo).
- The frontend has tests only for the encryption utilities; pages are verified
  manually and by build/lint.

## Future improvements

- Account password reset by email and optional email verification
- Two-factor authentication
- Sharing a single file with another user (re-encrypted key per recipient)
- Refresh tokens with a server-side revocation list
- Streaming encryption for very large files (chunked AES-GCM)
- Frontend component tests (Vitest + Testing Library)
