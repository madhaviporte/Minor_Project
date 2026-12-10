import { useState } from "react";

import FileSelector from "./FileSelector";
import PasswordInput from "./PasswordInput";
import Icon from "./Icon";

import { useKeys } from "../context/keyContext";
import { encryptFile, hasSfsHeader } from "../utils/fileEncryption";
import {
    FORMAT_SFS2,
    decryptStoredFile,
    inspectEncryptedFile
} from "../utils/fileDecryption";
import { encryptFileSfs2 } from "../utils/sfs2Encryption";
import { MAX_CONTAINER_OVERHEAD } from "../utils/sfs2Format";
import { shouldUploadHybrid } from "../utils/uploadFormat";
import { downloadFile } from "../utils/downloadFile";
import { sha256Hex } from "../utils/integrity";
import { formatFileSize } from "../utils/formatFileSize";
import { MAX_UPLOAD_BYTES } from "../services/api";
import { uploadEncryptedFile } from "../services/fileService";

const MIN_PASSWORD_LENGTH = 8;
const MAX_FILE_SIZE_MB = Math.round(MAX_UPLOAD_BYTES / (1024 * 1024));

// An encrypted copy is slightly bigger than the original. The upload limit
// allows exactly the largest SFS2 container overhead, so a 20 MB file works.
const MAX_ENCRYPTED_BYTES = MAX_UPLOAD_BYTES + MAX_CONTAINER_OVERHEAD;

const ENCRYPT = "encrypt";
const DECRYPT = "decrypt";

const STATUS_ICONS = {
    success: "check",
    error: "alert",
    info: "info"
};

/**
 * Read the SFS1 header of an already encrypted file to work out how big the
 * original file was. The server only needs this for display, but sending an
 * honest number keeps the dashboard accurate.
 */
async function readOriginalSize(encryptedFile) {
    const head = new Uint8Array(await encryptedFile.slice(0, 7).arrayBuffer());

    if (head.length < 7) {
        return 0;
    }

    const nameLength = (head[5] << 8) | head[6];
    const overhead = 7 + nameLength + 16 + 12 + 16;

    return Math.max(0, encryptedFile.size - overhead);
}

/**
 * Real upload progress: the percentage and byte counts reported by the
 * browser's own upload events, never a timer.
 */
function UploadProgress({ loaded, total }) {
    const percent = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 0;

    return (
        <div
            className="upload-progress"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={percent}
            aria-label="Encrypted upload progress"
        >
            <div className="upload-progress-head">
                <span>Uploading encrypted bytes</span>
                <span className="upload-progress-percent">{percent}%</span>
            </div>

            <div className="upload-progress-track">
                <div
                    className="upload-progress-fill"
                    style={{ width: `${percent}%` }}
                />
            </div>

            <p className="upload-progress-bytes">
                {formatFileSize(loaded)} of {formatFileSize(total)} sent
            </p>
        </div>
    );
}

/** One status line: a spinner while working, then the result of the action. */
function StatusMessage({ status, busy }) {
    if (busy) {
        return (
            <p className="status status-info" role="status" aria-live="polite">
                <span className="spinner" aria-hidden="true" />
                <span>{status.message || "Working, please wait..."}</span>
            </p>
        );
    }

    if (!status.message) {
        return null;
    }

    return (
        <p
            className={`status status-${status.type}`}
            role={status.type === "error" ? "alert" : "status"}
            aria-live="polite"
        >
            <Icon
                name={STATUS_ICONS[status.type] || "info"}
                size={17}
                className="status-icon"
            />
            <span>{status.message}</span>
        </p>
    );
}

/**
 * The operation card: an "Encrypt file" tab and a "Decrypt file" tab.
 *
 * Both tabs stay mounted (the inactive one is hidden), so a selected file or a
 * typed password is never thrown away by switching tabs. Each tab keeps its
 * own file, password and status, so encryption fields never show up while
 * decrypting.
 *
 * Encryption always happens here, in the browser. The backend receives only
 * the resulting .sfs bytes plus the display name and sizes.
 *
 * Phase 2B: when the account has a key pair, "Encrypt & upload" writes the
 * hybrid SFS2 container (a fresh AES-256 key per file, wrapped with the
 * user's RSA public key) instead of the password based SFS1 container.
 *
 * Only the public key is needed, so a locked vault does not change the format.
 * Asking for an unlocked vault here was the bug: after a normal login the form
 * quietly wrote SFS1 files, and the share dialog refused them later. The
 * portable "Encrypt & download copy" action still writes SFS1 on purpose.
 */
function UploadPanel({ onUploaded }) {
    const { status: keyStatus, metadata: keyMetadata, privateKey } = useKeys();

    const vaultUnlocked =
        keyStatus === "unlocked" &&
        Boolean(privateKey) &&
        Boolean(keyMetadata && keyMetadata.publicKey);

    const [tab, setTab] = useState(ENCRYPT);
    const [busy, setBusy] = useState(false);

    // Null unless an upload is running; filled by real XHR upload events.
    const [uploadProgress, setUploadProgress] = useState(null);

    // Encrypt tab
    const [file, setFile] = useState(null);
    const [password, setPassword] = useState("");
    const [portableMode, setPortableMode] = useState(false);
    const [encryptStatus, setEncryptStatus] = useState({ message: "", type: "info" });

    // Decrypt tab: the selected file plus the format detected from its header,
    // so SFS2 files do not ask for a password they do not have.
    const [selection, setSelection] = useState({ file: null, format: null });
    const [sfsPassword, setSfsPassword] = useState("");
    const [decryptStatus, setDecryptStatus] = useState({ message: "", type: "info" });

    // A locked vault is fine: hybrid encryption uses only the public key.
    const hybridUpload = shouldUploadHybrid({
        keyStatus,
        metadata: keyMetadata,
        portableMode
    });
    const passwordRequired = !hybridUpload;

    function showEncryptStatus(message, type = "info") {
        setEncryptStatus({ message, type });
    }

    function showDecryptStatus(message, type = "info") {
        setDecryptStatus({ message, type });
    }

    function handleFileChange(selectedFile) {
        if (!selectedFile) {
            setFile(null);
            return;
        }

        if (selectedFile.size > MAX_UPLOAD_BYTES) {
            setFile(null);
            showEncryptStatus(
                `"${selectedFile.name}" is ${formatFileSize(
                    selectedFile.size
                )}. The maximum file size is ${MAX_FILE_SIZE_MB} MB.`,
                "error"
            );
            return;
        }

        setFile(selectedFile);
        showEncryptStatus("");
    }

    async function handleSfsChange(selectedFile) {
        if (!selectedFile) {
            setSelection({ file: null, format: null });
            showDecryptStatus("");
            return;
        }

        // Show the file immediately; the format is filled in when it is known.
        setSelection({ file: selectedFile, format: null });
        showDecryptStatus("");

        try {
            const inspected = await inspectEncryptedFile(selectedFile);

            // Ignore a slow answer for a file that is no longer selected.
            setSelection((current) =>
                current.file === selectedFile
                    ? { file: selectedFile, format: inspected.format }
                    : current
            );
        } catch (error) {
            showDecryptStatus(error.message, "error");
        }
    }

    /**
     * Main flow: encrypt in the browser, then upload only the encrypted bytes.
     */
    async function handleEncryptAndUpload() {
        if (busy) return;

        if (!file) {
            showEncryptStatus("Please select a file to encrypt.", "error");
            return;
        }

        if (passwordRequired && password.length < MIN_PASSWORD_LENGTH) {
            showEncryptStatus(
                `Please use a password with at least ${MIN_PASSWORD_LENGTH} characters.`,
                "error"
            );
            return;
        }

        setBusy(true);
        showEncryptStatus(
            hybridUpload
                ? "Encrypting the file with your key pair in this browser..."
                : "Encrypting the file in your browser...",
            "info"
        );

        const originalName = file.name;
        const originalSize = file.size;
        const mimeType = file.type || "application/octet-stream";

        // For SFS2 these become the sanitised values stored in the header, so
        // the server can compare them with the multipart metadata.
        let uploadName = originalName;
        let uploadMimeType = mimeType;

        try {
            // Hash the ORIGINAL bytes before encryption. Only this browser can
            // do that, and only this browser can check it again after
            // decryption, so the server stores it as a claim, not as proof.
            const originalSha256 = await sha256Hex(file);

            let encryptedBytes;

            if (hybridUpload) {
                const result = await encryptFileSfs2(file, keyMetadata.publicKey, {
                    fileName: originalName,
                    mimeType
                });

                encryptedBytes = result.bytes;
                uploadName = result.fileName;
                uploadMimeType = result.mimeType;
            } else {
                encryptedBytes = await encryptFile(file, password);
            }

            if (encryptedBytes.length > MAX_ENCRYPTED_BYTES) {
                showEncryptStatus(
                    `Encrypted, but the encrypted copy is ${formatFileSize(
                        encryptedBytes.length
                    )} - just over the ${MAX_FILE_SIZE_MB} MB upload limit, so it was not uploaded. Try a slightly smaller file.`,
                    "error"
                );
                return;
            }

            const encryptedFile = new File(
                [encryptedBytes],
                `${uploadName}.sfs`,
                { type: "application/octet-stream" }
            );

            showEncryptStatus("Uploading the encrypted file...", "info");

            // Start from 0% with the known size; the browser then reports the
            // real bytes as they are sent.
            setUploadProgress({ loaded: 0, total: encryptedBytes.length });

            await uploadEncryptedFile(
                encryptedFile,
                {
                    originalName: uploadName,
                    originalSize,
                    mimeType: uploadMimeType,
                    originalSha256
                },
                (progress) => setUploadProgress(progress)
            );

            // Only the encrypted copy was sent, so the form can be reset.
            setFile(null);
            setPassword("");

            showEncryptStatus(
                hybridUpload
                    ? `"${uploadName}" was encrypted with hybrid encryption (SFS2) and uploaded. The server received only encrypted bytes - never the file, your AES key, your private key or your vault password. Its SHA-256 hash was recorded so the download and decryption can be verified later.`
                    : `"${originalName}" was encrypted and uploaded. The server received only encrypted bytes - never the file itself or your password. Its SHA-256 hash was recorded so the download and decryption can be verified later.`,
                "success"
            );

            if (onUploaded) onUploaded();
        } catch (error) {
            showEncryptStatus(`Encrypt & upload failed: ${error.message}`, "error");
        } finally {
            setBusy(false);
            setUploadProgress(null);
        }
    }

    /**
     * Password based download (SFS1). This stays a portable copy: anyone who
     * knows the password can open it, on any device.
     */
    async function handleEncryptAndDownload() {
        if (busy) return;

        if (!file) {
            showEncryptStatus("Please select a file to encrypt.", "error");
            return;
        }

        if (password.length < MIN_PASSWORD_LENGTH) {
            showEncryptStatus(
                `Please use a password with at least ${MIN_PASSWORD_LENGTH} characters.`,
                "error"
            );
            return;
        }

        setBusy(true);
        showEncryptStatus("Encrypting file in your browser...", "info");

        try {
            const encryptedBytes = await encryptFile(file, password);
            const encryptedFileName = `${file.name}.sfs`;

            downloadFile(encryptedBytes, encryptedFileName);

            setFile(
                new File([encryptedBytes], encryptedFileName, {
                    type: "application/octet-stream"
                })
            );

            showEncryptStatus(
                `Encrypted and downloaded as ${encryptedFileName}. You can decrypt it with the same password.`,
                "success"
            );
        } catch (error) {
            showEncryptStatus(`Encryption failed: ${error.message}`, "error");
        } finally {
            setBusy(false);
        }
    }

    /** Decrypt a selected .sfs file (downloaded earlier, or from a device). */
    async function handleDecrypt() {
        if (busy) return;

        const selected = selection.file;

        if (!selected) {
            showDecryptStatus("Please select an encrypted .sfs file.", "error");
            return;
        }

        if (!selected.name.toLowerCase().endsWith(".sfs")) {
            showDecryptStatus(
                "Please select a file with the .sfs extension. It is the encrypted file created by this app.",
                "error"
            );
            return;
        }

        const hybrid = selection.format === FORMAT_SFS2;

        if (hybrid && !vaultUnlocked) {
            showDecryptStatus(
                "This file uses hybrid encryption (SFS2) and can only be opened with your private key. Unlock your key vault, then try again.",
                "error"
            );
            return;
        }

        if (!hybrid && !sfsPassword) {
            showDecryptStatus(
                "Please enter the password used to encrypt this file.",
                "error"
            );
            return;
        }

        setBusy(true);
        showDecryptStatus(
            hybrid
                ? "Decrypting with your private key in this browser..."
                : "Decrypting file in your browser...",
            "info"
        );

        try {
            const { data, fileName } = await decryptStoredFile(selected, {
                password: sfsPassword,
                privateKey
            });

            const originalName =
                fileName ||
                selected.name.replace(/\.sfs$/i, "") ||
                "decrypted-file";

            downloadFile(data, originalName);

            showDecryptStatus(
                `Decrypted and downloaded as ${originalName}. Your original file is back.`,
                "success"
            );
        } catch (error) {
            showDecryptStatus(error.message, "error");
        } finally {
            setBusy(false);
        }
    }

    /** Optional: upload an .sfs file that is already on the device. */
    async function handleUploadSelected() {
        if (busy) return;

        if (!file) {
            showEncryptStatus("Please select an encrypted .sfs file to upload.", "error");
            return;
        }

        if (!file.name.toLowerCase().endsWith(".sfs")) {
            showEncryptStatus(
                'Only encrypted .sfs files can be uploaded. Use "Encrypt & upload" for a normal file.',
                "error"
            );
            return;
        }

        if (file.size > MAX_ENCRYPTED_BYTES) {
            showEncryptStatus(
                `This file is too large. Maximum upload size is ${MAX_FILE_SIZE_MB} MB plus encryption overhead.`,
                "error"
            );
            return;
        }

        setBusy(true);
        showEncryptStatus("Uploading encrypted file...", "info");

        try {
            const inspected = await inspectEncryptedFile(file);
            let metadata;

            if (inspected.format === FORMAT_SFS2) {
                if (!vaultUnlocked) {
                    throw new Error(
                        "This file uses hybrid encryption (SFS2). Unlock your key vault before uploading it."
                    );
                }

                // The header already holds the exact values the server will
                // compare, so send those rather than guessing from the name.
                metadata = {
                    originalName: inspected.header.fileName,
                    originalSize: inspected.header.originalSize,
                    mimeType: inspected.header.mimeType
                };
            } else {
                if (!(await hasSfsHeader(file))) {
                    throw new Error(
                        "This file does not look like a valid encrypted .sfs file."
                    );
                }

                metadata = {
                    originalName: file.name.replace(/\.sfs$/i, "") || file.name,
                    originalSize: await readOriginalSize(file),
                    mimeType: "application/octet-stream"
                };
            }

            setUploadProgress({ loaded: 0, total: file.size });

            await uploadEncryptedFile(
                file,
                metadata,
                (progress) => setUploadProgress(progress)
            );

            setFile(null);
            setPassword("");

            showEncryptStatus(
                'Upload complete. The file is now listed in "My Stored Files".',
                "success"
            );

            if (onUploaded) onUploaded();
        } catch (error) {
            showEncryptStatus(`Upload failed: ${error.message}`, "error");
        } finally {
            setBusy(false);
            setUploadProgress(null);
        }
    }

    /** Say clearly which encryption this card will use, and why. */
    function renderEncryptionNote() {
        if (hybridUpload) {
            return (
                <p className="hint">
                    <Icon name="lock" size={15} /> This account has a key pair, so
                    uploads use hybrid encryption (SFS2): a fresh AES-256 key per
                    file, wrapped with your RSA public key. The lock state does
                    not matter - the AES key, your private key and your vault
                    password never leave this browser.
                </p>
            );
        }

        if (keyStatus === "checking") {
            return (
                <p className="hint">
                    Checking this account&apos;s key pair. Until it is unlocked,
                    the password based (SFS1) encryption below is used.
                </p>
            );
        }

        if (keyStatus === "none") {
            return (
                <p className="hint">
                    This account has no key pair yet, so hybrid encryption (SFS2)
                    is not available. Create your key pair to upload with your
                    public key; until then the password based (SFS1) encryption
                    below is used.
                </p>
            );
        }

        if (keyStatus === "locked" && !portableMode) {
            return (
                <p className="hint">
                    This account&apos;s stored key pair has no usable public key,
                    so hybrid encryption (SFS2) is not available. The password
                    based (SFS1) encryption below is used instead.
                </p>
            );
        }

        return (
            <p className="hint">
                Password protected copy (SFS1): anyone who knows this password
                can open the file. It is not tied to your key pair.
            </p>
        );
    }

    return (
        <section className="panel operation-panel">
            <div className="panel-heading">
                <span className="step-badge">
                    <Icon name="lock" size={15} />
                </span>
                <div className="panel-heading-text">
                    <h2>Encrypt or decrypt a file</h2>
                    <p className="hint">
                        Both operations run in this browser. The server only ever
                        receives encrypted <code>.sfs</code> bytes.
                    </p>
                </div>
            </div>

            <div className="tabs" role="tablist" aria-label="File operations">
                <button
                    type="button"
                    role="tab"
                    id="tab-encrypt"
                    className="tab"
                    aria-selected={tab === ENCRYPT}
                    aria-controls="panel-encrypt"
                    onClick={() => setTab(ENCRYPT)}
                >
                    <Icon name="lock" size={15} />
                    Encrypt file
                </button>

                <button
                    type="button"
                    role="tab"
                    id="tab-decrypt"
                    className="tab"
                    aria-selected={tab === DECRYPT}
                    aria-controls="panel-decrypt"
                    onClick={() => setTab(DECRYPT)}
                >
                    <Icon name="key" size={15} />
                    Decrypt file
                </button>
            </div>

            <div
                className="tab-panel"
                id="panel-encrypt"
                role="tabpanel"
                aria-labelledby="tab-encrypt"
                hidden={tab !== ENCRYPT}
            >
                <FileSelector
                    file={file}
                    onFileChange={handleFileChange}
                    onClear={() => {
                        setFile(null);
                        showEncryptStatus("");
                    }}
                    disabled={busy}
                    title="Choose a file to encrypt"
                    subtitle={`Any file type up to ${MAX_FILE_SIZE_MB} MB - PDF, DOCX, XLSX, JPG, MP3, MP4 and more.`}
                    actionLabel="Select file"
                    ariaLabel="Select a file to encrypt, or an encrypted .sfs file"
                />

                {renderEncryptionNote()}

                {passwordRequired && (
                    <PasswordInput
                        password={password}
                        onPasswordChange={setPassword}
                        disabled={busy}
                        label={portableMode ? "Password for this copy" : "Password"}
                        note={`At least ${MIN_PASSWORD_LENGTH} characters. The key is derived in this browser and the password never leaves it.`}
                    />
                )}

                <div className="op-actions">
                    <button
                        type="button"
                        className="btn btn-primary"
                        onClick={
                            portableMode ? handleEncryptAndDownload : handleEncryptAndUpload
                        }
                        disabled={busy}
                    >
                        <Icon name={portableMode ? "download" : "upload"} size={16} />
                        {portableMode ? (
                            <>Encrypt &amp; download copy</>
                        ) : (
                            <>Encrypt &amp; upload</>
                        )}
                    </button>
                </div>

                {uploadProgress && (
                    <UploadProgress
                        loaded={uploadProgress.loaded}
                        total={uploadProgress.total}
                    />
                )}

                <p className="op-optional">
                    Optional:{" "}
                    {hybridUpload || portableMode ? (
                        <button
                            type="button"
                            className="link-button"
                            onClick={() => {
                                setPortableMode(!portableMode);
                                setPassword("");
                                showEncryptStatus("");
                            }}
                            disabled={busy}
                        >
                            {portableMode
                                ? "back to upload with your key"
                                : "download a password protected copy instead"}
                        </button>
                    ) : (
                        <button
                            type="button"
                            className="link-button"
                            onClick={handleEncryptAndDownload}
                            disabled={busy}
                        >
                            encrypt and download only
                        </button>
                    )}{" "}
                    or{" "}
                    <button
                        type="button"
                        className="link-button"
                        onClick={handleUploadSelected}
                        disabled={busy}
                    >
                        upload an .sfs file you already have
                    </button>
                    .
                </p>

                <StatusMessage status={encryptStatus} busy={busy} />
            </div>

            <div
                className="tab-panel"
                id="panel-decrypt"
                role="tabpanel"
                aria-labelledby="tab-decrypt"
                hidden={tab !== DECRYPT}
            >
                <FileSelector
                    file={selection.file}
                    onFileChange={handleSfsChange}
                    onClear={() => {
                        setSelection({ file: null, format: null });
                        showDecryptStatus("");
                    }}
                    disabled={busy}
                    title="Choose an encrypted .sfs file"
                    subtitle="SFS2 files (key based) and SFS1 files (password based) both work here - from My Stored Files or from your device."
                    actionLabel="Select .sfs"
                    ariaLabel="Select an encrypted .sfs file to decrypt"
                />

                {selection.format === FORMAT_SFS2 ? (
                    <p className="hint">
                        <Icon name="lock" size={15} /> This file uses hybrid
                        encryption (SFS2). It is decrypted with your private key,
                        which stays in this browser - no password is needed.
                        {vaultUnlocked
                            ? ""
                            : " Your key vault is locked, so unlock it first."}
                    </p>
                ) : (
                    <PasswordInput
                        password={sfsPassword}
                        onPasswordChange={setSfsPassword}
                        disabled={busy}
                        placeholder="Password for this file"
                        note="Use the password this file was encrypted with. It is never sent to the server."
                    />
                )}

                <div className="op-actions">
                    <button
                        type="button"
                        className="btn btn-primary"
                        onClick={handleDecrypt}
                        disabled={busy}
                    >
                        <Icon name="download" size={16} />
                        Decrypt &amp; download
                    </button>
                </div>

                <StatusMessage status={decryptStatus} busy={busy} />
            </div>
        </section>
    );
}

export default UploadPanel;
