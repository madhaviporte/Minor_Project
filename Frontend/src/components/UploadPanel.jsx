import { useState } from "react";

import FileSelector from "./FileSelector";
import PasswordInput from "./PasswordInput";
import Icon from "./Icon";

import { encryptFile, decryptFile, hasSfsHeader } from "../utils/fileEncryption";
import { downloadFile } from "../utils/downloadFile";
import { formatFileSize } from "../utils/formatFileSize";
import { MAX_UPLOAD_BYTES } from "../services/api";
import { uploadEncryptedFile } from "../services/fileService";

const MIN_PASSWORD_LENGTH = 8;
const MAX_FILE_SIZE_MB = Math.round(MAX_UPLOAD_BYTES / (1024 * 1024));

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
 */
function UploadPanel({ onUploaded }) {
    const [tab, setTab] = useState(ENCRYPT);
    const [busy, setBusy] = useState(false);

    // Null unless an upload is running; filled by real XHR upload events.
    const [uploadProgress, setUploadProgress] = useState(null);

    // Encrypt tab
    const [file, setFile] = useState(null);
    const [password, setPassword] = useState("");
    const [encryptStatus, setEncryptStatus] = useState({ message: "", type: "info" });

    // Decrypt tab
    const [sfsFile, setSfsFile] = useState(null);
    const [sfsPassword, setSfsPassword] = useState("");
    const [decryptStatus, setDecryptStatus] = useState({ message: "", type: "info" });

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

    function handleSfsChange(selectedFile) {
        setSfsFile(selectedFile);
        showDecryptStatus("");
    }

    function canEncrypt() {
        if (!file) {
            showEncryptStatus("Please select a file to encrypt.", "error");
            return false;
        }

        if (password.length < MIN_PASSWORD_LENGTH) {
            showEncryptStatus(
                `Please use a password with at least ${MIN_PASSWORD_LENGTH} characters.`,
                "error"
            );
            return false;
        }

        return true;
    }

    /**
     * Main flow: encrypt in the browser, then upload only the encrypted bytes.
     */
    async function handleEncryptAndUpload() {
        if (busy || !canEncrypt()) return;

        setBusy(true);
        showEncryptStatus("Encrypting the file in your browser...", "info");

        const originalName = file.name;
        const originalSize = file.size;
        const mimeType = file.type || "application/octet-stream";

        try {
            const encryptedBytes = await encryptFile(file, password);

            // The encrypted copy is a little bigger, and the server refuses
            // anything over 20 MB. Say so clearly instead of failing later.
            if (encryptedBytes.length > MAX_UPLOAD_BYTES) {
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
                `${originalName}.sfs`,
                { type: "application/octet-stream" }
            );

            showEncryptStatus("Uploading the encrypted file...", "info");

            // Start from 0% with the known size; the browser then reports the
            // real bytes as they are sent.
            setUploadProgress({ loaded: 0, total: encryptedBytes.length });

            await uploadEncryptedFile(
                encryptedFile,
                { originalName, originalSize, mimeType },
                (progress) => setUploadProgress(progress)
            );

            // Only the encrypted copy was sent, so the form can be reset.
            setFile(null);
            setPassword("");

            showEncryptStatus(
                `"${originalName}" was encrypted and uploaded. The server received only encrypted bytes - never the file itself or your password.`,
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

    /** Optional: encrypt and save the .sfs file instead of uploading it. */
    async function handleEncryptAndDownload() {
        if (busy || !canEncrypt()) return;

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

        if (!sfsFile) {
            showDecryptStatus("Please select an encrypted .sfs file.", "error");
            return;
        }

        if (!sfsFile.name.toLowerCase().endsWith(".sfs")) {
            showDecryptStatus(
                "Please select a file with the .sfs extension. It is the encrypted file created by this app.",
                "error"
            );
            return;
        }

        if (!sfsPassword) {
            showDecryptStatus(
                "Please enter the password used to encrypt this file.",
                "error"
            );
            return;
        }

        setBusy(true);
        showDecryptStatus("Decrypting file in your browser...", "info");

        try {
            const { data, fileName } = await decryptFile(sfsFile, sfsPassword);

            const originalName =
                fileName ||
                sfsFile.name.replace(/\.sfs$/i, "") ||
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

        if (file.size > MAX_UPLOAD_BYTES) {
            showEncryptStatus(
                `This file is too large. Maximum upload size is ${MAX_FILE_SIZE_MB} MB.`,
                "error"
            );
            return;
        }

        setBusy(true);
        showEncryptStatus("Uploading encrypted file...", "info");

        try {
            if (!(await hasSfsHeader(file))) {
                throw new Error(
                    "This file does not look like a valid encrypted .sfs file."
                );
            }

            setUploadProgress({ loaded: 0, total: file.size });

            await uploadEncryptedFile(
                file,
                {
                    originalName: file.name.replace(/\.sfs$/i, "") || file.name,
                    originalSize: await readOriginalSize(file),
                    mimeType: "application/octet-stream"
                },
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

                <PasswordInput
                    password={password}
                    onPasswordChange={setPassword}
                    disabled={busy}
                    note={`At least ${MIN_PASSWORD_LENGTH} characters. The key is derived in this browser and the password never leaves it.`}
                />

                <div className="op-actions">
                    <button
                        type="button"
                        className="btn btn-primary"
                        onClick={handleEncryptAndUpload}
                        disabled={busy}
                    >
                        <Icon name="upload" size={16} />
                        Encrypt &amp; upload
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
                    <button
                        type="button"
                        className="link-button"
                        onClick={handleEncryptAndDownload}
                        disabled={busy}
                    >
                        encrypt and download only
                    </button>{" "}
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
                    file={sfsFile}
                    onFileChange={handleSfsChange}
                    onClear={() => {
                        setSfsFile(null);
                        showDecryptStatus("");
                    }}
                    disabled={busy}
                    title="Choose an encrypted .sfs file"
                    subtitle="The .sfs file created by this app - from My Stored Files or from your device."
                    actionLabel="Select .sfs"
                    ariaLabel="Select an encrypted .sfs file to decrypt"
                />

                <PasswordInput
                    password={sfsPassword}
                    onPasswordChange={setSfsPassword}
                    disabled={busy}
                    placeholder="Password for this file"
                    note="Use the password this file was encrypted with. It is never sent to the server."
                />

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
