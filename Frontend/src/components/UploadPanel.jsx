import { useState } from "react";

import FileSelector from "./FileSelector";
import PasswordInput from "./PasswordInput";
import FileActions from "./FileActions";

import { encryptFile, decryptFile, hasSfsHeader } from "../utils/fileEncryption";
import { downloadFile } from "../utils/downloadFile";
import { formatFileSize } from "../utils/formatFileSize";
import { MAX_UPLOAD_BYTES } from "../services/api";
import { uploadEncryptedFile } from "../services/fileService";

const MIN_PASSWORD_LENGTH = 8;
const MAX_FILE_SIZE_MB = Math.round(MAX_UPLOAD_BYTES / (1024 * 1024));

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
 * The encrypt / upload / decrypt panel.
 *
 * Encryption always happens here, in the browser. The backend receives only
 * the resulting .sfs bytes plus the display name and sizes.
 */
function UploadPanel({ onUploaded }) {
    const [file, setFile] = useState(null);
    const [password, setPassword] = useState("");
    const [status, setStatus] = useState({ message: "", type: "info" });
    const [busy, setBusy] = useState(false);

    function showStatus(message, type = "info") {
        setStatus({ message, type });
    }

    function handleFileChange(selectedFile) {
        if (!selectedFile) {
            setFile(null);
            return;
        }

        if (selectedFile.size > MAX_UPLOAD_BYTES) {
            setFile(null);
            showStatus(
                `"${selectedFile.name}" is ${formatFileSize(
                    selectedFile.size
                )}. The maximum file size is ${MAX_FILE_SIZE_MB} MB.`,
                "error"
            );
            return;
        }

        setFile(selectedFile);
        showStatus("");
    }

    function canEncrypt() {
        if (!file) {
            showStatus("Please select a file to encrypt.", "error");
            return false;
        }

        if (password.length < MIN_PASSWORD_LENGTH) {
            showStatus(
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
        showStatus("Encrypting the file in your browser...", "info");

        const originalName = file.name;
        const originalSize = file.size;
        const mimeType = file.type || "application/octet-stream";

        try {
            const encryptedBytes = await encryptFile(file, password);

            // The encrypted copy is a little bigger, and the server refuses
            // anything over 20 MB. Say so clearly instead of failing later.
            if (encryptedBytes.length > MAX_UPLOAD_BYTES) {
                showStatus(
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

            showStatus("Uploading the encrypted file...", "info");

            await uploadEncryptedFile(encryptedFile, {
                originalName,
                originalSize,
                mimeType
            });

            // Only the encrypted copy was sent, so the form can be reset.
            setFile(null);
            setPassword("");

            showStatus(
                `"${originalName}" was encrypted and uploaded. The server received only encrypted bytes - never the file itself or your password.`,
                "success"
            );

            if (onUploaded) onUploaded();
        } catch (error) {
            showStatus(`Encrypt & upload failed: ${error.message}`, "error");
        } finally {
            setBusy(false);
        }
    }

    /** Optional: encrypt and save the .sfs file instead of uploading it. */
    async function handleEncryptAndDownload() {
        if (busy || !canEncrypt()) return;

        setBusy(true);
        showStatus("Encrypting file in your browser...", "info");

        try {
            const encryptedBytes = await encryptFile(file, password);
            const encryptedFileName = `${file.name}.sfs`;

            downloadFile(encryptedBytes, encryptedFileName);

            setFile(
                new File([encryptedBytes], encryptedFileName, {
                    type: "application/octet-stream"
                })
            );

            showStatus(
                `Encrypted and downloaded as ${encryptedFileName}. You can decrypt it with the same password.`,
                "success"
            );
        } catch (error) {
            showStatus(`Encryption failed: ${error.message}`, "error");
        } finally {
            setBusy(false);
        }
    }

    /** Decrypt a selected .sfs file (downloaded earlier, or from a device). */
    async function handleDecrypt() {
        if (busy) return;

        if (!file) {
            showStatus("Please select an encrypted .sfs file.", "error");
            return;
        }

        if (!file.name.toLowerCase().endsWith(".sfs")) {
            showStatus(
                "Please select a file with the .sfs extension. It is the encrypted file created by this app.",
                "error"
            );
            return;
        }

        if (!password) {
            showStatus(
                "Please enter the password used to encrypt this file.",
                "error"
            );
            return;
        }

        setBusy(true);
        showStatus("Decrypting file in your browser...", "info");

        try {
            const { data, fileName } = await decryptFile(file, password);

            const originalName =
                fileName ||
                file.name.replace(/\.sfs$/i, "") ||
                "decrypted-file";

            downloadFile(data, originalName);

            showStatus(
                `Decrypted and downloaded as ${originalName}. Your original file is back.`,
                "success"
            );
        } catch (error) {
            showStatus(error.message, "error");
        } finally {
            setBusy(false);
        }
    }

    /** Optional: upload an .sfs file that is already on the device. */
    async function handleUploadSelected() {
        if (busy) return;

        if (!file) {
            showStatus("Please select an encrypted .sfs file to upload.", "error");
            return;
        }

        if (!file.name.toLowerCase().endsWith(".sfs")) {
            showStatus(
                'Only encrypted .sfs files can be uploaded. Use "Encrypt & upload" for a normal file.',
                "error"
            );
            return;
        }

        if (file.size > MAX_UPLOAD_BYTES) {
            showStatus(
                `This file is too large. Maximum upload size is ${MAX_FILE_SIZE_MB} MB.`,
                "error"
            );
            return;
        }

        setBusy(true);
        showStatus("Uploading encrypted file...", "info");

        try {
            if (!(await hasSfsHeader(file))) {
                throw new Error(
                    "This file does not look like a valid encrypted .sfs file."
                );
            }

            await uploadEncryptedFile(file, {
                originalName: file.name.replace(/\.sfs$/i, "") || file.name,
                originalSize: await readOriginalSize(file),
                mimeType: "application/octet-stream"
            });

            setFile(null);
            setPassword("");

            showStatus(
                'Upload complete. The file is now listed in "My Stored Files".',
                "success"
            );

            if (onUploaded) onUploaded();
        } catch (error) {
            showStatus(`Upload failed: ${error.message}`, "error");
        } finally {
            setBusy(false);
        }
    }

    return (
        <div className="upload-stack">
            <FileSelector
                file={file}
                onFileChange={handleFileChange}
                onClear={() => {
                    setFile(null);
                    showStatus("");
                }}
                disabled={busy}
            />

            <PasswordInput
                password={password}
                onPasswordChange={setPassword}
                disabled={busy}
            />

            <FileActions
                onEncryptUpload={handleEncryptAndUpload}
                onEncryptDownload={handleEncryptAndDownload}
                onDecrypt={handleDecrypt}
                onUploadSelected={handleUploadSelected}
                busy={busy}
                statusMessage={status.message}
                statusType={status.type}
            />
        </div>
    );
}

export default UploadPanel;
