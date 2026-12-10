import { useEffect, useState } from "react";

import Icon from "./Icon";
import { useKeys } from "../context/keyContext";
import {
    FORMAT_SFS2,
    decryptStoredFile,
    inspectEncryptedFile
} from "../utils/fileDecryption";
import { withVaultKey } from "../utils/vaultSession";
import { downloadFile } from "../utils/downloadFile";
import {
    hashesMatch,
    isSha256Hex,
    sha256Hex,
    shortHash
} from "../utils/integrity";
import { downloadEncryptedFileWithIntegrity } from "../services/fileService";

/**
 * Ask for the vault password, then decrypt one stored file in the browser.
 *
 * The password is asked for every time Decrypt is clicked, even if the vault
 * was unlocked earlier:
 *
 *   - SFS2 files are decrypted with the account's RSA private key, which is
 *     unlocked from the stored SFSK1 blob with this password and cleared again
 *     as soon as the file has been decrypted.
 *   - SFS1 (and legacy) files use the password they were encrypted with, as
 *     before.
 *
 * The encrypted bytes are fetched, decrypted here, and only then saved. If the
 * password is wrong, or the file or its header was modified, authentication
 * fails and nothing is downloaded.
 *
 * The password and the private key stay in this component's memory and are
 * never sent anywhere.
 */
function DecryptDialog({ file, onClose, onDone }) {
    const { unlock, lock } = useKeys();

    const [password, setPassword] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

    // Close on Escape while the dialog is open.
    useEffect(() => {
        function handleKeyDown(event) {
            if (event.key === "Escape" && !busy) {
                onClose();
            }
        }

        window.addEventListener("keydown", handleKeyDown);
        return () => window.removeEventListener("keydown", handleKeyDown);
    }, [onClose, busy]);

    async function handleSubmit(event) {
        event.preventDefault();

        if (!password) {
            setError("Please enter your vault password.");
            return;
        }

        setBusy(true);
        setError("");

        try {
            const {
                blob: encryptedBlob,
                sha256: serverSha256,
                status: integrityStatus
            } = await downloadEncryptedFileWithIntegrity(file.fileId);

            // Repeat the server's check on the bytes that actually arrived, so
            // a damaged transfer is caught before any decryption is tried.
            const downloadedSha256 = await sha256Hex(encryptedBlob);

            if (!serverSha256 || !hashesMatch(downloadedSha256, serverSha256)) {
                throw new Error(
                    "The downloaded file failed its SHA-256 integrity check (the bytes received do not match the hash the server reported). It was not decrypted."
                );
            }

            const encryptedFile = new File(
                [encryptedBlob],
                `${file.originalName}.sfs`,
                { type: "application/octet-stream" }
            );

            const { format } = await inspectEncryptedFile(encryptedFile);

            // expectedMetadata uses the real API field names from
            // File.toPublicJSON(): originalName, mimeType and fileSize (the
            // original size). Only SFS2 compares them, against its header.
            let result;

            if (format === FORMAT_SFS2) {
                // The private key exists only while this file is decrypted.
                result = await withVaultKey({
                    password,
                    unlock,
                    lock,
                    task: (privateKey) =>
                        decryptStoredFile(encryptedFile, {
                            privateKey,
                            expectedMetadata: file
                        })
                });
            } else {
                // SFS1 / legacy: password based, exactly as before.
                result = await decryptStoredFile(encryptedFile, {
                    password,
                    expectedMetadata: file
                });
            }

            const restoredName = result.fileName || file.originalName;

            // End-to-end check: does the recovered plaintext still hash to the
            // value the browser recorded before encryption? Only a file with no
            // recorded hash (an older upload) can skip this.
            let integrityNote;

            if (isSha256Hex(file.originalSha256)) {
                const recoveredSha256 = await sha256Hex(result.data);

                if (!hashesMatch(recoveredSha256, file.originalSha256)) {
                    throw new Error(
                        `The decrypted file's SHA-256 (${shortHash(
                            recoveredSha256
                        )}...) does not match the hash recorded at upload (${shortHash(
                            file.originalSha256
                        )}...), so the file was not saved.`
                    );
                }

                integrityNote = `SHA-256 of the recovered file matches the original (${shortHash(
                    recoveredSha256
                )}...).`;
            } else if (integrityStatus === "unverified") {
                integrityNote =
                    "No original SHA-256 was recorded for this file (uploaded before integrity checking), so the recovered content could not be compared.";
            } else {
                integrityNote =
                    "No original SHA-256 is stored for this file, so the recovered content could not be compared.";
            }

            downloadFile(result.data, restoredName);
            onDone(`Decrypted and downloaded "${restoredName}". ${integrityNote}`);
            onClose();
        } catch (decryptError) {
            setError(decryptError.message);
        } finally {
            setBusy(false);
        }
    }

    return (
        <div
            className="dialog-backdrop"
            role="presentation"
            onMouseDown={(event) => {
                // Clicking the dark background closes the dialog.
                if (event.target === event.currentTarget && !busy) {
                    onClose();
                }
            }}
        >
            <div
                className="dialog"
                role="dialog"
                aria-modal="true"
                aria-labelledby="decrypt-dialog-title"
            >
                <div className="dialog-head">
                    <span className="dialog-icon">
                        <Icon name="key" size={18} />
                    </span>
                    <div>
                        <h2 id="decrypt-dialog-title">Decrypt file</h2>
                        <p className="dialog-file" title={file.originalName}>
                            {file.originalName}
                        </p>
                    </div>
                </div>

                <p className="hint">
                    Enter your vault password. It unlocks your private key for
                    this file only and is not sent to the server. Files that use
                    password encryption ask for the password they were encrypted
                    with instead.
                </p>

                <form onSubmit={handleSubmit} className="dialog-form">
                    <label className="field">
                        <span className="field-label">Vault password</span>
                        <span className="input-wrap">
                            <Icon name="key" size={17} className="input-icon" />
                            <input
                                className="password-input"
                                type="password"
                                value={password}
                                onChange={(event) => setPassword(event.target.value)}
                                placeholder="Vault password"
                                autoComplete="off"
                                autoFocus
                                disabled={busy}
                                aria-label="Vault password"
                            />
                        </span>
                    </label>

                    {error && (
                        <p className="status status-error" role="alert">
                            <Icon name="alert" size={17} className="status-icon" />
                            <span>{error}</span>
                        </p>
                    )}

                    <div className="dialog-actions">
                        <button
                            type="button"
                            className="btn btn-outline"
                            onClick={onClose}
                            disabled={busy}
                        >
                            Cancel
                        </button>
                        <button
                            type="submit"
                            className="btn btn-primary"
                            disabled={busy}
                        >
                            {busy ? (
                                <>
                                    <span className="spinner" aria-hidden="true" />
                                    Decrypting...
                                </>
                            ) : (
                                <>
                                    <Icon name="download" size={16} />
                                    Decrypt &amp; download
                                </>
                            )}
                        </button>
                    </div>
                </form>
            </div>
        </div>
    );
}

export default DecryptDialog;
