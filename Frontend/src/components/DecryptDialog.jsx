import { useEffect, useState } from "react";

import Icon from "./Icon";
import { useKeys } from "../context/keyContext";
import { decryptStoredFile } from "../utils/fileDecryption";
import { downloadFile } from "../utils/downloadFile";
import { downloadEncryptedFile } from "../services/fileService";

/**
 * Ask for the password of one stored file, then decrypt it in the browser.
 *
 * Phase 2B: a stored file can be SFS2 (hybrid, decrypted with the unlocked
 * private key) or SFS1 (password based, exactly as before). The password field
 * is only shown when it is actually needed:
 *
 *   - the vault is locked, so SFS1 is the only option, or
 *   - an SFS1 file was picked and it asked for its password.
 *
 * The encrypted bytes are fetched, decrypted here, and only then saved. If the
 * password is wrong, or the file or its header was modified, authentication
 * fails and nothing is downloaded.
 *
 * The password and the private key stay in this component's memory and are
 * never sent anywhere.
 */
function DecryptDialog({ file, onClose, onDone }) {
    const { privateKey } = useKeys();

    const [password, setPassword] = useState("");
    const [needsPassword, setNeedsPassword] = useState(!privateKey);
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

        if (needsPassword && !password) {
            setError("Please enter the password for this file.");
            return;
        }

        setBusy(true);
        setError("");

        try {
            const encryptedBlob = await downloadEncryptedFile(file.fileId);

            const encryptedFile = new File(
                [encryptedBlob],
                `${file.originalName}.sfs`,
                { type: "application/octet-stream" }
            );

            // expectedMetadata uses the real API field names from
            // File.toPublicJSON(): originalName, mimeType and fileSize (the
            // original size). Only SFS2 compares them, against its header.
            const { data, fileName } = await decryptStoredFile(encryptedFile, {
                password,
                privateKey,
                expectedMetadata: file
            });

            const restoredName = fileName || file.originalName;

            downloadFile(data, restoredName);
            onDone(`Decrypted and downloaded "${restoredName}".`);
            onClose();
        } catch (decryptError) {
            if (decryptError.code === "PASSWORD_REQUIRED") {
                setNeedsPassword(true);
                setError(
                    "This file uses password encryption (SFS1). Enter the password it was encrypted with."
                );
            } else {
                setError(decryptError.message);
            }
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
                    {needsPassword
                        ? "Enter the password you used when encrypting this file. It is used only in this browser and is not sent to the server."
                        : "Your key vault is unlocked, so a key based (SFS2) file is decrypted with your private key right here. If this file uses a password instead, it will ask for it."}
                </p>

                <form onSubmit={handleSubmit} className="dialog-form">
                    {needsPassword && (
                        <label className="field">
                            <span className="field-label">Password</span>
                            <span className="input-wrap">
                                <Icon name="key" size={17} className="input-icon" />
                                <input
                                    className="password-input"
                                    type="password"
                                    value={password}
                                    onChange={(event) => setPassword(event.target.value)}
                                    placeholder="Encryption password"
                                    autoComplete="off"
                                    autoFocus
                                    disabled={busy}
                                    aria-label="Encryption password"
                                />
                            </span>
                        </label>
                    )}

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
