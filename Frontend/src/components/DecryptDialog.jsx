import { useEffect, useState } from "react";

import Icon from "./Icon";
import { decryptFile } from "../utils/fileEncryption";
import { downloadFile } from "../utils/downloadFile";
import { downloadEncryptedFile } from "../services/fileService";

/**
 * Ask for the password of one stored file, then decrypt it in the browser.
 *
 * The encrypted bytes are fetched, decrypted here, and only then saved. If the
 * password is wrong (or the file was modified) AES-GCM authentication fails
 * and nothing is downloaded.
 *
 * The password stays in this component's state and is never sent anywhere.
 */
function DecryptDialog({ file, onClose, onDone }) {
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

            const { data, fileName } = await decryptFile(encryptedFile, password);
            const restoredName = fileName || file.originalName;

            downloadFile(data, restoredName);
            onDone(`Decrypted and downloaded "${restoredName}".`);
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
                    Enter the password you used when encrypting this file. It is used
                    only in this browser and is not sent to the server.
                </p>

                <form onSubmit={handleSubmit} className="dialog-form">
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
