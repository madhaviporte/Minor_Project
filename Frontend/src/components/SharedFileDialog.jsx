import { useEffect, useState } from "react";

import Icon from "./Icon";
import { useKeys } from "../context/keyContext";
import { decryptSharedFileWithVault } from "../utils/sfs3Decryption";

/**
 * Ask for the vault password, then decrypt one file that was shared with the
 * signed-in user.
 *
 * All the checks live in `decryptSharedFileWithVault` (Part 5): the share must
 * still be active and belong to this account, the ciphertext must match its
 * SHA-256, the envelope must open with this account's private key and describe
 * this exact file, and the recovered file must match the hash recorded at
 * upload. The file is saved only after every check passes.
 *
 * The vault is locked again on success and on failure, because the helper does
 * that in a finally block.
 */
function SharedFileDialog({ share, onClose, onDone }) {
    const { unlock, lock } = useKeys();

    const [password, setPassword] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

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

        if (busy) return;

        if (!password) {
            setError("Please enter your vault password.");
            return;
        }

        setBusy(true);
        setError("");

        try {
            const result = await decryptSharedFileWithVault({
                shareId: share.shareId,
                password,
                unlock,
                lock
            });

            onDone(
                `Decrypted and downloaded "${result.fileName}" from ${share.senderName}. All integrity checks passed.`
            );
            onClose();
        } catch (decryptError) {
            setError(decryptError.message);
        } finally {
            setPassword("");
            setBusy(false);
        }
    }

    return (
        <div
            className="dialog-backdrop"
            role="presentation"
            onMouseDown={(event) => {
                if (event.target === event.currentTarget && !busy) {
                    onClose();
                }
            }}
        >
            <div
                className="dialog"
                role="dialog"
                aria-modal="true"
                aria-labelledby="shared-file-dialog-title"
            >
                <div className="dialog-head">
                    <span className="dialog-icon">
                        <Icon name="key" size={18} />
                    </span>
                    <div>
                        <h2 id="shared-file-dialog-title">Decrypt shared file</h2>
                        <p className="dialog-file" title={share.fileName}>
                            {share.fileName}
                        </p>
                    </div>
                </div>

                <p className="hint">
                    Shared by {share.senderName} ({share.senderEmail}). Enter your
                    vault password to unlock your private key for this file only. The
                    password and the key are not sent to the server.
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
                        <button type="submit" className="btn btn-primary" disabled={busy}>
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

export default SharedFileDialog;
