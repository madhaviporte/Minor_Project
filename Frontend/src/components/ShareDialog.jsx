import { useEffect, useState } from "react";

import Icon from "./Icon";
import { useKeys } from "../context/keyContext";
import { downloadEncryptedFileForSharing, createSfs3EnvelopeWithVault } from "../utils/sfs3Share";
import {
    assertSfs2ForSharing,
    createShareAction,
    lookupRecipientAction,
    shareBlockReason
} from "../utils/shareFlow";
import { shortHash } from "../utils/integrity";
import {
    createShare as createShareRequest,
    lookupRecipient
} from "../services/shareService";

/**
 * Share one SFS2 file with another account.
 *
 * Two steps, each a single request:
 *
 *   1. Look the recipient up by exact email. The server returns their PUBLIC
 *      key; the screen shows the name, email and key fingerprint so the sender
 *      can check that this is the right person.
 *   2. Enter the vault password and confirm. The browser downloads the
 *      encrypted file, unwraps its AES key with the owner's private key, and
 *      re-wraps it with the recipient's public key (SFS3). Only that envelope
 *      is posted - never the raw key, never the private key, never the
 *      password.
 *
 * The vault is locked again in a finally block inside
 * `createSfs3EnvelopeWithVault`, whether the share succeeds or fails.
 */
function ShareDialog({ file, onClose, onDone }) {
    const { unlock, lock } = useKeys();

    const [step, setStep] = useState("email");
    const [email, setEmail] = useState("");
    const [lookupBusy, setLookupBusy] = useState(false);
    const [recipient, setRecipient] = useState(null);

    const [password, setPassword] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

    const blocked = shareBlockReason(file);

    // Close on Escape while nothing is running.
    useEffect(() => {
        function handleKeyDown(event) {
            if (event.key === "Escape" && !busy && !lookupBusy) {
                onClose();
            }
        }

        window.addEventListener("keydown", handleKeyDown);
        return () => window.removeEventListener("keydown", handleKeyDown);
    }, [onClose, busy, lookupBusy]);

    async function handleLookup(event) {
        event.preventDefault();

        if (lookupBusy || busy) return;

        setLookupBusy(true);
        setError("");

        try {
            const result = await lookupRecipientAction({
                email,
                lookup: lookupRecipient
            });

            if (!result.ok) {
                setError(result.message);
                return;
            }

            setRecipient(result.recipient);
            setEmail(result.email);
            setStep("confirm");
        } catch (lookupError) {
            setError(lookupError.message);
        } finally {
            setLookupBusy(false);
        }
    }

    async function handleShare(event) {
        event.preventDefault();

        // Guard against a double click or Enter pressed twice.
        if (busy || lookupBusy) return;

        if (!password) {
            setError("Please enter your vault password.");
            return;
        }

        if (blocked) {
            setError(blocked);
            return;
        }

        setBusy(true);
        setError("");

        try {
            // 1. The same verified download the owner would make.
            const { bytes, sha256 } = await downloadEncryptedFileForSharing(
                file.fileId
            );

            // 2. An SFS1 file has no file key to wrap, so refuse it here,
            // before the password is used.
            assertSfs2ForSharing(bytes);

            // 3. Make the envelope. The vault is unlocked for this one task and
            // locked again inside the helper.
            const envelope = await createSfs3EnvelopeWithVault({
                password,
                unlock,
                lock,
                fileId: file.fileId,
                encryptedSha256: sha256,
                encryptedBytes: bytes,
                recipientPublicKeyBase64: recipient.publicKey
            });

            // 4. Post the envelope. No key and no password is in the request.
            const result = await createShareAction({
                file,
                recipient,
                sfs3Key: envelope.sfs3Key,
                createShare: createShareRequest
            });

            onDone(
                `Shared "${file.originalName}" with ${recipient.name} (${recipient.email}). ${result.message}`
            );
            onClose();
        } catch (shareError) {
            setError(shareError.message);
        } finally {
            // The password is not kept after the attempt.
            setPassword("");
            setBusy(false);
        }
    }

    return (
        <div
            className="dialog-backdrop"
            role="presentation"
            onMouseDown={(event) => {
                if (event.target === event.currentTarget && !busy && !lookupBusy) {
                    onClose();
                }
            }}
        >
            <div
                className="dialog"
                role="dialog"
                aria-modal="true"
                aria-labelledby="share-dialog-title"
            >
                <div className="dialog-head">
                    <span className="dialog-icon">
                        <Icon name="user" size={18} />
                    </span>
                    <div>
                        <h2 id="share-dialog-title">Share file</h2>
                        <p className="dialog-file" title={file.originalName}>
                            {file.originalName}
                        </p>
                    </div>
                </div>

                {blocked ? (
                    <>
                        <p className="status status-error" role="alert">
                            <Icon name="alert" size={17} className="status-icon" />
                            <span>{blocked}</span>
                        </p>

                        <div className="dialog-actions">
                            <button type="button" className="btn btn-outline" onClick={onClose}>
                                Close
                            </button>
                        </div>
                    </>
                ) : step === "email" ? (
                    <form onSubmit={handleLookup} className="dialog-form">
                        <p className="hint">
                            Enter the exact email address of the account that should
                            receive this file. The file stays encrypted; the recipient
                            gets a key that only their private key can open.
                        </p>

                        <label className="field">
                            <span className="field-label">Recipient email</span>
                            <span className="input-wrap">
                                <Icon name="mail" size={17} className="input-icon" />
                                <input
                                    className="text-input"
                                    type="email"
                                    value={email}
                                    onChange={(event) => setEmail(event.target.value)}
                                    placeholder="name@example.com"
                                    autoComplete="off"
                                    autoFocus
                                    disabled={lookupBusy}
                                    aria-label="Recipient email"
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
                                disabled={lookupBusy}
                            >
                                Cancel
                            </button>
                            <button
                                type="submit"
                                className="btn btn-primary"
                                disabled={lookupBusy}
                            >
                                {lookupBusy ? (
                                    <>
                                        <span className="spinner" aria-hidden="true" />
                                        Looking up...
                                    </>
                                ) : (
                                    <>
                                        <Icon name="search" size={16} />
                                        Find recipient
                                    </>
                                )}
                            </button>
                        </div>
                    </form>
                ) : (
                    <form onSubmit={handleShare} className="dialog-form">
                        <div className="recipient-card">
                            <p className="recipient-name">{recipient.name}</p>
                            <p className="recipient-line">{recipient.email}</p>
                            <p className="recipient-line">
                                Key fingerprint:{" "}
                                <span className="fingerprint">
                                    {recipient.fingerprint || "not available"}
                                </span>
                            </p>
                            {recipient.modulusBits > 0 && (
                                <p className="recipient-line">
                                    RSA {recipient.modulusBits}-bit public key
                                </p>
                            )}
                        </div>

                        <p className="hint">
                            Check the name and email. Then enter your vault password:
                            it unlocks your private key for this one share and is
                            never sent to the server.
                        </p>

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

                        <p className="field-note">
                            Encrypted SHA-256: {shortHash(file.encryptedSha256)}...
                        </p>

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
                                onClick={() => {
                                    setStep("email");
                                    setPassword("");
                                    setError("");
                                }}
                                disabled={busy}
                            >
                                Back
                            </button>
                            <button
                                type="submit"
                                className="btn btn-primary"
                                disabled={busy}
                            >
                                {busy ? (
                                    <>
                                        <span className="spinner" aria-hidden="true" />
                                        Sharing...
                                    </>
                                ) : (
                                    <>
                                        <Icon name="user" size={16} />
                                        Confirm and share
                                    </>
                                )}
                            </button>
                        </div>
                    </form>
                )}
            </div>
        </div>
    );
}

export default ShareDialog;
