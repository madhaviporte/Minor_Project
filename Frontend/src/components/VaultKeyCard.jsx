import { useState } from "react";

import Icon from "./Icon";
import PasswordInput from "./PasswordInput";
import { useKeys } from "../context/keyContext";
import { MIN_VAULT_PASSWORD_LENGTH } from "../utils/keyEncryption";

const STATUS_ICONS = {
    success: "check",
    error: "alert",
    info: "info"
};

function StatusMessage({ message, busy }) {
    if (busy) {
        return (
            <p className="status status-info" role="status" aria-live="polite">
                <span className="spinner" aria-hidden="true" />
                <span>{message.text || "Working, please wait..."}</span>
            </p>
        );
    }

    if (!message.text) {
        return null;
    }

    return (
        <p
            className={`status status-${message.type}`}
            role={message.type === "error" ? "alert" : "status"}
            aria-live="polite"
        >
            <Icon
                name={STATUS_ICONS[message.type] || "info"}
                size={17}
                className="status-icon"
            />
            <span>{message.text}</span>
        </p>
    );
}

function KeyDetail({ label, value, mono }) {
    return (
        <div className="vault-detail">
            <span className="vault-detail-label">{label}</span>
            <span className={mono ? "vault-detail-value vault-mono" : "vault-detail-value"}>
                {value}
            </span>
        </div>
    );
}

/**
 * Key pair card (Phase 2A).
 *
 * Shows one of four states: checking, no keys yet, locked, or unlocked.
 * When the account has a key pair, normal "Encrypt & upload" writes SFS2
 * hybrid files with the public key, even while the vault is locked. Decrypt
 * and Share ask for the vault password to unlock the private key for that one
 * operation. Password-based SFS1 uploads and the portable "Encrypt & download
 * copy" action are not blocked by the key state.
 *
 * The vault password stays in this component's state and is used only by
 * keyEncryption.js. It is never passed to the API.
 */
function VaultKeyCard() {
    const { status, metadata, createKeys, unlock, lock } = useKeys();

    const [vaultPassword, setVaultPassword] = useState("");
    const [confirmPassword, setConfirmPassword] = useState("");
    const [busy, setBusy] = useState(false);
    const [message, setMessage] = useState({ text: "", type: "info" });

    async function handleCreate(event) {
        event.preventDefault();

        if (busy) return;

        if (vaultPassword.length < MIN_VAULT_PASSWORD_LENGTH) {
            setMessage({
                text: `Please choose a vault password with at least ${MIN_VAULT_PASSWORD_LENGTH} characters.`,
                type: "error"
            });
            return;
        }

        if (vaultPassword !== confirmPassword) {
            setMessage({ text: "The two vault passwords do not match.", type: "error" });
            return;
        }

        setBusy(true);
        setMessage({ text: "Generating your RSA key pair in this browser...", type: "info" });

        try {
            await createKeys(vaultPassword);
            setVaultPassword("");
            setConfirmPassword("");
            setMessage({
                text: "Key pair created and unlocked. Only the public key and the encrypted private key were sent to the server - your vault password never left this browser.",
                type: "success"
            });
        } catch (error) {
            setMessage({ text: `Could not create the key pair: ${error.message}`, type: "error" });
        } finally {
            setBusy(false);
        }
    }

    async function handleUnlock(event) {
        event.preventDefault();

        if (busy) return;

        if (!vaultPassword) {
            setMessage({ text: "Please enter your vault password.", type: "error" });
            return;
        }

        setBusy(true);
        setMessage({ text: "Unlocking your private key in this browser...", type: "info" });

        try {
            await unlock(vaultPassword);
            setVaultPassword("");
            setMessage({
                text: "Private key unlocked. It stays in memory only until you lock it, log out or reload the page.",
                type: "success"
            });
        } catch (error) {
            setMessage({ text: error.message, type: "error" });
        } finally {
            setBusy(false);
        }
    }

    function handleLock() {
        lock();
        setVaultPassword("");
        setConfirmPassword("");
        setMessage({
            text: "Private key removed from memory. The encrypted copy on the server was not changed.",
            type: "info"
        });
    }

    return (
        <section className="panel vault-card">
            <div className="panel-heading">
                <span className="step-badge">
                    <Icon name="key" size={15} />
                </span>

                <div className="panel-heading-text">
                    <h2>Your encryption key pair</h2>
                    <p className="hint">
                        An RSA-OAEP 2048-bit key pair, created here in your browser.
                        The server stores your public key and a copy of your private key
                        that only your vault password can open.
                    </p>
                </div>

                {status === "locked" && (
                    <span className="vault-pill vault-pill-locked">
                        <Icon name="lock" size={13} />
                        Locked
                    </span>
                )}

                {status === "unlocked" && (
                    <span className="vault-pill vault-pill-unlocked">
                        <Icon name="check" size={13} />
                        Unlocked
                    </span>
                )}
            </div>

            {status === "checking" && (
                <p className="status status-info" role="status" aria-live="polite">
                    <span className="spinner" aria-hidden="true" />
                    <span>Checking whether this account already has a key pair...</span>
                </p>
            )}

            {status === "none" && (
                <form className="vault-form" onSubmit={handleCreate}>
                    <p className="vault-note">
                        You do not have a key pair yet. Choose a vault password below.
                        It is separate from your login password and is{" "}
                        <strong>never sent to the server</strong> - if you lose it, nobody
                        can recover your private key.
                    </p>

                    <PasswordInput
                        password={vaultPassword}
                        onPasswordChange={setVaultPassword}
                        disabled={busy}
                        label="Vault password"
                        placeholder={`At least ${MIN_VAULT_PASSWORD_LENGTH} characters`}
                        note="Used only in this browser to encrypt your private key."
                    />

                    <PasswordInput
                        password={confirmPassword}
                        onPasswordChange={setConfirmPassword}
                        disabled={busy}
                        label="Confirm vault password"
                        placeholder="Type it again"
                    />

                    <div className="vault-actions">
                        <button type="submit" className="btn btn-primary" disabled={busy}>
                            <Icon name="key" size={16} />
                            Create key pair
                        </button>
                    </div>
                </form>
            )}

            {status === "locked" && (
                <form className="vault-form" onSubmit={handleUnlock}>
                    <div className="vault-details">
                        <KeyDetail
                            label="Fingerprint (SHA-256)"
                            value={metadata.fingerprint}
                            mono
                        />
                        <KeyDetail
                            label="Algorithm"
                            value={`${metadata.algorithm} - ${metadata.modulusBits} bits`}
                        />
                        <KeyDetail
                            label="Created"
                            value={
                                metadata.keyCreatedAt
                                    ? new Date(metadata.keyCreatedAt).toLocaleString()
                                    : "Unknown"
                            }
                        />
                    </div>

                    <PasswordInput
                        password={vaultPassword}
                        onPasswordChange={setVaultPassword}
                        disabled={busy}
                        label="Vault password"
                        placeholder="Vault password for this account"
                        note="The encrypted private key is downloaded and opened here. The password is not sent anywhere."
                    />

                    <div className="vault-actions">
                        <button type="submit" className="btn btn-primary" disabled={busy}>
                            <Icon name="key" size={16} />
                            Unlock key
                        </button>
                    </div>
                </form>
            )}

            {status === "unlocked" && (
                <div className="vault-form">
                    <div className="vault-details">
                        <KeyDetail
                            label="Fingerprint (SHA-256)"
                            value={metadata.fingerprint}
                            mono
                        />
                        <KeyDetail
                            label="Algorithm"
                            value={`${metadata.algorithm} - ${metadata.modulusBits} bits`}
                        />
                        <KeyDetail
                            label="Created"
                            value={
                                metadata.keyCreatedAt
                                    ? new Date(metadata.keyCreatedAt).toLocaleString()
                                    : "Unknown"
                            }
                        />
                    </div>

                    <p className="vault-note">
                        The private key is in this tab's memory. It is removed when you
                        lock it, log out or reload the page.
                    </p>

                    <div className="vault-actions">
                        <button
                            type="button"
                            className="btn btn-secondary"
                            onClick={handleLock}
                            disabled={busy}
                        >
                            <Icon name="lock" size={16} />
                            Lock key
                        </button>
                    </div>
                </div>
            )}

            <StatusMessage message={message} busy={busy} />
        </section>
    );
}

export default VaultKeyCard;
