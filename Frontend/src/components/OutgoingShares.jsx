import { useEffect, useState } from "react";

import Icon from "./Icon";
import { outgoingShareRow, revokeShareAction } from "../utils/shareFlow";
import { getOutgoingShares, revokeShare } from "../services/shareService";

/**
 * Files this user has shared, with a Revoke button on the active ones.
 *
 * The server lists only shares whose owner is the signed-in user. Revoking
 * keeps the row (it shows as "Revoked") but takes the file out of the
 * recipient's list, because every recipient query filters on "active".
 */
function OutgoingShares({ refreshToken = 0 }) {
    const [rows, setRows] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [status, setStatus] = useState({ message: "", type: "info" });
    const [busyId, setBusyId] = useState("");
    const [reloadKey, setReloadKey] = useState(0);

    useEffect(() => {
        let active = true;

        getOutgoingShares({ limit: 20 })
            .then((data) => {
                if (!active) return;

                setRows((data.shares || []).map(outgoingShareRow));
                setError("");
            })
            .catch((requestError) => {
                if (!active) return;

                if (requestError.status !== 401) {
                    setError(requestError.message);
                }
            })
            .finally(() => {
                if (active) setLoading(false);
            });

        return () => {
            active = false;
        };
    }, [refreshToken, reloadKey]);

    async function handleRevoke(row) {
        const confirmed = window.confirm(
            `Revoke the share of "${row.fileName}" with ${row.recipientEmail}?\n\nThey will no longer be able to download it. A copy they already downloaded and decrypted cannot be recalled.`
        );

        if (!confirmed) return;

        setBusyId(row.shareId);
        setStatus({ message: "", type: "info" });

        try {
            const result = await revokeShareAction(row.shareId, { revoke: revokeShare });

            setRows((current) =>
                current.map((item) =>
                    item.shareId === row.shareId
                        ? { ...item, active: false, statusLabel: "Revoked", canRevoke: false }
                        : item
                )
            );

            setStatus({ type: "success", message: result.message });
        } catch (revokeError) {
            setStatus({ type: "error", message: revokeError.message });
        } finally {
            setBusyId("");
        }
    }

    const hasRows = rows.length > 0;

    return (
        <section className="panel">
            <div className="panel-heading">
                <span className="step-badge">
                    <Icon name="user" size={15} />
                </span>
                <div className="panel-heading-text">
                    <h2>Files Shared By Me</h2>
                    <p className="hint">
                        Files you have shared with other accounts. Revoke a share to
                        stop further downloads.
                    </p>
                </div>

                <div className="panel-actions">
                    <button
                        type="button"
                        className="btn btn-small btn-outline"
                        onClick={() => {
                            setLoading(true);
                            setReloadKey((current) => current + 1);
                        }}
                        disabled={loading}
                    >
                        <Icon name="refresh" size={15} />
                        {loading ? "Loading" : "Refresh"}
                    </button>
                </div>
            </div>

            {status.message && (
                <p
                    className={`status status-${status.type}`}
                    role={status.type === "error" ? "alert" : "status"}
                >
                    <Icon
                        name={status.type === "error" ? "alert" : "check"}
                        size={17}
                        className="status-icon"
                    />
                    <span>{status.message}</span>
                </p>
            )}

            {error && (
                <p className="status status-error" role="alert">
                    <Icon name="alert" size={17} className="status-icon" />
                    <span>{error}</span>
                </p>
            )}

            {!error && loading && !hasRows && (
                <p className="muted-note">Loading your shares...</p>
            )}

            {!error && !loading && !hasRows && (
                <div className="empty-state empty-state-compact">
                    <span className="empty-state-icon">
                        <Icon name="user" size={22} />
                    </span>
                    <p>No outgoing shares</p>
                    <span className="empty-state-text">
                        Use the Share button on a file to give another account access
                        to it.
                    </span>
                </div>
            )}

            {hasRows && (
                <ul className="file-list">
                    {rows.map((row) => (
                        <li key={row.shareId} className="file-item">
                            <span className="file-item-icon">
                                <Icon name="file" size={16} />
                            </span>

                            <div className="file-info">
                                <span className="file-name" title={row.fileName}>
                                    {row.fileName}
                                </span>
                                <span className="file-meta-row">
                                    <span className="file-meta">
                                        {row.recipientName} &middot; {row.recipientEmail}
                                    </span>
                                    <span className="file-meta-dot" aria-hidden="true">
                                        &middot;
                                    </span>
                                    <span className="file-meta">{row.createdAt}</span>
                                    <span className="file-meta-dot" aria-hidden="true">
                                        &middot;
                                    </span>
                                    <span className="file-meta">{row.statusLabel}</span>
                                </span>
                            </div>

                            <div className="file-item-actions">
                                {row.canRevoke ? (
                                    <button
                                        type="button"
                                        className="btn btn-small btn-danger"
                                        onClick={() => handleRevoke(row)}
                                        disabled={busyId !== "" || loading}
                                        aria-label={`Revoke the share of ${row.fileName}`}
                                    >
                                        <Icon name="x" size={15} />
                                        {busyId === row.shareId ? "Revoking" : "Revoke"}
                                    </button>
                                ) : (
                                    <span className="muted-note">Revoked</span>
                                )}
                            </div>
                        </li>
                    ))}
                </ul>
            )}
        </section>
    );
}

export default OutgoingShares;
