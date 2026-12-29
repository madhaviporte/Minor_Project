import { useEffect, useState } from "react";

import Icon from "../components/Icon";
import OutgoingShares from "../components/OutgoingShares";
import SharedFileDialog from "../components/SharedFileDialog";
import { formatFileSize } from "../utils/formatFileSize";
import { incomingShareRow } from "../utils/shareFlow";
import { getReceivedShares } from "../services/shareService";

/**
 * "Shared With Me": every active share the signed-in user received.
 *
 * The server filters on the session's user id and on status "active", so a
 * revoked share simply disappears from this list. The envelope is not in this
 * response: it is fetched for one share at a time when the user decrypts.
 */
function SharedWithMe() {
    const [rows, setRows] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [status, setStatus] = useState({ message: "", type: "info" });
    const [target, setTarget] = useState(null);
    const [reloadKey, setReloadKey] = useState(0);

    useEffect(() => {
        let active = true;

        getReceivedShares({ limit: 20 })
            .then((data) => {
                if (!active) return;

                setRows((data.shares || []).map(incomingShareRow));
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
    }, [reloadKey]);

    const hasRows = rows.length > 0;

    return (
        <>
            <section className="page-head">
                <h1>Shared files</h1>
                <p>
                    Files other accounts shared with you, and files you shared with
                    them. Each one stays encrypted on the server.{" "}
                    <strong>Decrypt &amp; download</strong> checks the hashes, opens
                    the share key with your private key, and saves the original file
                    only if every check passes.
                </p>
            </section>

            <section className="panel">
                <div className="panel-heading">
                    <span className="step-badge">
                        <Icon name="user" size={15} />
                    </span>
                    <div className="panel-heading-text">
                        <h2>Files Shared With Me</h2>
                        <p className="hint">
                            Only active shares are listed. A sender can revoke a share
                            at any time.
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
                    <p className="muted-note">Loading shared files...</p>
                )}

                {!error && !loading && !hasRows && (
                    <div className="empty-state">
                        <span className="empty-state-icon">
                            <Icon name="user" size={22} />
                        </span>
                        <p>No files shared with you</p>
                        <span className="empty-state-text">
                            When another account shares an encrypted file with your
                            email address, it appears here.
                        </span>
                    </div>
                )}

                {hasRows && (
                    <>
                        <p className="list-count">
                            {rows.length} shared file{rows.length === 1 ? "" : "s"}
                        </p>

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
                                                From {row.senderName} &middot;{" "}
                                                {row.senderEmail}
                                            </span>
                                            <span
                                                className="file-meta-dot"
                                                aria-hidden="true"
                                            >
                                                &middot;
                                            </span>
                                            <span className="file-meta">
                                                {formatFileSize(row.fileSize)}
                                            </span>
                                            <span
                                                className="file-meta-dot"
                                                aria-hidden="true"
                                            >
                                                &middot;
                                            </span>
                                            <span className="file-meta">
                                                {row.createdAt}
                                            </span>
                                        </span>
                                    </div>

                                    <div className="file-item-actions">
                                        {row.canDecrypt ? (
                                            <button
                                                type="button"
                                                className="btn btn-small btn-secondary"
                                                onClick={() => {
                                                    setStatus({ message: "", type: "info" });
                                                    setTarget(row);
                                                }}
                                                aria-label={`Decrypt ${row.fileName}`}
                                            >
                                                <Icon name="key" size={15} />
                                                Decrypt &amp; download
                                            </button>
                                        ) : (
                                            <span className="muted-note">
                                                File unavailable
                                            </span>
                                        )}
                                    </div>
                                </li>
                            ))}
                        </ul>
                    </>
                )}
            </section>

            {target && (
                <SharedFileDialog
                    share={target}
                    onClose={() => setTarget(null)}
                    onDone={(message) => setStatus({ type: "success", message })}
                />
            )}

            <OutgoingShares />
        </>
    );
}

export default SharedWithMe;
