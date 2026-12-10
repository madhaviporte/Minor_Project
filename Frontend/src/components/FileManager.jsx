import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import Icon from "./Icon";
import DecryptDialog from "./DecryptDialog";
import ShareDialog from "./ShareDialog";
import { describeFileType } from "../utils/fileType";
import { formatFileSize } from "../utils/formatFileSize";
import { downloadFile } from "../utils/downloadFile";
import {
    deleteStoredFile,
    downloadEncryptedFileWithIntegrity,
    getFiles
} from "../services/fileService";
import { hashesMatch, sha256Hex, shortHash } from "../utils/integrity";
import { shareBlockReason } from "../utils/shareFlow";

const TYPE_OPTIONS = [
    { value: "", label: "All types" },
    { value: "pdf", label: "PDF" },
    { value: "images", label: "Images" },
    { value: "text", label: "Text and CSV" },
    { value: "documents", label: "Documents and sheets" },
    { value: "audio", label: "Audio" },
    { value: "video", label: "Video" },
    { value: "archives", label: "Archives" }
];

const SORT_OPTIONS = [
    { value: "uploadDate:desc", label: "Newest first" },
    { value: "uploadDate:asc", label: "Oldest first" },
    { value: "fileSize:desc", label: "Largest first" },
    { value: "fileSize:asc", label: "Smallest first" },
    { value: "originalName:asc", label: "Name A-Z" },
    { value: "originalName:desc", label: "Name Z-A" }
];

function formatUploadDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "unknown date" : date.toLocaleString();
}

/**
 * The "My Stored Files" section: search, sort, page through, download,
 * decrypt and delete the logged-in user's files.
 *
 * The server filters by the session's user id, so this component can never
 * show or touch another account's files.
 */
function FileManager({
    title = "My Stored Files",
    description = "Encrypted files in your account. Download one to keep a copy, decrypt it with its password, or delete it.",
    limit = 8,
    refreshToken = 0,
    onSummary,
    onActivity,
    compact = false,
    viewAllTo = ""
}) {
    const [files, setFiles] = useState([]);
    const [pagination, setPagination] = useState({
        page: 1,
        totalPages: 1,
        total: 0
    });
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [status, setStatus] = useState({ message: "", type: "info" });

    const [search, setSearch] = useState("");
    const [query, setQuery] = useState("");
    const [sortValue, setSortValue] = useState("uploadDate:desc");
    const [typeFilter, setTypeFilter] = useState("");
    const [page, setPage] = useState(1);

    const [busyId, setBusyId] = useState("");
    const [decryptTarget, setDecryptTarget] = useState(null);
    const [shareTarget, setShareTarget] = useState(null);
    const [reloadKey, setReloadKey] = useState(0);

    // The search text that is currently applied. Used so the debounce below
    // only reloads when the search really changed - setting loading on mount
    // would leave the list stuck on "Loading" when no request follows.
    const appliedSearch = useRef("");

    // Keep the callback in a ref so the data effect does not re-run when the
    // parent passes a new function.
    const summaryCallback = useRef(onSummary);
    useEffect(() => {
        summaryCallback.current = onSummary;
    }, [onSummary]);

    // Wait until the user stops typing before searching.
    useEffect(() => {
        const timer = setTimeout(() => {
            const nextQuery = search.trim();

            if (nextQuery === appliedSearch.current) {
                return;
            }

            appliedSearch.current = nextQuery;
            setLoading(true);
            setQuery(nextQuery);
            setPage(1);
        }, 300);

        return () => clearTimeout(timer);
    }, [search]);

    useEffect(() => {
        let active = true;
        const [sort, order] = sortValue.split(":");

        // `loading` is turned on by the handlers that trigger a reload, so the
        // effect itself only reacts to external data arriving.
        getFiles({ q: query, type: typeFilter, sort, order, page, limit })
            .then((data) => {
                if (!active) return;

                setFiles(data.files);
                setPagination(data.pagination);
                setError("");

                if (summaryCallback.current) {
                    summaryCallback.current(data.summary);
                }
            })
            .catch((requestError) => {
                if (!active) return;

                // A 401 has already told the AuthProvider to log out.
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
    }, [query, typeFilter, sortValue, page, limit, refreshToken, reloadKey]);

    async function handleDownload(file) {
        setBusyId(file.fileId);

        try {
            const {
                blob: encryptedBlob,
                sha256: serverSha256,
                status: integrityStatus
            } = await downloadEncryptedFileWithIntegrity(file.fileId);

            // Additional check in the browser: hash the bytes that actually
            // arrived and compare them with the hash the server reported.
            const localSha256 = await sha256Hex(encryptedBlob);

            if (!serverSha256 || !hashesMatch(localSha256, serverSha256)) {
                throw new Error(
                    "The downloaded file failed its SHA-256 integrity check (the bytes received do not match the hash the server reported), so it was not saved."
                );
            }

            downloadFile(encryptedBlob, `${file.originalName}.sfs`);

            const shaNote = `SHA-256 ${shortHash(localSha256)}...`;

            setStatus({
                type: "success",
                message:
                    integrityStatus === "verified"
                        ? `Downloaded "${file.originalName}.sfs" and verified it (${shaNote} matches the hash recorded at upload). Use Decrypt to restore the original file.`
                        : `Downloaded "${file.originalName}.sfs". The browser matched the server's hash (${shaNote}), but this file was stored before hashes were recorded, so it cannot be compared with the original upload.`
            });

            // The backend recorded a download for this file.
            if (onActivity) onActivity();
        } catch (downloadError) {
            setStatus({ type: "error", message: downloadError.message });
        } finally {
            setBusyId("");
        }
    }

    async function handleDelete(file) {
        const confirmed = window.confirm(
            `Delete "${file.originalName}"?\n\nThe encrypted file and its record will be removed permanently. This cannot be undone.`
        );

        if (!confirmed) return;

        setBusyId(file.fileId);

        try {
            await deleteStoredFile(file.fileId);

            setStatus({
                type: "success",
                message: `Deleted "${file.originalName}".`
            });

            // The backend recorded a delete for this file.
            if (onActivity) onActivity();

            // Stepping back a page is friendlier than showing an empty page.
            setLoading(true);

            if (files.length === 1 && page > 1) {
                setPage((current) => current - 1);
            } else {
                setReloadKey((current) => current + 1);
            }
        } catch (deleteError) {
            setStatus({ type: "error", message: deleteError.message });
        } finally {
            setBusyId("");
        }
    }

    const hasFiles = files.length > 0;
    const isSearching = query.length > 0 || typeFilter !== "";
    const rowBusy = busyId !== "";

    let countLabel;

    if (isSearching) {
        countLabel = `${pagination.total} matching file${
            pagination.total === 1 ? "" : "s"
        }`;
    } else if (compact && pagination.total > files.length) {
        countLabel = `Showing ${files.length} most recent of ${pagination.total} encrypted files`;
    } else {
        countLabel = `${pagination.total} encrypted file${
            pagination.total === 1 ? "" : "s"
        } stored`;
    }

    return (
        <section className="panel">
            <div className="panel-heading">
                <span className="step-badge">
                    <Icon name="folder" size={15} />
                </span>
                <div className="panel-heading-text">
                    <h2>{title}</h2>
                    <p className="hint">{description}</p>
                </div>

                <div className="panel-actions">
                    {viewAllTo && (
                        <Link to={viewAllTo} className="btn btn-small btn-outline">
                            View all files
                            <Icon name="arrowRight" size={15} />
                        </Link>
                    )}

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

            {!compact && (
            <div className="file-toolbar">
                <label className="search-field">
                    <Icon name="search" size={16} className="input-icon" />
                    <input
                        type="search"
                        className="search-input"
                        placeholder="Search by file name"
                        value={search}
                        onChange={(event) => setSearch(event.target.value)}
                        aria-label="Search your files by name"
                    />
                </label>

                <label className="sort-field">
                    <span className="sort-label">Type</span>
                    <select
                        className="sort-select"
                        value={typeFilter}
                        onChange={(event) => {
                            setLoading(true);
                            setTypeFilter(event.target.value);
                            setPage(1);
                        }}
                        aria-label="Filter files by type"
                    >
                        {TYPE_OPTIONS.map((option) => (
                            <option key={option.value} value={option.value}>
                                {option.label}
                            </option>
                        ))}
                    </select>
                </label>

                <label className="sort-field">
                    <span className="sort-label">Sort</span>
                    <select
                        className="sort-select"
                        value={sortValue}
                        onChange={(event) => {
                            setLoading(true);
                            setSortValue(event.target.value);
                            setPage(1);
                        }}
                        aria-label="Sort files"
                    >
                        {SORT_OPTIONS.map((option) => (
                            <option key={option.value} value={option.value}>
                                {option.label}
                            </option>
                        ))}
                    </select>
                </label>
            </div>
            )}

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

            {!error && loading && !hasFiles && (
                <p className="muted-note">Loading your files...</p>
            )}

            {!error && !loading && !hasFiles && (
                <div
                    className={
                        compact
                            ? "empty-state empty-state-compact"
                            : "empty-state"
                    }
                >
                    <span className="empty-state-icon">
                        <Icon name="folder" size={22} />
                    </span>
                    <p>
                        {isSearching
                            ? "No files match these filters"
                            : "No files stored yet"}
                    </p>
                    <span className="empty-state-text">
                        {isSearching
                            ? "Try a different name or another file type, or clear the filter."
                            : compact
                            ? "Encrypt and upload a file to see it here."
                            : "Select a file, enter a password and click \"Encrypt & upload\" to store your first encrypted file."}
                    </span>
                </div>
            )}

            {hasFiles && (
                <>
                    <p className="list-count">{countLabel}</p>

                    <ul className="file-list">
                        {files.map((file) => {
                            const fileType = describeFileType({ name: file.originalName });

                            return (
                                <li key={file.fileId} className="file-item">
                                    <span className="file-item-icon">
                                        <Icon name={fileType.icon} size={16} />
                                    </span>

                                    <div className="file-info">
                                        <span className="file-name" title={file.originalName}>
                                            {file.originalName}
                                        </span>
                                        <span className="file-meta-row">
                                            <span className="file-meta">
                                                {fileType.label}
                                            </span>
                                            <span
                                                className="file-meta-dot"
                                                aria-hidden="true"
                                            >
                                                &middot;
                                            </span>
                                            <span className="file-meta">
                                                {formatFileSize(file.fileSize)}
                                            </span>
                                            <span
                                                className="file-meta-dot"
                                                aria-hidden="true"
                                            >
                                                &middot;
                                            </span>
                                            <span className="file-meta">
                                                {formatUploadDate(file.uploadDate)}
                                            </span>
                                            <span
                                                className="file-meta-dot"
                                                aria-hidden="true"
                                            >
                                                &middot;
                                            </span>
                                            <span
                                                className="file-meta"
                                                title={
                                                    file.encryptedSha256
                                                        ? `SHA-256 ${file.encryptedSha256}`
                                                        : "No stored hash: uploaded before integrity checking"
                                                }
                                            >
                                                {file.encryptedSha256
                                                    ? `SHA-256 ${shortHash(
                                                          file.encryptedSha256
                                                      )}`
                                                    : "SHA-256 not recorded"}
                                            </span>
                                        </span>
                                    </div>

                                    <div className="file-item-actions">
                                        <button
                                            type="button"
                                            className="btn btn-small btn-secondary"
                                            onClick={() => handleDownload(file)}
                                            disabled={rowBusy || loading}
                                            aria-label={`Download encrypted ${file.originalName}`}
                                            title="Download the encrypted .sfs file"
                                        >
                                            <Icon name="download" size={15} />
                                            {busyId === file.fileId
                                                ? "Working"
                                                : "Download"}
                                        </button>

                                        <button
                                            type="button"
                                            className="btn btn-small btn-outline"
                                            onClick={() => setDecryptTarget(file)}
                                            disabled={rowBusy || loading}
                                            aria-label={`Decrypt ${file.originalName}`}
                                            title="Download and decrypt with its password"
                                        >
                                            <Icon name="key" size={15} />
                                            Decrypt
                                        </button>

                                        <button
                                            type="button"
                                            className="btn btn-small btn-outline"
                                            onClick={() => setShareTarget(file)}
                                            disabled={
                                                rowBusy ||
                                                loading ||
                                                Boolean(shareBlockReason(file))
                                            }
                                            aria-label={`Share ${file.originalName}`}
                                            title={
                                                shareBlockReason(file) ||
                                                "Share this file with another account"
                                            }
                                        >
                                            <Icon name="user" size={15} />
                                            Share
                                        </button>

                                        <button
                                            type="button"
                                            className="btn btn-small btn-danger"
                                            onClick={() => handleDelete(file)}
                                            disabled={rowBusy || loading}
                                            aria-label={`Delete ${file.originalName}`}
                                            title="Delete this encrypted file"
                                        >
                                            <Icon name="trash" size={15} />
                                            Delete
                                        </button>
                                    </div>
                                </li>
                            );
                        })}
                    </ul>

                    {!compact && pagination.totalPages > 1 && (
                        <div className="pagination">
                            <button
                                type="button"
                                className="btn btn-small btn-outline"
                                onClick={() => {
                                    setLoading(true);
                                    setPage((current) => current - 1);
                                }}
                                disabled={page <= 1 || loading}
                            >
                                Previous
                            </button>

                            <span className="page-info">
                                Page {pagination.page} of {pagination.totalPages}
                            </span>

                            <button
                                type="button"
                                className="btn btn-small btn-outline"
                                onClick={() => {
                                    setLoading(true);
                                    setPage((current) => current + 1);
                                }}
                                disabled={page >= pagination.totalPages || loading}
                            >
                                Next
                            </button>
                        </div>
                    )}
                </>
            )}

            {decryptTarget && (
                <DecryptDialog
                    file={decryptTarget}
                    onClose={() => setDecryptTarget(null)}
                    onDone={(message) => setStatus({ type: "success", message })}
                />
            )}

            {shareTarget && (
                <ShareDialog
                    file={shareTarget}
                    onClose={() => setShareTarget(null)}
                    onDone={(message) => setStatus({ type: "success", message })}
                />
            )}
        </section>
    );
}

export default FileManager;
