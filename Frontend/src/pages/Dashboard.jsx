import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import UploadPanel from "../components/UploadPanel";
import FileManager from "../components/FileManager";
import RecentActivity from "../components/RecentActivity";
import Icon from "../components/Icon";
import { useAuth } from "../context/authContext";
import { formatFileSize } from "../utils/formatFileSize";
import { getReceivedShares } from "../services/shareService";

/**
 * The main page after login: a welcome message, the real numbers of the
 * account, the latest activity and the most recent files.
 *
 * Every number comes from the API. Nothing here is a sample or a fake value.
 */
function Dashboard() {
    const { user } = useAuth();

    const [summary, setSummary] = useState({
        totalFiles: 0,
        totalOriginalSize: 0,
        totalEncryptedSize: 0
    });
    const [sharedCount, setSharedCount] = useState(0);
    const [refreshToken, setRefreshToken] = useState(0);
    const [activityToken, setActivityToken] = useState(0);

    // Reload the activity list after an upload, download or delete.
    function refreshActivity() {
        setActivityToken((value) => value + 1);
    }

    // How many files other accounts have shared with this user.
    useEffect(() => {
        let active = true;

        getReceivedShares({ limit: 1 })
            .then((data) => {
                if (!active) return;

                const total = data.pagination ? data.pagination.total : 0;
                setSharedCount(total);
            })
            .catch(() => {
                // The dashboard still works without this one number.
            });

        return () => {
            active = false;
        };
    }, [refreshToken]);

    const firstName = user.name.split(" ")[0];

    return (
        <>
            <section className="page-head page-head-row">
                <div>
                    <h1>Welcome back, {firstName}</h1>
                    <p>
                        Encrypt any file in your browser, then store only the
                        encrypted copy. Your password and keys never leave this
                        device.
                    </p>
                </div>

                <div className="page-actions">
                    <Link to="/files" className="btn btn-outline">
                        <Icon name="folder" size={16} />
                        View files
                    </Link>
                    <Link to="/upload" className="btn btn-primary">
                        <Icon name="upload" size={16} />
                        Upload file
                    </Link>
                </div>
            </section>

            <section className="stats-grid" aria-label="Your storage summary">
                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="folder" size={18} />
                    </span>
                    <div className="stat-body">
                        <span className="stat-label">Total files</span>
                        <span className="stat-value">{summary.totalFiles}</span>
                        <span className="stat-note">encrypted .sfs files stored</span>
                    </div>
                </div>

                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="lock" size={18} />
                    </span>
                    <div className="stat-body">
                        <span className="stat-label">Encrypted storage</span>
                        <span className="stat-value">
                            {formatFileSize(summary.totalEncryptedSize)}
                        </span>
                        <span className="stat-note">
                            {formatFileSize(summary.totalOriginalSize)} before
                            encryption
                        </span>
                    </div>
                </div>

                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="user" size={18} />
                    </span>
                    <div className="stat-body">
                        <span className="stat-label">Shared with me</span>
                        <span className="stat-value">{sharedCount}</span>
                        <Link className="stat-link" to="/shared">
                            Open shared files
                            <Icon name="arrowRight" size={14} />
                        </Link>
                    </div>
                </div>
            </section>

            <section className="panel quick-upload">
                <div className="panel-heading">
                    <span className="step-badge">
                        <Icon name="upload" size={15} />
                    </span>
                    <div className="panel-heading-text">
                        <h2>Quick upload</h2>
                        <p className="hint">
                            Pick a file, choose a password (or use your key pair),
                            and upload the encrypted copy.
                        </p>
                    </div>
                </div>

                <UploadPanel
                    onUploaded={() => {
                        setRefreshToken((value) => value + 1);
                        refreshActivity();
                    }}
                />
            </section>

            <div className="dashboard-split">
                <RecentActivity limit={5} refreshToken={activityToken} />

                <FileManager
                    title="Recent files"
                    description="The 3 most recently uploaded files in your account."
                    limit={3}
                    compact
                    viewAllTo="/files"
                    refreshToken={refreshToken}
                    onSummary={setSummary}
                    onActivity={refreshActivity}
                />
            </div>
        </>
    );
}

export default Dashboard;
