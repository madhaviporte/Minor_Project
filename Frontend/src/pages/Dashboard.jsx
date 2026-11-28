import { useState } from "react";

import UploadPanel from "../components/UploadPanel";
import FileManager from "../components/FileManager";
import Icon from "../components/Icon";
import { useAuth } from "../context/authContext";
import { formatFileSize } from "../utils/formatFileSize";

/**
 * The main page after login: a welcome message, the user's storage summary,
 * the upload panel and their files.
 */
function Dashboard() {
    const { user } = useAuth();

    const [summary, setSummary] = useState({
        totalFiles: 0,
        totalOriginalSize: 0,
        totalEncryptedSize: 0
    });
    const [refreshToken, setRefreshToken] = useState(0);

    const firstName = user.name.split(" ")[0];

    return (
        <>
            <section className="hero">
                <div className="hero-text">
                    <span className="badge">
                        <Icon name="shield" size={14} />
                        Private encrypted storage
                    </span>

                    <h1>Welcome back, {firstName}</h1>

                    <p className="hero-sub">
                        Encrypt any file in your browser with AES-256-GCM, then store
                        only the encrypted <code>.sfs</code> copy. Your files, your
                        password and your keys never leave this device in readable
                        form.
                    </p>
                </div>

                <div className="hero-side">
                    <ul className="hero-facts">
                        <li>
                            <Icon name="lock" size={15} />
                            AES-256-GCM
                        </li>
                        <li>
                            <Icon name="key" size={15} />
                            PBKDF2 &middot; 310,000
                        </li>
                        <li>
                            <Icon name="cloud" size={15} />
                            20 MB limit
                        </li>
                    </ul>
                </div>
            </section>

            <section className="stats-grid" aria-label="Your storage summary">
                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="folder" size={18} />
                    </span>
                    <span className="stat-label">Stored files</span>
                    <span className="stat-value">{summary.totalFiles}</span>
                    <span className="stat-note">in your account</span>
                </div>

                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="cloud" size={18} />
                    </span>
                    <span className="stat-label">Encrypted storage used</span>
                    <span className="stat-value">
                        {formatFileSize(summary.totalEncryptedSize)}
                    </span>
                    <span className="stat-note">
                        {formatFileSize(summary.totalOriginalSize)} of original data
                    </span>
                </div>
            </section>

            <UploadPanel onUploaded={() => setRefreshToken((value) => value + 1)} />

            <FileManager
                title="My Stored Files"
                description="Search, sort, download, decrypt or delete your encrypted files."
                limit={8}
                refreshToken={refreshToken}
                onSummary={setSummary}
            />
        </>
    );
}

export default Dashboard;
