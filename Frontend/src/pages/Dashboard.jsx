import { useState } from "react";

import UploadPanel from "../components/UploadPanel";
import VaultKeyCard from "../components/VaultKeyCard";
import FileManager from "../components/FileManager";
import RecentActivity from "../components/RecentActivity";
import Icon from "../components/Icon";
import { useAuth } from "../context/authContext";
import { formatFileSize } from "../utils/formatFileSize";

const HERO_FACTS = [
    { icon: "lock", label: "AES-256-GCM" },
    { icon: "key", label: "PBKDF2 · 310,000" },
    { icon: "cloud", label: "20 MB limit" }
];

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
    const [activityToken, setActivityToken] = useState(0);

    // Reload the activity list after an upload, download or delete.
    function refreshActivity() {
        setActivityToken((value) => value + 1);
    }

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
                        only the encrypted <code>.sfs</code> copy. Your password and
                        keys never leave this device.
                    </p>
                </div>

                <ul className="hero-facts" aria-label="Encryption details">
                    {HERO_FACTS.map((fact) => (
                        <li key={fact.label}>
                            <Icon name={fact.icon} size={15} />
                            {fact.label}
                        </li>
                    ))}
                </ul>
            </section>

            <section className="stats-grid" aria-label="Your storage summary">
                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="folder" size={18} />
                    </span>
                    <div className="stat-body">
                        <span className="stat-label">Stored files</span>
                        <span className="stat-value">{summary.totalFiles}</span>
                        <span className="stat-note">encrypted .sfs files</span>
                    </div>
                </div>

                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="cloud" size={18} />
                    </span>
                    <div className="stat-body">
                        <span className="stat-label">Storage used</span>
                        <span className="stat-value">
                            {formatFileSize(summary.totalEncryptedSize)}
                        </span>
                        <span className="stat-note">encrypted bytes on the server</span>
                    </div>
                </div>

                <div className="stat-card">
                    <span className="stat-icon">
                        <Icon name="file" size={18} />
                    </span>
                    <div className="stat-body">
                        <span className="stat-label">Original data</span>
                        <span className="stat-value">
                            {formatFileSize(summary.totalOriginalSize)}
                        </span>
                        <span className="stat-note">before encryption</span>
                    </div>
                </div>
            </section>

            <VaultKeyCard />

            <UploadPanel
                onUploaded={() => {
                    setRefreshToken((value) => value + 1);
                    refreshActivity();
                }}
            />

            <RecentActivity limit={5} refreshToken={activityToken} />

            <FileManager
                title="Stored files"
                description="The 3 most recently uploaded files in your account."
                limit={3}
                compact
                viewAllTo="/files"
                refreshToken={refreshToken}
                onSummary={setSummary}
                onActivity={refreshActivity}
            />
        </>
    );
}

export default Dashboard;
