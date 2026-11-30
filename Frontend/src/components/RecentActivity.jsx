import { useEffect, useState } from "react";

import Icon from "./Icon";
import { getActivities } from "../services/activityService";

/**
 * How each stored activity type is shown. The server stores only the type,
 * the file name and the time, so every label is built here.
 */
const ACTIVITY_META = {
    upload: { icon: "upload", label: "Encrypted file uploaded", tone: "upload" },
    download: { icon: "download", label: "Encrypted file downloaded", tone: "download" },
    delete: { icon: "trash", label: "File deleted", tone: "delete" }
};

function formatActivityTime(value) {
    const date = new Date(value);

    return Number.isNaN(date.getTime()) ? "unknown time" : date.toLocaleString();
}

/**
 * The latest actions on this account. The list is read from the backend, which
 * only ever returns the logged-in user's own rows.
 *
 * `refreshToken` is bumped by the dashboard after an upload, download or
 * delete, which reloads the list without any polling.
 */
function RecentActivity({ limit = 5, refreshToken = 0 }) {
    const [activities, setActivities] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");

    useEffect(() => {
        let active = true;

        getActivities(limit)
            .then((data) => {
                if (!active) return;

                setActivities(data.activities);
                setError("");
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
    }, [limit, refreshToken]);

    return (
        <section className="panel activity-panel">
            <div className="panel-heading">
                <span className="step-badge">
                    <Icon name="activity" size={15} />
                </span>
                <div className="panel-heading-text">
                    <h2>Recent activity</h2>
                    <p className="hint">
                        Your latest {limit} actions. Only file names and times are
                        recorded - never passwords or file contents.
                    </p>
                </div>
            </div>

            {error && (
                <p className="status status-error" role="alert">
                    <Icon name="alert" size={17} className="status-icon" />
                    <span>{error}</span>
                </p>
            )}

            {!error && loading && activities.length === 0 && (
                <p className="muted-note">Loading activity...</p>
            )}

            {!error && !loading && activities.length === 0 && (
                <div className="empty-state empty-state-compact">
                    <span className="empty-state-icon">
                        <Icon name="activity" size={22} />
                    </span>
                    <p>No activity yet</p>
                    <span className="empty-state-text">
                        Uploads, downloads and deletions will appear here.
                    </span>
                </div>
            )}

            {activities.length > 0 && (
                <ul className="activity-list">
                    {activities.map((activity) => {
                        const meta = ACTIVITY_META[activity.type] || {
                            icon: "info",
                            label: activity.type,
                            tone: "upload"
                        };

                        return (
                            <li key={activity.id} className="activity-item">
                                <span
                                    className={`activity-icon activity-${meta.tone}`}
                                    aria-hidden="true"
                                >
                                    <Icon name={meta.icon} size={15} />
                                </span>

                                <div className="activity-body">
                                    <span className="activity-title">
                                        {meta.label}
                                    </span>
                                    <span className="activity-meta">
                                        <span
                                            className="activity-file"
                                            title={activity.fileName}
                                        >
                                            {activity.fileName}
                                        </span>
                                        <span
                                            className="file-meta-dot"
                                            aria-hidden="true"
                                        >
                                            &middot;
                                        </span>
                                        <time dateTime={activity.createdAt}>
                                            {formatActivityTime(activity.createdAt)}
                                        </time>
                                    </span>
                                </div>
                            </li>
                        );
                    })}
                </ul>
            )}
        </section>
    );
}

export default RecentActivity;
