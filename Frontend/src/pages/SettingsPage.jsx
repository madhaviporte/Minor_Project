import { useState } from "react";
import { useNavigate } from "react-router-dom";

import Icon from "../components/Icon";
import ThemeToggle from "../components/ThemeToggle";
import { useAuth } from "../context/authContext";

/**
 * "Settings" page.
 *
 * Only settings that really exist are shown: the account details from the
 * server, the light/dark theme and the sign-out action.
 */
function SettingsPage() {
    const { user, logout } = useAuth();
    const navigate = useNavigate();
    const [loggingOut, setLoggingOut] = useState(false);

    async function handleLogout() {
        setLoggingOut(true);

        try {
            await logout();
        } finally {
            setLoggingOut(false);
            navigate("/login", { replace: true });
        }
    }

    return (
        <>
            <section className="page-head">
                <h1>Settings</h1>
                <p>Your account details and the appearance of this application.</p>
            </section>

            <div className="settings-grid">
                <section className="settings-card">
                    <h2>Account Details</h2>

                    <dl className="detail-list">
                        <div className="detail-row">
                            <dt>Name</dt>
                            <dd>{user.name}</dd>
                        </div>
                        <div className="detail-row">
                            <dt>Email</dt>
                            <dd>{user.email}</dd>
                        </div>
                    </dl>

                    <p className="hint">
                        The email address identifies your account. It is also the
                        address other users type to share a file with you.
                    </p>
                </section>

                <section className="settings-card">
                    <h2>Appearance</h2>

                    <div className="settings-row">
                        <span>
                            <strong>Theme</strong>
                            <small>Choose light or dark colours.</small>
                        </span>
                        <ThemeToggle />
                    </div>
                </section>

                <section className="settings-card">
                    <h2>Session</h2>

                    <p className="hint">
                        Logging out clears your session cookie and removes the
                        unlocked private key from this tab.
                    </p>

                    <button
                        type="button"
                        className="btn btn-outline"
                        onClick={handleLogout}
                        disabled={loggingOut}
                    >
                        <Icon name="logOut" size={16} />
                        {loggingOut ? "Logging out..." : "Log out"}
                    </button>
                </section>
            </div>
        </>
    );
}

export default SettingsPage;
