import { useState } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";

import { useAuth } from "../context/authContext";
import Icon from "./Icon";
import ThemeToggle from "./ThemeToggle";

/**
 * The application header: brand, navigation, theme switch and logout.
 * When nobody is logged in only the brand and the theme switch are shown.
 */
function AppHeader() {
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

    const initials = user
        ? user.name
              .split(" ")
              .filter(Boolean)
              .slice(0, 2)
              .map((part) => part[0].toUpperCase())
              .join("")
        : "";

    return (
        <header className="site-header">
            <Link to={user ? "/" : "/login"} className="brand">
                <span className="brand-mark">
                    <Icon name="shield" size={18} />
                </span>
                <span className="brand-text">
                    <strong>Secure File Storage</strong>
                    <small>Encrypted before upload</small>
                </span>
            </Link>

            {user && (
                <nav className="main-nav" aria-label="Main navigation">
                    <NavLink
                        to="/"
                        end
                        className={({ isActive }) =>
                            isActive ? "nav-link nav-link-active" : "nav-link"
                        }
                    >
                        <Icon name="grid" size={15} />
                        Dashboard
                    </NavLink>
                    <NavLink
                        to="/files"
                        className={({ isActive }) =>
                            isActive ? "nav-link nav-link-active" : "nav-link"
                        }
                    >
                        <Icon name="folder" size={15} />
                        My Stored Files
                    </NavLink>
                    <NavLink
                        to="/shared"
                        className={({ isActive }) =>
                            isActive ? "nav-link nav-link-active" : "nav-link"
                        }
                    >
                        <Icon name="user" size={15} />
                        Shared With Me
                    </NavLink>
                </nav>
            )}

            <div className="header-actions">
                <ThemeToggle />

                {user && (
                    <>
                        <span className="user-chip" title={user.email}>
                            <span className="avatar" aria-hidden="true">
                                {initials}
                            </span>
                            <span className="user-name">{user.name}</span>
                        </span>

                        <button
                            type="button"
                            className="btn btn-small btn-outline"
                            onClick={handleLogout}
                            disabled={loggingOut}
                        >
                            <Icon name="logOut" size={15} />
                            {loggingOut ? "Logging out" : "Logout"}
                        </button>
                    </>
                )}
            </div>
        </header>
    );
}

export default AppHeader;
