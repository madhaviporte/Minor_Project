import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "../context/authContext";
import Icon from "./Icon";
import ThemeToggle from "./ThemeToggle";

/**
 * The top bar: a menu button for small screens, the file search and the
 * profile menu (account, theme, sign out).
 *
 * The search does not call the API itself. It opens "My Files" with the term
 * in the address, so the file list does the real search as before.
 */
function TopBar({ onOpenSidebar }) {
    const { user, logout } = useAuth();
    const navigate = useNavigate();

    const [term, setTerm] = useState("");
    const [menuOpen, setMenuOpen] = useState(false);
    const [loggingOut, setLoggingOut] = useState(false);

    const menuRef = useRef(null);

    // Close the menu on an outside click or with Escape.
    useEffect(() => {
        if (!menuOpen) {
            return undefined;
        }

        function handlePointerDown(event) {
            if (menuRef.current && !menuRef.current.contains(event.target)) {
                setMenuOpen(false);
            }
        }

        function handleKeyDown(event) {
            if (event.key === "Escape") {
                setMenuOpen(false);
            }
        }

        document.addEventListener("mousedown", handlePointerDown);
        document.addEventListener("keydown", handleKeyDown);

        return () => {
            document.removeEventListener("mousedown", handlePointerDown);
            document.removeEventListener("keydown", handleKeyDown);
        };
    }, [menuOpen]);

    function handleSearch(event) {
        event.preventDefault();

        const query = term.trim();
        navigate(query ? `/files?q=${encodeURIComponent(query)}` : "/files");
    }

    async function handleLogout() {
        setLoggingOut(true);

        try {
            await logout();
        } finally {
            setLoggingOut(false);
            setMenuOpen(false);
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
    const firstName = user ? user.name.split(" ")[0] : "";

    return (
        <header className="topbar">
            <button
                type="button"
                className="menu-button"
                onClick={onOpenSidebar}
                aria-label="Open the menu"
            >
                <Icon name="menu" size={18} />
            </button>

            <form className="topbar-search" role="search" onSubmit={handleSearch}>
                <Icon name="search" size={17} className="topbar-search-icon" />
                <input
                    type="search"
                    value={term}
                    onChange={(event) => setTerm(event.target.value)}
                    placeholder="Search your files"
                    aria-label="Search your files"
                />
            </form>

            <div className="topbar-spacer" />

            {user && (
                <div className="profile" ref={menuRef}>
                    <button
                        type="button"
                        className="profile-button"
                        onClick={() => setMenuOpen((current) => !current)}
                        aria-haspopup="menu"
                        aria-expanded={menuOpen}
                    >
                        <span className="avatar" aria-hidden="true">
                            {initials}
                        </span>
                        <span className="profile-name">{firstName}</span>
                        <Icon name="chevronDown" size={15} />
                    </button>

                    {menuOpen && (
                        <div className="profile-menu" role="menu">
                            <div className="profile-menu-head">
                                <span className="avatar avatar-large" aria-hidden="true">
                                    {initials}
                                </span>
                                <span className="profile-menu-id">
                                    <strong>{user.name}</strong>
                                    <small>{user.email}</small>
                                </span>
                            </div>

                            <div className="profile-menu-row">
                                <span>Appearance</span>
                                <ThemeToggle />
                            </div>

                            <button
                                type="button"
                                className="profile-menu-item"
                                role="menuitem"
                                onClick={handleLogout}
                                disabled={loggingOut}
                            >
                                <Icon name="logOut" size={16} />
                                {loggingOut ? "Logging out..." : "Log out"}
                            </button>
                        </div>
                    )}
                </div>
            )}
        </header>
    );
}

export default TopBar;
