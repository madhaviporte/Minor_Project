import { Link, NavLink } from "react-router-dom";

import Icon from "./Icon";

/**
 * The left navigation of the dashboard.
 *
 * `open` and `onNavigate` only matter on small screens, where the sidebar
 * slides in as a drawer and closes as soon as a link is chosen.
 */
const LINKS = [
    { to: "/", label: "Dashboard", icon: "grid", end: true },
    { to: "/files", label: "My Files", icon: "folder" },
    { to: "/upload", label: "Upload Files", icon: "upload" },
    { to: "/shared", label: "Shared Files", icon: "user" },
    { to: "/security", label: "Security", icon: "shield" },
    { to: "/settings", label: "Settings", icon: "settings" }
];

function Sidebar({ open = false, onNavigate }) {
    return (
        <aside
            className={open ? "sidebar sidebar-open" : "sidebar"}
            aria-label="Main navigation"
        >
            <Link to="/" className="sidebar-brand" onClick={onNavigate}>
                <span className="brand-mark">
                    <Icon name="shield" size={18} />
                </span>
                <span className="sidebar-brand-text">
                    <strong>SecureVault</strong>
                    <small>Encrypted storage</small>
                </span>
            </Link>

            <nav className="sidebar-nav">
                {LINKS.map((link) => (
                    <NavLink
                        key={link.to}
                        to={link.to}
                        end={link.end}
                        onClick={onNavigate}
                        className={({ isActive }) =>
                            isActive ? "side-link side-link-active" : "side-link"
                        }
                    >
                        <Icon name={link.icon} size={17} />
                        <span>{link.label}</span>
                    </NavLink>
                ))}
            </nav>

            <p className="sidebar-foot">
                <Icon name="lock" size={14} />
                <span>
                    Files are encrypted in your browser before they are uploaded.
                </span>
            </p>
        </aside>
    );
}

export default Sidebar;
