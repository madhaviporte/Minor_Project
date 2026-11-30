import Icon from "./Icon";
import ThemeToggle from "./ThemeToggle";

const FEATURES = [
    {
        icon: "lock",
        title: "AES-256-GCM",
        text: "Files are encrypted in your browser before anything is uploaded."
    },
    {
        icon: "key",
        title: "Your password, your key",
        text: "The key is derived locally and is never sent to the server."
    },
    {
        icon: "cloud",
        title: "Encrypted storage",
        text: "The server keeps only .sfs ciphertext that it cannot read."
    }
];

/**
 * Shared layout for the login and registration pages.
 *
 * On desktop the branding/feature panel sits beside the form; on narrow
 * screens it is hidden so only the form remains, centered.
 */
function AuthCard({ title, subtitle, children, footer }) {
    return (
        <div className="auth-page">
            <div className="auth-theme">
                <ThemeToggle />
            </div>

            <div className="auth-shell">
                <aside className="auth-aside">
                    <div className="auth-brand">
                        <span className="brand-mark">
                            <Icon name="shield" size={18} />
                        </span>
                        <div className="brand-text">
                            <strong>Secure File Storage</strong>
                            <small>Encrypted in your browser</small>
                        </div>
                    </div>

                    <h2 className="auth-aside-title">
                        Your files, encrypted before they leave this device.
                    </h2>

                    <p className="auth-aside-copy">
                        A private space for the documents, photos and archives you
                        would rather keep to yourself.
                    </p>

                    <ul className="auth-features">
                        {FEATURES.map((feature) => (
                            <li key={feature.title}>
                                <span className="auth-feature-icon">
                                    <Icon name={feature.icon} size={15} />
                                </span>
                                <span className="auth-feature-text">
                                    <strong>{feature.title}</strong>
                                    <small>{feature.text}</small>
                                </span>
                            </li>
                        ))}
                    </ul>

                    <p className="auth-aside-foot">
                        <Icon name="shield" size={15} />
                        Nobody - including the server - can read a stored file.
                    </p>
                </aside>

                <div className="auth-card">
                    <div className="auth-brand auth-brand-mobile">
                        <span className="brand-mark">
                            <Icon name="shield" size={18} />
                        </span>
                        <div className="brand-text">
                            <strong>Secure File Storage</strong>
                            <small>Encrypted in your browser</small>
                        </div>
                    </div>

                    <h1 className="auth-title">{title}</h1>
                    <p className="auth-sub">{subtitle}</p>

                    {children}

                    {footer && <div className="auth-switch">{footer}</div>}
                </div>
            </div>
        </div>
    );
}

export default AuthCard;
