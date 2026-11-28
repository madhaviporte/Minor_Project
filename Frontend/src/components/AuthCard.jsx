import Icon from "./Icon";
import ThemeToggle from "./ThemeToggle";

/**
 * Shared layout for the login and registration pages.
 */
function AuthCard({ title, subtitle, children, footer }) {
    return (
        <div className="auth-page">
            <div className="auth-theme">
                <ThemeToggle />
            </div>

            <div className="auth-card">
                <div className="auth-brand">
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
    );
}

export default AuthCard;
