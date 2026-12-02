import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";

import AuthCard from "../components/AuthCard";
import GoogleSignInButton from "../components/GoogleSignInButton";
import Icon from "../components/Icon";
import { useAuth } from "../context/authContext";

function Login() {
    const { login, loginWithGoogle, user, loading } = useAuth();
    const navigate = useNavigate();
    const location = useLocation();

    // Where the user was going before being asked to log in.
    const redirectTo = location.state?.from || "/";

    const [form, setForm] = useState({ email: "", password: "" });
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);

    // Already logged in (for example by opening /login directly).
    useEffect(() => {
        if (!loading && user) {
            navigate(redirectTo, { replace: true });
        }
    }, [loading, user, navigate, redirectTo]);

    function updateField(event) {
        const { name, value } = event.target;
        setForm((current) => ({ ...current, [name]: value }));
    }

    async function handleSubmit(event) {
        event.preventDefault();
        setError("");
        setBusy(true);

        try {
            await login(form);
            navigate(redirectTo, { replace: true });
        } catch (loginError) {
            setError(loginError.message);
        } finally {
            setBusy(false);
        }
    }

    async function handleGoogleCredential(credential) {
        setError("");
        setBusy(true);

        try {
            await loginWithGoogle(credential);
            navigate(redirectTo, { replace: true });
        } catch (googleError) {
            setError(googleError.message);
        } finally {
            setBusy(false);
        }
    }

    return (
        <AuthCard
            title="Welcome back"
            subtitle="Log in to reach your encrypted files."
            footer={
                <span>
                    New here? <Link to="/register">Create an account</Link>
                </span>
            }
        >
            <form onSubmit={handleSubmit} className="auth-form" noValidate>
                <label className="field">
                    <span className="field-label">Email</span>
                    <span className="input-wrap">
                        <Icon name="mail" size={17} className="input-icon" />
                        <input
                            className="text-input"
                            type="email"
                            name="email"
                            value={form.email}
                            onChange={updateField}
                            placeholder="you@example.com"
                            autoComplete="email"
                            required
                            disabled={busy}
                        />
                    </span>
                </label>

                <label className="field">
                    <span className="field-label">Password</span>
                    <span className="input-wrap">
                        <Icon name="key" size={17} className="input-icon" />
                        <input
                            className="text-input"
                            type="password"
                            name="password"
                            value={form.password}
                            onChange={updateField}
                            placeholder="Your password"
                            autoComplete="current-password"
                            required
                            disabled={busy}
                        />
                    </span>
                </label>

                {error && (
                    <p className="status status-error" role="alert">
                        <Icon name="alert" size={17} className="status-icon" />
                        <span>{error}</span>
                    </p>
                )}

                <button
                    type="submit"
                    className="btn btn-primary btn-block"
                    disabled={busy}
                >
                    {busy ? (
                        <>
                            <span className="spinner" aria-hidden="true" />
                            Logging in...
                        </>
                    ) : (
                        <>
                            <Icon name="logOut" size={16} />
                            Log in
                        </>
                    )}
                </button>
            </form>

            <GoogleSignInButton
                onCredential={handleGoogleCredential}
                onError={setError}
                text="continue_with"
            />
        </AuthCard>
    );
}

export default Login;
