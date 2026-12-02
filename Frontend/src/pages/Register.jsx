import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import AuthCard from "../components/AuthCard";
import GoogleSignInButton from "../components/GoogleSignInButton";
import Icon from "../components/Icon";
import { useAuth } from "../context/authContext";

const MIN_PASSWORD_LENGTH = 8;

function Register() {
    const { register, loginWithGoogle, user, loading } = useAuth();
    const navigate = useNavigate();

    const [form, setForm] = useState({
        name: "",
        email: "",
        password: "",
        confirmPassword: ""
    });
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);

    useEffect(() => {
        if (!loading && user) {
            navigate("/", { replace: true });
        }
    }, [loading, user, navigate]);

    function updateField(event) {
        const { name, value } = event.target;
        setForm((current) => ({ ...current, [name]: value }));
    }

    async function handleSubmit(event) {
        event.preventDefault();
        setError("");

        if (form.name.trim().length < 2) {
            setError("Please enter your name (at least 2 characters).");
            return;
        }

        if (form.password.length < MIN_PASSWORD_LENGTH) {
            setError(
                `Please use a password with at least ${MIN_PASSWORD_LENGTH} characters.`
            );
            return;
        }

        if (form.password !== form.confirmPassword) {
            setError("The two passwords do not match.");
            return;
        }

        setBusy(true);

        try {
            await register({
                name: form.name.trim(),
                email: form.email.trim(),
                password: form.password
            });
            navigate("/", { replace: true });
        } catch (registerError) {
            setError(registerError.message);
        } finally {
            setBusy(false);
        }
    }

    async function handleGoogleCredential(credential) {
        setError("");
        setBusy(true);

        try {
            await loginWithGoogle(credential);
            navigate("/", { replace: true });
        } catch (googleError) {
            setError(googleError.message);
        } finally {
            setBusy(false);
        }
    }

    return (
        <AuthCard
            title="Create your account"
            subtitle="Each account gets its own private, encrypted file storage."
            footer={
                <span>
                    Already registered? <Link to="/login">Log in</Link>
                </span>
            }
        >
            <form onSubmit={handleSubmit} className="auth-form" noValidate>
                <label className="field">
                    <span className="field-label">Name</span>
                    <span className="input-wrap">
                        <Icon name="user" size={17} className="input-icon" />
                        <input
                            className="text-input"
                            type="text"
                            name="name"
                            value={form.name}
                            onChange={updateField}
                            placeholder="Your full name"
                            autoComplete="name"
                            required
                            disabled={busy}
                        />
                    </span>
                </label>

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
                            placeholder={`At least ${MIN_PASSWORD_LENGTH} characters`}
                            autoComplete="new-password"
                            required
                            disabled={busy}
                        />
                    </span>
                </label>

                <label className="field">
                    <span className="field-label">Confirm password</span>
                    <span className="input-wrap">
                        <Icon name="key" size={17} className="input-icon" />
                        <input
                            className="text-input"
                            type="password"
                            name="confirmPassword"
                            value={form.confirmPassword}
                            onChange={updateField}
                            placeholder="Type the password again"
                            autoComplete="new-password"
                            required
                            disabled={busy}
                        />
                    </span>
                </label>

                <p className="field-note">
                    This password protects your account. It is separate from the
                    password you use to encrypt each file.
                </p>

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
                            Creating account...
                        </>
                    ) : (
                        <>
                            <Icon name="shield" size={16} />
                            Create account
                        </>
                    )}
                </button>
            </form>

            <GoogleSignInButton
                onCredential={handleGoogleCredential}
                onError={setError}
                text="signup_with"
            />
        </AuthCard>
    );
}

export default Register;
