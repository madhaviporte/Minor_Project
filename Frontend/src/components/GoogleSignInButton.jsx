import { useEffect, useRef, useState } from "react";

/**
 * Google Sign-In button.
 *
 * Google Identity Services is loaded from Google's own script (no npm package
 * and no code on this origin that touches a secret). The script gives the page
 * an ID token, which is passed straight to the backend for verification.
 *
 * The client ID comes from VITE_GOOGLE_CLIENT_ID. It is public by design: it
 * identifies the application, it is not a credential. When it is missing the
 * button is not rendered at all, and the email/password form keeps working.
 */

const SCRIPT_ID = "google-identity-services";
const SCRIPT_URL = "https://accounts.google.com/gsi/client";

const CLIENT_ID = (import.meta.env.VITE_GOOGLE_CLIENT_ID || "").trim();

function loadGoogleScript() {
    if (window.google && window.google.accounts && window.google.accounts.id) {
        return Promise.resolve();
    }

    return new Promise((resolve, reject) => {
        const existing = document.getElementById(SCRIPT_ID);

        if (existing) {
            existing.addEventListener("load", () => resolve(), { once: true });
            existing.addEventListener(
                "error",
                () => reject(new Error("Google Sign-In could not be loaded.")),
                { once: true }
            );
            return;
        }

        const script = document.createElement("script");
        script.id = SCRIPT_ID;
        script.src = SCRIPT_URL;
        script.async = true;
        script.defer = true;
        script.onload = () => resolve();
        script.onerror = () => reject(new Error("Google Sign-In could not be loaded."));
        document.head.appendChild(script);
    });
}

function GoogleSignInButton({ onCredential, onError, text = "continue_with" }) {
    const containerRef = useRef(null);
    const [failed, setFailed] = useState(false);

    // The callbacks are kept in refs so the script is initialised only once,
    // even though the parent re-renders while a form is being submitted.
    const credentialRef = useRef(onCredential);
    const errorRef = useRef(onError);

    useEffect(() => {
        credentialRef.current = onCredential;
        errorRef.current = onError;
    }, [onCredential, onError]);

    useEffect(() => {
        if (!CLIENT_ID) {
            return undefined;
        }

        let cancelled = false;

        loadGoogleScript()
            .then(() => {
                if (
                    cancelled ||
                    !window.google ||
                    !window.google.accounts ||
                    !containerRef.current
                ) {
                    return;
                }

                window.google.accounts.id.initialize({
                    client_id: CLIENT_ID,
                    callback(response) {
                        if (response && response.credential) {
                            credentialRef.current(response.credential);
                            return;
                        }

                        errorRef.current("Google sign-in failed. Please try again.");
                    }
                });

                window.google.accounts.id.renderButton(containerRef.current, {
                    type: "standard",
                    theme: "outline",
                    size: "large",
                    shape: "pill",
                    text,
                    logo_alignment: "left",
                    width: Math.min(containerRef.current.clientWidth || 320, 400)
                });
            })
            .catch(() => {
                if (!cancelled) {
                    setFailed(true);
                }
            });

        return () => {
            cancelled = true;
        };
    }, [text]);

    if (!CLIENT_ID) {
        return null;
    }

    return (
        <>
            <div className="auth-divider" aria-hidden="true">
                <span>or</span>
            </div>

            <div className="google-signin" ref={containerRef} />

            {failed && (
                <p className="field-note">
                    Google Sign-In could not be loaded. You can still use your email
                    and password.
                </p>
            )}
        </>
    );
}

export default GoogleSignInButton;
