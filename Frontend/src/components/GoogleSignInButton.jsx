import { useEffect, useRef, useState } from "react";

/**
 * Google Sign-In button.
 *
 * Google Identity Services is loaded from Google's own script (no npm package
 * and no code on this origin that touches a secret). The script gives the page
 * an ID token, which is passed straight to the backend for verification.
 *
 * Google draws the button itself. This is the only supported way to start the
 * ID token flow, so this component does not draw a custom button. Google shows
 * profile details (name, email, picture) only on "large" buttons. A "medium"
 * button never shows them, so the label always stays "Continue with Google".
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

function currentTheme() {
    return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

function GoogleSignInButton({ onCredential, onError, text = "continue_with" }) {
    const containerRef = useRef(null);
    const [failed, setFailed] = useState(false);
    const [theme, setTheme] = useState(currentTheme);

    // The callbacks are kept in refs so the script is initialised only once,
    // even though the parent re-renders while a form is being submitted.
    const credentialRef = useRef(onCredential);
    const errorRef = useRef(onError);

    useEffect(() => {
        credentialRef.current = onCredential;
        errorRef.current = onError;
    }, [onCredential, onError]);

    // Follow the page theme (the theme toggle changes the data-theme attribute).
    useEffect(() => {
        const observer = new MutationObserver(() => setTheme(currentTheme()));

        observer.observe(document.documentElement, {
            attributes: true,
            attributeFilter: ["data-theme"]
        });

        return () => observer.disconnect();
    }, []);

    useEffect(() => {
        if (!CLIENT_ID) {
            return undefined;
        }

        let cancelled = false;
        let resizeObserver;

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

                const container = containerRef.current;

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

                let lastWidth = 0;

                // Google draws the button at one fixed width, so draw it again
                // when the container size changes (phone turn, window resize).
                function drawButton() {
                    const width = Math.min(
                        Math.max(container.clientWidth || 320, 200),
                        400
                    );

                    if (width === lastWidth) {
                        return;
                    }

                    lastWidth = width;

                    // Remove the old button before drawing the new one.
                    container.replaceChildren();

                    window.google.accounts.id.renderButton(container, {
                        type: "standard",
                        theme: theme === "dark" ? "outline_dark" : "outline",
                        // "medium" keeps Google from showing account details here.
                        size: "medium",
                        shape: "pill",
                        text,
                        logo_alignment: "left",
                        width
                    });
                }

                drawButton();

                if (typeof ResizeObserver !== "undefined") {
                    resizeObserver = new ResizeObserver(drawButton);
                    resizeObserver.observe(container);
                }
            })
            .catch(() => {
                if (!cancelled) {
                    setFailed(true);
                }
            });

        return () => {
            cancelled = true;

            if (resizeObserver) {
                resizeObserver.disconnect();
            }
        };
    }, [text, theme]);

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
