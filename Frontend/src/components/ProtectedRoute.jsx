import { Navigate, useLocation } from "react-router-dom";

import { useAuth } from "../context/authContext";

/**
 * Wraps the pages that need a login.
 *
 * While the session is being checked a small loading state is shown, so a
 * logged-in user is not flashed the login page on every reload.
 */
function ProtectedRoute({ children }) {
    const { user, loading } = useAuth();
    const location = useLocation();

    if (loading) {
        return (
            <div className="page-loading" role="status" aria-live="polite">
                <span className="spinner" aria-hidden="true" />
                <span>Checking your session...</span>
            </div>
        );
    }

    if (!user) {
        // Remember where the user wanted to go, so login can return them there.
        return <Navigate to="/login" state={{ from: location.pathname }} replace />;
    }

    return children;
}

export default ProtectedRoute;
