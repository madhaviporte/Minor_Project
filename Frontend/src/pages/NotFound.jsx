import { Link } from "react-router-dom";

import Icon from "../components/Icon";
import { useAuth } from "../context/authContext";

function NotFound() {
    const { user } = useAuth();

    return (
        <section className="not-found">
            <span className="not-found-code">404</span>
            <h1>Page not found</h1>
            <p>
                The page you are looking for does not exist, or it has been moved.
            </p>

            <Link to={user ? "/" : "/login"} className="btn btn-primary">
                <Icon name="shield" size={16} />
                {user ? "Back to dashboard" : "Go to login"}
            </Link>
        </section>
    );
}

export default NotFound;
