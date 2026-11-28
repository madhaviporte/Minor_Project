import { Outlet } from "react-router-dom";

import AppHeader from "./AppHeader";

/**
 * Shell for every page that is not the login/register screen.
 */
function Layout() {
    return (
        <div className="app-shell">
            <AppHeader />

            <main className="app">
                <Outlet />
            </main>

            <footer className="app-footer">
                <p>
                    <strong>Good to know:</strong> files are encrypted in your
                    browser, so the server stores only encrypted bytes and never sees
                    your password. Nobody - including the server - can recover a
                    forgotten password.
                </p>
            </footer>
        </div>
    );
}

export default Layout;
