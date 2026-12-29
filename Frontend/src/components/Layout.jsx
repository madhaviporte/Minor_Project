import { useState } from "react";
import { Outlet } from "react-router-dom";

import Sidebar from "./Sidebar";
import TopBar from "./TopBar";

/**
 * Shell for every page that is not the login/register screen.
 *
 * On wide screens the sidebar is always visible. On small screens it becomes
 * a drawer: the menu button in the top bar opens it, and a dark overlay or a
 * chosen link closes it again.
 */
function Layout() {
    const [sidebarOpen, setSidebarOpen] = useState(false);

    function closeSidebar() {
        setSidebarOpen(false);
    }

    return (
        <div className="app-shell">
            <Sidebar open={sidebarOpen} onNavigate={closeSidebar} />

            {sidebarOpen && (
                <button
                    type="button"
                    className="sidebar-scrim"
                    aria-label="Close the menu"
                    onClick={closeSidebar}
                />
            )}

            <div className="app-body">
                <TopBar onOpenSidebar={() => setSidebarOpen(true)} />

                <main className="app">
                    <Outlet />
                </main>

                <footer className="app-footer">
                    <p>
                        <strong>Good to know:</strong> files are encrypted in your
                        browser, so the server stores only encrypted bytes and never
                        sees your password. Nobody - including the server - can
                        recover a forgotten password.
                    </p>
                </footer>
            </div>
        </div>
    );
}

export default Layout;
