import { BrowserRouter, Route, Routes } from "react-router-dom";

import { AuthProvider } from "./context/AuthProvider";
import { KeyProvider } from "./context/KeyProvider";
import Layout from "./components/Layout";
import ProtectedRoute from "./components/ProtectedRoute";
import Login from "./pages/Login";
import Register from "./pages/Register";
import Dashboard from "./pages/Dashboard";
import FilesPage from "./pages/FilesPage";
import UploadPage from "./pages/UploadPage";
import SharedWithMe from "./pages/SharedWithMe";
import SecurityPage from "./pages/SecurityPage";
import SettingsPage from "./pages/SettingsPage";
import NotFound from "./pages/NotFound";

/**
 * All pages of the application.
 *
 * Dashboard and My Stored Files are wrapped in ProtectedRoute: without a valid
 * session the user is sent to the login page, and the backend rejects the API
 * calls anyway.
 *
 * KeyProvider sits inside AuthProvider because it watches the signed-in user:
 * whenever the user changes, the unlocked private key is dropped.
 */
function App() {
    return (
        <AuthProvider>
            <KeyProvider>
                <BrowserRouter>
                    <Routes>
                        <Route path="/login" element={<Login />} />
                        <Route path="/register" element={<Register />} />

                        <Route element={<Layout />}>
                            <Route
                                path="/"
                                element={
                                    <ProtectedRoute>
                                        <Dashboard />
                                    </ProtectedRoute>
                                }
                            />
                            <Route
                                path="/files"
                                element={
                                    <ProtectedRoute>
                                        <FilesPage />
                                    </ProtectedRoute>
                                }
                            />
                            <Route
                                path="/upload"
                                element={
                                    <ProtectedRoute>
                                        <UploadPage />
                                    </ProtectedRoute>
                                }
                            />
                            <Route
                                path="/shared"
                                element={
                                    <ProtectedRoute>
                                        <SharedWithMe />
                                    </ProtectedRoute>
                                }
                            />
                            <Route
                                path="/security"
                                element={
                                    <ProtectedRoute>
                                        <SecurityPage />
                                    </ProtectedRoute>
                                }
                            />
                            <Route
                                path="/settings"
                                element={
                                    <ProtectedRoute>
                                        <SettingsPage />
                                    </ProtectedRoute>
                                }
                            />
                            <Route path="*" element={<NotFound />} />
                        </Route>
                    </Routes>
                </BrowserRouter>
            </KeyProvider>
        </AuthProvider>
    );
}

export default App;
