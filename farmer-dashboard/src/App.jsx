import { lazy, Suspense } from "react";
import { useAuth } from "./context/AuthContext.jsx";
import AuthScreen from "./components/AuthScreen.jsx";

const Dashboard = lazy(() => import("./components/Dashboard.jsx"));

export default function App() {
  const { user, loading } = useAuth();
  if (loading) {
    return <div className="loading-screen"><span className="spinner" /><strong>Restoring your secure session…</strong></div>;
  }
  return user
    ? <Suspense fallback={<div className="loading-screen"><span className="spinner" /><strong>Opening your dashboard…</strong></div>}><Dashboard /></Suspense>
    : <AuthScreen />;
}
