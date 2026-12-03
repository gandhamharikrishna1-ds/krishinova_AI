import { useState } from "react";
import { ArrowRight, Leaf, ShieldCheck } from "lucide-react";
import { registerFarmer, signIn } from "../services/authService.js";
import { useAuth } from "../context/AuthContext.jsx";

export default function AuthScreen() {
  const { authError, clearAuthError } = useAuth();
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ name: "", farmName: "", email: "", password: "" });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const isRegister = mode === "register";
  const configured = !authError.startsWith("Supabase is not configured");

  function changeMode(nextMode) {
    setMode(nextMode);
    setMessage("");
    setError("");
    clearAuthError();
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    setError("");
    try {
      if (isRegister) {
        const result = await registerFarmer(form);
        if (!result.session) {
          setMessage("Account created. Check your email to confirm your address, then sign in.");
        }
      } else {
        await signIn(form.email, form.password);
      }
    } catch (submitError) {
      setError(submitError.message || "Authentication failed. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth-page">
      <section className="auth-aside">
        <a className="brand-lockup" href="/" aria-label="KrishiNova home">
          <span className="brand-mark"><Leaf size={19} /></span>
          <span><strong>KrishiNova AI</strong><small>Smart Crop Protection</small></span>
        </a>
        <div className="auth-aside-copy">
          <span className="eyebrow">INTELLIGENT FARM PROTECTION</span>
          <h1>A safer harvest starts with a clearer view.</h1>
          <p>Monitor your farm perimeter, understand activity, and protect what you grow.</p>
        </div>
        <div className="auth-proof"><ShieldCheck size={18} /> Private farm data, protected by your account</div>
      </section>

      <section className="auth-main">
        <div className="auth-form-wrap">
          <span className="mobile-brand"><span className="brand-mark"><Leaf size={18} /></span> KrishiNova AI</span>
          <div className="auth-heading">
            <span className="eyebrow">{isRegister ? "GET STARTED" : "WELCOME BACK"}</span>
            <h2>{isRegister ? "Create your account" : "Sign in to your farm"}</h2>
            <p>{isRegister ? "Set up your farm's private monitoring dashboard." : "Your farm's latest activity is just a sign-in away."}</p>
          </div>

          <div className="auth-tabs" role="tablist" aria-label="Account options">
            <button type="button" className={mode === "login" ? "selected" : ""} onClick={() => changeMode("login")}>Sign in</button>
            <button type="button" className={mode === "register" ? "selected" : ""} onClick={() => changeMode("register")}>Create account</button>
          </div>

          {!configured && <div className="notice notice-warn" role="status">{authError}</div>}
          {configured && error && <div className="notice notice-error" role="alert">{error}</div>}
          {message && <div className="notice notice-success" role="status">{message}</div>}

          <form className="auth-form" onSubmit={handleSubmit}>
            {isRegister && (
              <>
                <label>Farmer name<input autoComplete="name" required value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="e.g. Rajesh Patel" /></label>
                <label>Farm name<input autoComplete="organization" required value={form.farmName} onChange={(event) => setForm({ ...form, farmName: event.target.value })} placeholder="e.g. Malakwal Sector 4 Farm" /></label>
              </>
            )}
            <label>Email address<input type="email" autoComplete="email" required value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} placeholder="you@example.com" /></label>
            <label>Password<input type="password" autoComplete={isRegister ? "new-password" : "current-password"} minLength={6} required value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} placeholder={isRegister ? "At least 6 characters" : "Enter your password"} /></label>
            <button className="button button-primary auth-submit" type="submit" disabled={busy || !configured}>
              {busy ? "Please wait…" : isRegister ? "Create farmer account" : "Sign in"}
              {!busy && <ArrowRight size={16} />}
            </button>
          </form>
          <p className="auth-footnote">Your account can access only farms assigned to your authenticated Supabase user.</p>
        </div>
      </section>
    </main>
  );
}
