import { useEffect, useState, type FormEvent } from "react";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  ShieldCheck,
  UserPlus,
} from "lucide-react";
import { api } from "../api";
import type { LangCode, TranslationBundle } from "../i18n";
import type { UserProfile } from "../types";

type AuthMode = "login" | "register" | "forgot" | "reset";

interface AuthPageProps {
  t: TranslationBundle;
  lang: LangCode;
  initialMode?: "login" | "register";
  onBack: () => void;
  onAuthSuccess: (token: string, user: UserProfile) => void;
}

export function AuthPage({
  t,
  lang,
  initialMode = "login",
  onBack,
  onAuthSuccess,
}: AuthPageProps) {
  const [mode, setMode] = useState<AuthMode>(initialMode);
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [consentAccepted, setConsentAccepted] = useState(true);
  const [storeRawOptIn, setStoreRawOptIn] = useState(false);

  const [resetCode, setResetCode] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [devResetCode, setDevResetCode] = useState<string | null>(null);

  const [loading, setLoading] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  async function handleDemoLogin() {
    setError(null);
    setDemoLoading(true);
    try {
      const res = await api.demoLogin();
      onAuthSuccess(res.access_token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo access failed. Please try again.");
    } finally {
      setDemoLoading(false);
    }
  }

  useEffect(() => {
    setMode(initialMode);
    setError(null);
    setInfoMessage(null);
  }, [initialMode]);

  function switchMode(next: AuthMode) {
    setMode(next);
    setError(null);
    if (next !== "reset") {
      setInfoMessage(null);
    }
    if (next === "login" || next === "register") {
      setDevResetCode(null);
      setResetCode("");
      setNewPassword("");
      setConfirmNewPassword("");
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const cleanedId = identifier.trim();
    if (cleanedId.length < 3) {
      setError("Please enter a valid email address or phone number.");
      return;
    }

    if (mode === "login") {
      if (!password) {
        setError("Please enter your password.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.login(cleanedId, password);
        onAuthSuccess(res.access_token, res.user);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Unable to sign in. Check your credentials.");
      } finally {
        setLoading(false);
      }
      return;
    }

    if (mode === "register") {
      if (password.length < 6) {
        setError("Password must be at least 6 characters.");
        return;
      }
      if (!displayName.trim()) {
        setError("Please enter your display name.");
        return;
      }
      if (!consentAccepted) {
        setError("You must accept the Privacy Policy to create an account.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.register({
          identifier: cleanedId,
          password,
          display_name: displayName.trim(),
          preferred_language: lang,
          consent_accepted: consentAccepted,
          store_raw_opt_in: storeRawOptIn,
        });
        onAuthSuccess(res.access_token, res.user);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Registration failed.");
      } finally {
        setLoading(false);
      }
      return;
    }

    if (mode === "forgot") {
      setLoading(true);
      try {
        const res = await api.forgotPassword(cleanedId);
        const fallbackCode = res.demo_code ?? res.dev_reset_code ?? null;
        setInfoMessage(res.message);
        setDevResetCode(fallbackCode);
        setResetCode(fallbackCode ?? "");
        setNewPassword("");
        setConfirmNewPassword("");
        setMode("reset");
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not request password reset.");
      } finally {
        setLoading(false);
      }
      return;
    }

    if (mode === "reset") {
      const cleanedCode = resetCode.replace(/\s+/g, "");
      if (!/^\d{6}$/.test(cleanedCode)) {
        setError("Please enter the 6-digit verification code.");
        return;
      }
      if (newPassword.length < 6) {
        setError("New password must be at least 6 characters.");
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setError("New password and confirmation do not match.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.resetPassword(cleanedId, cleanedCode, newPassword);
        onAuthSuccess(res.access_token, res.user);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Password reset failed.");
      } finally {
        setLoading(false);
      }
    }
  }

  return (
    <div className="min-h-[calc(100vh-4rem)] flex items-center justify-center px-4 py-10 bg-[#0F0C0A] gold-radial-glow text-[#FAF7F2]">
      <div className="w-full max-w-md space-y-5">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 text-xs font-semibold text-[#D6CFC7] hover:text-[#FACC15] transition cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" aria-hidden="true" />
          <span>Back to Home</span>
        </button>

        <div className="rounded-3xl bg-[#1A1512] border border-[#EAB308]/22 shadow-[0_24px_80px_rgba(0,0,0,0.85)] p-6 sm:p-8 space-y-6">
          {/* Header */}
          <div className="flex items-start gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#EAB308]/15 border border-[#EAB308]/35 flex items-center justify-center shrink-0">
              {mode === "forgot" || mode === "reset" ? (
                <KeyRound className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
              ) : mode === "register" ? (
                <UserPlus className="w-5 h-5 text-[#F97316]" aria-hidden="true" />
              ) : (
                <ShieldCheck className="w-5 h-5 text-[#FACC15]" aria-hidden="true" />
              )}
            </div>
            <div>
              <h1 className="font-display text-xl font-black tracking-tight text-[#FAF7F2]">
                {mode === "login" && "Sign In to Nexus"}
                {mode === "register" && "Create Protected Account"}
                {mode === "forgot" && "Recover Password"}
                {mode === "reset" && "Verify & Reset Password"}
              </h1>
              <p className="text-xs text-[#D6CFC7] mt-1">
                {mode === "login" && "Access your scam scanner, deepfake guard, and family alerts."}
                {mode === "register" && "Privacy-first UAE & global fraud defense account."}
                {mode === "forgot" && "Enter your registered Gmail / email to receive a 6-digit code."}
                {mode === "reset" && "Check your Gmail inbox for the 6-digit code and set a new password."}
              </p>
            </div>
          </div>

          {/* Primary Login / Register Tabs */}
          {(mode === "login" || mode === "register") && (
            <div className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-[#0F0C0A] border border-[#EAB308]/20">
              <button
                type="button"
                onClick={() => switchMode("login")}
                className={`py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                  mode === "login"
                    ? "bg-[#EAB308]/20 text-[#FACC15] border border-[#EAB308]/35"
                    : "text-[#D6CFC7] hover:text-[#FAF7F2]"
                }`}
              >
                {t.settings.loginBtn}
              </button>
              <button
                type="button"
                onClick={() => switchMode("register")}
                className={`py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                  mode === "register"
                    ? "bg-[#F97316]/20 text-[#FDE68A] border border-[#F97316]/40"
                    : "text-[#D6CFC7] hover:text-[#FAF7F2]"
                }`}
              >
                {t.settings.registerBtn}
              </button>
            </div>
          )}

          {/* Feedback Banners */}
          {infoMessage && (
            <div
              role="status"
              className="rounded-xl bg-emerald-500/10 border border-emerald-400/30 px-3.5 py-2.5 text-xs text-emerald-200 flex items-start gap-2.5"
            >
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1.5">
                <p>{infoMessage}</p>
                {devResetCode && (
                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    <span className="font-mono text-[11px] bg-[#0F0C0A] border border-[#EAB308]/35 px-2 py-0.5 rounded text-[#FDE68A]">
                      Demo / Fallback Code: {devResetCode}
                    </span>
                    <button
                      type="button"
                      onClick={() => setResetCode(devResetCode)}
                      className="text-[11px] font-bold text-[#FACC15] hover:text-[#FDE68A] underline cursor-pointer"
                    >
                      Auto-fill code
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-xl bg-rose-500/10 border border-rose-500/30 px-3.5 py-2.5 text-xs text-rose-300 flex items-start gap-2"
            >
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            {/* Identifier */}
            <div className="space-y-1.5">
              <label htmlFor="auth-identifier" className="block text-xs font-semibold text-slate-300">
                {t.settings.identifier}
              </label>
              <div className="relative">
                <Mail
                  className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  id="auth-identifier"
                  type="text"
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => {
                    setIdentifier(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="name@example.com or +971501234567"
                  className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-[#241D18] border border-[#EAB308]/22 focus:border-[#EAB308] focus:outline-none text-sm text-[#FAF7F2] placeholder:text-[#D6CFC7]/50"
                />
              </div>
            </div>

            {/* Display Name (Register only) */}
            {mode === "register" && (
              <div className="space-y-1.5">
                <label htmlFor="auth-display-name" className="block text-xs font-semibold text-[#D6CFC7]">
                  {t.settings.displayName}
                </label>
                <input
                  id="auth-display-name"
                  type="text"
                  autoComplete="name"
                  value={displayName}
                  onChange={(e) => {
                    setDisplayName(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="e.g. Aarav, Sara"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#241D18] border border-[#EAB308]/22 focus:border-[#EAB308] focus:outline-none text-sm text-[#FAF7F2] placeholder:text-[#D6CFC7]/50"
                />
              </div>
            )}

            {/* Password (Login & Register) */}
            {(mode === "login" || mode === "register") && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="auth-password" className="block text-xs font-semibold text-[#D6CFC7]">
                    {t.settings.password}
                  </label>
                  {mode === "login" && (
                    <button
                      type="button"
                      onClick={() => switchMode("forgot")}
                      className="text-xs font-semibold text-[#FACC15] hover:text-[#FDE68A] transition cursor-pointer"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <Lock
                    className="w-4 h-4 text-[#D6CFC7]/60 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    id="auth-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete={mode === "login" ? "current-password" : "new-password"}
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder={mode === "login" ? "Enter your password" : "Minimum 6 characters"}
                    className="w-full pl-10 pr-10 py-2.5 rounded-xl bg-[#241D18] border border-[#EAB308]/22 focus:border-[#EAB308] focus:outline-none text-sm text-[#FAF7F2] placeholder:text-[#D6CFC7]/50"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
            )}

            {/* Reset Password Code + New Password */}
            {mode === "reset" && (
              <>
                <div className="space-y-1.5">
                  <label htmlFor="reset-code" className="block text-xs font-semibold text-slate-300">
                    6-Digit Verification Code
                  </label>
                  <input
                    id="reset-code"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={resetCode}
                    onChange={(e) => {
                      setResetCode(e.target.value.replace(/\D/g, "").slice(0, 6));
                      if (error) setError(null);
                    }}
                    placeholder="000000"
                    className="w-full px-3.5 py-2.5 rounded-xl bg-[#241D18] border border-[#EAB308]/22 focus:border-[#EAB308] focus:outline-none text-sm font-mono tracking-[0.25em] text-[#FAF7F2] placeholder:text-[#D6CFC7]/50"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="new-password" className="block text-xs font-semibold text-[#D6CFC7]">
                    New Password
                  </label>
                  <div className="relative">
                    <Lock
                      className="w-4 h-4 text-[#D6CFC7]/60 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                      aria-hidden="true"
                    />
                    <input
                      id="new-password"
                      type={showNewPassword ? "text" : "password"}
                      autoComplete="new-password"
                      value={newPassword}
                      onChange={(e) => {
                        setNewPassword(e.target.value);
                        if (error) setError(null);
                      }}
                      placeholder="Minimum 6 characters"
                      className="w-full pl-10 pr-10 py-2.5 rounded-xl bg-[#241D18] border border-[#EAB308]/22 focus:border-[#EAB308] focus:outline-none text-sm text-[#FAF7F2] placeholder:text-[#D6CFC7]/50"
                    />
                    <button
                      type="button"
                      onClick={() => setShowNewPassword((v) => !v)}
                      aria-label={showNewPassword ? "Hide new password" : "Show new password"}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-[#D6CFC7] hover:text-[#FAF7F2] cursor-pointer"
                    >
                      {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="confirm-new-password" className="block text-xs font-semibold text-[#D6CFC7]">
                    Confirm New Password
                  </label>
                  <input
                    id="confirm-new-password"
                    type={showNewPassword ? "text" : "password"}
                    autoComplete="new-password"
                    value={confirmNewPassword}
                    onChange={(e) => {
                      setConfirmNewPassword(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder="Re-enter new password"
                    className="w-full px-3.5 py-2.5 rounded-xl bg-[#241D18] border border-[#EAB308]/22 focus:border-[#EAB308] focus:outline-none text-sm text-[#FAF7F2] placeholder:text-[#D6CFC7]/50"
                  />
                </div>
              </>
            )}

            {/* Required First-Time Privacy Policy Consent (Register only) */}
            {mode === "register" && (
              <div className="rounded-xl bg-[#0F0C0A] border border-[#EAB308]/20 p-3.5 space-y-2.5 text-xs">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={consentAccepted}
                    onChange={(e) => setConsentAccepted(e.target.checked)}
                    className="mt-0.5 rounded border-[#EAB308]/35 bg-[#0F0C0A] accent-[#EAB308]"
                  />
                  <span className="text-[#D6CFC7] leading-relaxed">
                    <strong className="text-[#FAF7F2]">Required:</strong> I accept the Privacy Policy. We hash identifiers
                    and do not store raw messages unless I opt in below.
                  </span>
                </label>
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={storeRawOptIn}
                    onChange={(e) => setStoreRawOptIn(e.target.checked)}
                    className="mt-0.5 rounded border-[#EAB308]/35 bg-[#0F0C0A] accent-[#EAB308]"
                  />
                  <span className="text-[#D6CFC7]/85 leading-relaxed">
                    Optional: Save short scanned snippets in my private history.
                  </span>
                </label>
              </div>
            )}

            <button
              type="submit"
              disabled={loading || demoLoading}
              className="w-full py-3 rounded-xl bg-[#EAB308] hover:bg-[#CA8A04] text-[#0F0C0A] font-extrabold text-sm tracking-tight disabled:opacity-60 disabled:cursor-not-allowed transition cyber-glow-btn cursor-pointer"
            >
              {loading
                ? "Please wait..."
                : mode === "login"
                ? t.settings.loginBtn
                : mode === "register"
                ? t.settings.registerBtn
                : mode === "forgot"
                ? "Send 6-Digit Reset Code"
                : "Reset Password & Sign In"}
            </button>

            {(mode === "login" || mode === "register") && (
              <button
                type="button"
                onClick={handleDemoLogin}
                disabled={loading || demoLoading}
                className="w-full py-2.5 px-4 rounded-xl bg-[#241D18] hover:bg-[#EAB308]/15 border border-[#EAB308]/55 text-[#FDE68A] hover:text-[#FACC15] font-bold text-sm tracking-tight disabled:opacity-60 disabled:cursor-not-allowed transition cursor-pointer"
              >
                {demoLoading ? "Launching Judge Demo..." : "⚡ Quick Demo Access (1-Click Login)"}
              </button>
            )}
          </form>

          {/* Footer Navigation Links for Forgot / Reset */}
          {(mode === "forgot" || mode === "reset") && (
            <div className="flex items-center justify-between pt-1 border-t border-white/10 text-xs">
              <button
                type="button"
                onClick={() => switchMode("login")}
                className="text-slate-400 hover:text-white transition cursor-pointer"
              >
                Back to Sign In
              </button>
              {mode === "reset" ? (
                <button
                  type="button"
                  onClick={() => switchMode("forgot")}
                  className="text-[#FACC15] hover:text-[#FDE68A] font-semibold transition cursor-pointer"
                >
                  Request new code
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => switchMode("reset")}
                  className="text-[#FACC15] hover:text-[#FDE68A] font-semibold transition cursor-pointer"
                >
                  Already have a code?
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
