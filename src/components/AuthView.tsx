import React, { useState } from 'react';
import { Shield, Lock, ArrowRight } from 'lucide-react';
import { apiRequest, setAuthTokens } from '../api';
import type { User } from '../types';

interface AuthViewProps {
  onAuthenticated: (user: User) => void;
}

export function AuthView({ onAuthenticated }: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('analyst@vapt-lab.local');
  const [password, setPassword] = useState('Analyst@2026!');
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const endpoint = mode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const payload = mode === 'login' ? { email, password } : { email, password, name };
      const res = await apiRequest<{ user: User; csrfToken: string; sessionToken: string }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setAuthTokens(res.sessionToken, res.csrfToken);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 border border-slate-800 bg-[#0D1424] rounded-lg overflow-hidden">
        <div className="lg:col-span-5 p-8 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col justify-between bg-[#0A101D]">
          <div>
            <div className="flex items-center gap-2.5 text-cyan-400 mb-6">
              <Shield className="w-6 h-6" />
              <span className="font-display text-xl font-bold tracking-tight text-slate-100">AegisVAPT</span>
            </div>
            <h1 className="font-display text-2xl font-semibold text-slate-100 leading-snug mb-3">
              Authorized Security Assessment Console
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed mb-6">
              Evidence-based vulnerability scanning, TLS inspection, safe OWASP posture checks, and AI-assisted remediation reporting for authorized lab environments.
            </p>
            <div className="space-y-3 text-xs text-slate-400 border-t border-slate-800/80 pt-5">
              <div>
                <span className="text-slate-200 font-medium block mb-0.5">Strict Allowlist & SSRF Protection</span>
                Scans run only against explicitly authorized targets with manual redirect inspection.
              </div>
              <div>
                <span className="text-slate-200 font-medium block mb-0.5">Zero Fabricated Findings</span>
                Every finding preserves raw response evidence, verification state, and test limitations.
              </div>
            </div>
          </div>

          <div className="mt-8 pt-4 border-t border-slate-800/80 text-xs text-slate-400 space-y-2">
            <div className="text-slate-300 font-medium">Local Lab Demo Accounts</div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setEmail('analyst@vapt-lab.local');
                  setPassword('Analyst@2026!');
                }}
                className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded text-slate-200 font-mono text-[11px] transition-colors whitespace-nowrap"
              >
                Use Lead Analyst (Admin)
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setEmail('viewer@vapt-lab.local');
                  setPassword('Viewer@2026!');
                }}
                className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded text-slate-300 font-mono text-[11px] transition-colors whitespace-nowrap"
              >
                Use Read-Only Auditor
              </button>
            </div>
          </div>
        </div>

        <div className="lg:col-span-7 p-8 flex flex-col justify-center">
          <div className="flex items-center gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md w-fit mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`px-4 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                mode === 'login' ? 'bg-slate-800 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`px-4 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                mode === 'register' ? 'bg-slate-800 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Register Analyst
            </button>
          </div>

          <h2 className="font-display text-lg font-semibold text-slate-100 mb-1">
            {mode === 'login' ? 'Sign in to workspace' : 'Create analyst account'}
          </h2>
          <p className="text-xs text-slate-400 mb-6">
            {mode === 'login'
              ? 'Session cookies are HttpOnly and CSRF-protected.'
              : 'New registrations receive standard analyst permissions.'}
          </p>

          {error && (
            <div className="mb-4 px-3.5 py-2.5 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full px-3.5 py-2.5 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@vapt-lab.local"
                className="w-full px-3.5 py-2.5 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full px-3.5 py-2.5 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100 font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 px-4 py-2.5 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm rounded transition-colors flex items-center justify-center gap-2 cursor-pointer"
            >
              <Lock className="w-4 h-4" />
              <span>{loading ? 'Authenticating...' : mode === 'login' ? 'Sign In' : 'Create Account'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
