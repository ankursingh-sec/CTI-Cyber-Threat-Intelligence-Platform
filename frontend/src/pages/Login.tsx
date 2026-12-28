import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert, Lock, Mail, User as UserIcon, ArrowRight, KeyRound, Globe2, ShieldCheck, CheckCircle2, AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { Button } from '../components/common/Button';

export const Login: React.FC = () => {
  const navigate = useNavigate();
  const { login, register, loginWithSSO } = useAuth();
  
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('analyst@cyber-soc.io');
  const [password, setPassword] = useState('AnalystPassword123!');
  const [role, setRole] = useState('ANALYST');
  const [rememberMe, setRememberMe] = useState(true);
  
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setErrorMessage(null);

    try {
      if (mode === 'register') {
        if (!name.trim()) {
          throw new Error('Please enter your full name');
        }
        await register({ name, email, password, role });
      } else {
        await login(email, password);
      }
      setIsLoading(false);
      navigate('/dashboard');
    } catch (err: any) {
      setIsLoading(false);
      setErrorMessage(err.message || 'Authentication failed. Please check your credentials.');
    }
  };

  const handleSSO = async () => {
    setIsLoading(true);
    setErrorMessage(null);
    try {
      await loginWithSSO();
      setIsLoading(false);
      navigate('/dashboard');
    } catch (err: any) {
      setIsLoading(false);
      setErrorMessage('SSO sign in failed.');
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex flex-col justify-center font-sans">
      <div className="w-full min-h-screen grid grid-cols-1 lg:grid-cols-12">
        {/* Left Side: Desktop Cybersecurity Graphic Section */}
        <div className="hidden lg:flex lg:col-span-6 xl:col-span-7 bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-12 border-r border-slate-800/80 flex-col justify-between relative overflow-hidden">
          <div className="absolute inset-0 bg-[radial-gradient(#3b82f6_1px,transparent_1px)] [background-size:24px_24px] opacity-10 pointer-events-none" />

          {/* Top Brand Logo */}
          <div className="flex items-center gap-3 relative z-10">
            <div className="p-1 bg-slate-900 border border-blue-500/40 rounded-xl subtle-glow shrink-0 overflow-hidden shadow-lg shadow-blue-950/50">
              <img src="/logo.png" alt="SOC Sentinel Ghost Logo" className="w-10 h-10 object-cover rounded-lg" />
            </div>
            <div>
              <h1 className="text-xl font-bold font-mono text-slate-100 tracking-tight">
                CTI PLATFORM
              </h1>
              <span className="text-xs font-mono text-blue-400 tracking-wider">
                Enterprise Cyber Threat Intelligence
              </span>
            </div>
          </div>

          {/* Hero Content & Visual */}
          <div className="relative z-10 max-w-xl space-y-6">
            <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-blue-950/80 border border-blue-500/30 text-blue-400 text-xs font-mono">
              <Globe2 className="w-4 h-4" /> Global SOC Threat Correlation Engine
            </div>
            <h2 className="text-3xl sm:text-4xl font-extrabold text-slate-100 font-mono leading-tight">
              Investigate Threats. <br />
              Correlate IOCs. Mitigate Risks.
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Access real-time threat intelligence feeds, malware sandbox telemetry, APT actor mapping, and automated MITRE ATT&CK correlation built for SOC security analysts.
            </p>

            <div className="grid grid-cols-2 gap-4 pt-4 font-mono text-xs text-slate-300">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Multi-Feed Reputation Aggregation</span>
              </div>
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Automated AI Threat Summaries</span>
              </div>
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>MITRE TTP Matrix Correlation</span>
              </div>
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Interactive IOC Relationship Graphs</span>
              </div>
            </div>
          </div>

          {/* Footer Security Note */}
          <div className="flex items-center gap-2 text-xs font-mono text-slate-500 relative z-10">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>End-to-end Encrypted SOC Session Management</span>
          </div>
        </div>

        {/* Right Side: Authentication Form */}
        <div className="col-span-1 lg:col-span-6 xl:col-span-5 p-6 sm:p-12 flex flex-col justify-center items-center bg-slate-950">
          <div className="w-full max-w-md space-y-6">
            {/* Mobile Brand Header */}
            <div className="lg:hidden text-center space-y-2 mb-6">
              <div className="inline-flex p-3 bg-blue-600/10 border border-blue-500/30 rounded-xl text-blue-400 mb-2">
                <ShieldAlert className="w-8 h-8" />
              </div>
              <h1 className="text-xl font-bold font-mono text-slate-100">CTI PLATFORM</h1>
              <p className="text-xs text-slate-400 font-mono">SOC Threat Intelligence Portal</p>
            </div>

            {/* Mode Switcher Tabs */}
            <div className="grid grid-cols-2 p-1 bg-slate-900 rounded-xl border border-slate-800 font-mono text-xs">
              <button
                type="button"
                onClick={() => { setMode('login'); setErrorMessage(null); }}
                className={`py-2 rounded-lg font-semibold transition-all ${
                  mode === 'login'
                    ? 'bg-blue-600 text-white shadow-md'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => { setMode('register'); setErrorMessage(null); }}
                className={`py-2 rounded-lg font-semibold transition-all ${
                  mode === 'register'
                    ? 'bg-blue-600 text-white shadow-md'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Create Account
              </button>
            </div>

            <div className="space-y-1 text-center lg:text-left">
              <h2 className="text-2xl font-bold font-mono text-slate-100">
                {mode === 'login' ? 'Welcome Back' : 'Create SOC Account'}
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                {mode === 'login'
                  ? 'Sign in to access your security intelligence dashboard'
                  : 'Register a new analyst account to start investigating threats'}
              </p>
            </div>

            {errorMessage && (
              <div className="p-3 bg-red-950/80 border border-red-500/50 rounded-lg flex items-start gap-2.5 text-xs text-red-300 font-mono">
                <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                <span>{errorMessage}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'register' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-mono font-medium text-slate-300">
                    Full Name
                  </label>
                  <div className="relative">
                    <UserIcon className="absolute left-3.5 top-3 w-4 h-4 text-slate-500 pointer-events-none" />
                    <input
                      type="text"
                      required
                      placeholder="Jane Doe"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      className="w-full pl-10 pr-4 py-2.5 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-100 font-mono focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/50"
                    />
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <label className="block text-xs font-mono font-medium text-slate-300">
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="absolute left-3.5 top-3 w-4 h-4 text-slate-500 pointer-events-none" />
                  <input
                    type="email"
                    required
                    placeholder="analyst@cyber-soc.io"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full pl-10 pr-4 py-2.5 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-100 font-mono focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/50"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-mono font-medium text-slate-300">
                  Password
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-3 w-4 h-4 text-slate-500 pointer-events-none" />
                  <input
                    type="password"
                    required
                    placeholder="••••••••••••"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full pl-10 pr-4 py-2.5 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-100 font-mono focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/50"
                  />
                </div>
              </div>

              {mode === 'register' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-mono font-medium text-slate-300">
                    SOC Role
                  </label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                    className="w-full px-4 py-2.5 bg-slate-900 border border-slate-800 rounded-lg text-sm text-slate-100 font-mono focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500/50"
                  >
                    <option value="ANALYST">Threat Analyst (Standard)</option>
                    <option value="ADMIN">SOC Administrator</option>
                    <option value="VIEWER">Read-Only Viewer</option>
                  </select>
                </div>
              )}

              {mode === 'login' && (
                <div className="flex items-center justify-between text-xs font-mono">
                  <label className="flex items-center gap-2 cursor-pointer text-slate-400 hover:text-slate-300">
                    <input
                      type="checkbox"
                      checked={rememberMe}
                      onChange={(e) => setRememberMe(e.target.checked)}
                      className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-blue-500/50"
                    />
                    <span>Remember me</span>
                  </label>
                  <a
                    href="#forgot"
                    onClick={(e) => {
                      e.preventDefault();
                      alert('Default test accounts:\n- analyst@cyber-soc.io / AnalystPassword123!\n- admin@cyber-soc.io / AdminPassword123!');
                    }}
                    className="text-blue-400 hover:text-blue-300"
                  >
                    Test credentials?
                  </a>
                </div>
              )}

              <Button
                type="submit"
                size="lg"
                isLoading={isLoading}
                icon={<ArrowRight className="w-4 h-4" />}
                className="w-full mt-2"
              >
                {mode === 'login' ? 'Sign In' : 'Create Account'}
              </Button>
            </form>

            <div className="relative flex items-center justify-center my-4">
              <div className="border-t border-slate-800 w-full" />
              <span className="bg-slate-950 px-3 text-[11px] font-mono text-slate-500 uppercase">
                OR
              </span>
            </div>

            <Button
              type="button"
              variant="outline"
              size="lg"
              onClick={handleSSO}
              isLoading={isLoading}
              icon={<KeyRound className="w-4 h-4 text-purple-400" />}
              className="w-full"
            >
              Sign in with Enterprise SSO
            </Button>

            <div className="text-center pt-3 border-t border-slate-900 text-xs text-slate-500 font-mono">
              {mode === 'login' ? (
                <>
                  Need a new account?{' '}
                  <button
                    type="button"
                    onClick={() => { setMode('register'); setErrorMessage(null); }}
                    className="text-blue-400 hover:text-blue-300 font-semibold"
                  >
                    Register here
                  </button>
                </>
              ) : (
                <>
                  Already have an account?{' '}
                  <button
                    type="button"
                    onClick={() => { setMode('login'); setErrorMessage(null); }}
                    className="text-blue-400 hover:text-blue-300 font-semibold"
                  >
                    Sign in here
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
