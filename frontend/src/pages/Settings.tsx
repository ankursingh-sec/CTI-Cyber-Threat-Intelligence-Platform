import React, { useState, useEffect } from 'react';
import { PageHeader } from '../components/layout/PageHeader';
import { Card } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { useAuth } from '../context/AuthContext';
import { getUserProfile } from '../services/api';
import { UserProfile } from '../types';
import {
  User,
  ShieldCheck,
  Bell,
  KeyRound,
  Sliders,
  CheckCircle2,
  Lock,
  Save
} from 'lucide-react';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'profile' | 'security' | 'notifications' | 'api'>('profile');
  const [savedSuccess, setSavedSuccess] = useState(false);

  // Form states
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [mfaEnabled, setMfaEnabled] = useState(true);
  const [vtKey, setVtKey] = useState('');
  const [abuseKey, setAbuseKey] = useState('');
  const [shodanKey, setShodanKey] = useState('');

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      try {
        const data = await getUserProfile();
        setProfile(data);
        setName(user?.name || data?.name || '');
        setEmail(user?.email || data?.email || '');
        setMfaEnabled(data?.mfaEnabled ?? true);
        setVtKey(data?.apiKeys?.virusTotal || '');
        setAbuseKey(data?.apiKeys?.abuseIPDB || '');
        setShodanKey(data?.apiKeys?.shodan || '');
      } catch (err) {
        console.error('Failed to load profile settings:', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, [user]);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setSavedSuccess(true);
    setTimeout(() => setSavedSuccess(false), 3000);
  };

  return (
    <div className="space-y-6 max-w-5xl">
      <PageHeader
        title="Settings & Preferences"
        subtitle="Manage analyst profile, security credentials, notification triggers, and API integration keys"
      />

      {savedSuccess && (
        <div className="p-3 bg-emerald-950/80 border border-emerald-800 text-emerald-400 font-mono text-xs rounded-xl flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>Settings saved successfully. API configurations updated.</span>
        </div>
      )}

      {/* Tabs */}
      <div className="flex border-b border-slate-800 text-xs font-mono">
        <button
          onClick={() => setActiveTab('profile')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors flex items-center gap-2 ${
            activeTab === 'profile'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <User className="w-4 h-4" /> Profile
        </button>
        <button
          onClick={() => setActiveTab('security')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors flex items-center gap-2 ${
            activeTab === 'security'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldCheck className="w-4 h-4" /> Security & MFA
        </button>
        <button
          onClick={() => setActiveTab('notifications')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors flex items-center gap-2 ${
            activeTab === 'notifications'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Bell className="w-4 h-4" /> Notifications
        </button>
        <button
          onClick={() => setActiveTab('api')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors flex items-center gap-2 ${
            activeTab === 'api'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <KeyRound className="w-4 h-4" /> API Integrations
        </button>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        {activeTab === 'profile' && (
          <Card title="Analyst Profile Information">
            <div className="space-y-4 max-w-xl">
              <div className="space-y-1.5">
                <label className="block text-xs font-mono font-medium text-slate-300">Display Name</label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-100 font-mono"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-mono font-medium text-slate-300">Email Address</label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-sm text-slate-100 font-mono"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-mono font-medium text-slate-300">SOC Role Title</label>
                <input
                  type="text"
                  disabled
                  value={profile?.role || 'Lead Threat Intelligence Analyst'}
                  className="w-full px-3.5 py-2.5 bg-slate-950/50 border border-slate-800/60 rounded-lg text-sm text-slate-400 font-mono cursor-not-allowed"
                />
              </div>
            </div>
          </Card>
        )}

        {activeTab === 'security' && (
          <div className="space-y-6">
            <Card title="Multi-Factor Authentication (MFA)">
              <div className="flex items-center justify-between p-4 bg-slate-950 border border-slate-800 rounded-xl">
                <div>
                  <h4 className="text-sm font-bold text-slate-100 font-mono">Hardware Security Key / TOTP</h4>
                  <p className="text-xs text-slate-400 mt-0.5">Enforce TOTP authenticator app prompt on sign-in</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={mfaEnabled}
                    onChange={(e) => setMfaEnabled(e.target.checked)}
                    className="sr-only peer"
                  />
                  <div className="w-11 h-6 bg-slate-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-blue-600"></div>
                </label>
              </div>
            </Card>

            <Card title="Change Password">
              <div className="space-y-4 max-w-xl font-mono text-xs">
                <div className="space-y-1.5">
                  <label className="block text-slate-300">Current Password</label>
                  <input
                    type="password"
                    placeholder="••••••••••••"
                    className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="block text-slate-300">New Password</label>
                  <input
                    type="password"
                    placeholder="••••••••••••"
                    className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
                  />
                </div>
              </div>
            </Card>
          </div>
        )}

        {activeTab === 'notifications' && (
          <Card title="Notification Triggers">
            <div className="space-y-3 font-mono text-xs">
              <label className="flex items-center justify-between p-3.5 bg-slate-950 border border-slate-800 rounded-lg cursor-pointer">
                <span>Critical Severity Alert Push Notifications</span>
                <input type="checkbox" defaultChecked className="rounded bg-slate-900 text-blue-600" />
              </label>
              <label className="flex items-center justify-between p-3.5 bg-slate-950 border border-slate-800 rounded-lg cursor-pointer">
                <span>Weekly CTI Executive Intelligence Summary</span>
                <input type="checkbox" defaultChecked className="rounded bg-slate-900 text-blue-600" />
              </label>
              <label className="flex items-center justify-between p-3.5 bg-slate-950 border border-slate-800 rounded-lg cursor-pointer">
                <span>New CISA KEV Vulnerability Advisories</span>
                <input type="checkbox" className="rounded bg-slate-900 text-blue-600" />
              </label>
            </div>
          </Card>
        )}

        {activeTab === 'api' && (
          <Card title="Intelligence Source API Keys">
            <div className="space-y-4 max-w-xl font-mono text-xs">
              <div className="space-y-1.5">
                <label className="block text-slate-300 font-bold">VirusTotal v3 API Key</label>
                <input
                  type="password"
                  value={vtKey}
                  onChange={(e) => setVtKey(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-slate-300 font-bold">AbuseIPDB API Key</label>
                <input
                  type="password"
                  value={abuseKey}
                  onChange={(e) => setAbuseKey(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-slate-300 font-bold">Shodan Host API Key</label>
                <input
                  type="password"
                  value={shodanKey}
                  onChange={(e) => setShodanKey(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
                />
              </div>
            </div>
          </Card>
        )}

        <div className="pt-2">
          <Button type="submit" icon={<Save className="w-4 h-4" />}>
            Save Settings
          </Button>
        </div>
      </form>
    </div>
  );
};
