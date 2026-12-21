/**
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  AlertTriangle,
  KeyRound,
  Shield,
  ShieldCheck,
  UserPlus,
  Trash2,
  Plus,
  ExternalLink,
  Lock,
  RefreshCw,
  Search,
  History,
  Server,
  Users,
  Eye,
  X,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import { FormField } from './components/FormField';
import { IconButton } from './components/IconButton';

interface MeResponse {
  email: string;
  real_email: string;
  is_super_admin: boolean;
  real_super_admin: boolean;
  project: string;
  project_number: string;
  region: string;
  internal_domain: string;
  version?: string;
  super_admins: string[];
  protected_services?: string[];
  has_project_oauth_secrets?: boolean;
  managed_services: string[];
  known_managers: string[];
}

interface ManagedServiceItem {
  name: string;
  region: string;
  description: string;
  uri: string;
  custom_domains?: string[];
  iap_enabled: boolean;
  last_modifier: string;
  update_time: string;
  added_by: string;
  added_at: string;
  managers: string[];
  can_edit_managers: boolean;
}

interface PrincipalItem {
  member: string;
  type: string;
  email: string;
  domain: string;
  is_external: boolean;
  role_badge: 'Super Admin' | 'Service Manager' | 'Accessor';
  protected: boolean;
}

interface OAuthStatus {
  configured: boolean;
  client_id: string;
  scope: 'service' | 'region' | 'project' | 'none' | 'unknown';
}

interface ServiceAccessResponse {
  service: string;
  region: string;
  managers: string[];
  can_edit_managers: boolean;
  principals: PrincipalItem[];
  etag: string;
  oauth_status?: OAuthStatus;
}

interface CloudRunCatalogItem {
  name: string;
  region: string;
  uri: string;
  custom_domains?: string[];
  iap_enabled: boolean;
  last_modifier: string;
  update_time: string;
  enrolled: boolean;
}

interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  service: string;
  action: string;
  target: string;
  detail: string;
}

const USER_DOES_NOT_EXIST_RE = /User\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\s+does not exist/i;
const GROUP_DOES_NOT_EXIST_RE = /Group\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\s+does not exist/i;

function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException || err instanceof Error) &&
    err.name === 'AbortError'
  );
}

function renderBannerContent(banner: { type: 'error' | 'success'; text: string }) {
  if (banner.type === 'error') {
    const userMatch = banner.text.match(USER_DOES_NOT_EXIST_RE);
    if (userMatch) {
      const missingEmail = userMatch[1];
      return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          <div style={{ fontWeight: 600 }}>
            Cannot grant IAP access: <code>{missingEmail}</code> is not a registered Google Account
            <span style={{ fontWeight: 400, opacity: 0.9 }}>
              {' '}(GCP IAM returned: <code>User {missingEmail} does not exist.</code>)
            </span>
          </div>
          <div style={{ fontSize: '12.5px', lineHeight: 1.5, color: '#991b1b' }}>
            <strong>Why this happens:</strong> Google Cloud Identity-Aware Proxy (IAP) requires every{' '}
            <code>user:</code> principal to correspond to an existing Google Account (Google Workspace, Cloud Identity,
            Gmail, or a non-Gmail work address linked to a Google Account). Corporate emails managed solely by an
            external identity provider (e.g. Microsoft Entra ID / Okta) are rejected by Google IAM until linked.
            <br />
            <strong>How to fix:</strong> Ask the user to link <code>{missingEmail}</code> to a free Google Account
            (no Gmail address needed) at{' '}
            <a
              href="https://accounts.google.com/SignUpWithoutGmail"
              target="_blank"
              rel="noreferrer"
              style={{ color: 'inherit', fontWeight: 600, textDecoration: 'underline' }}
            >
              https://accounts.google.com/SignUpWithoutGmail
            </a>{' '}
            and then re-add them here — or ask them for an existing Google-linked email address.
          </div>
        </div>
      );
    }

    const groupMatch = banner.text.match(GROUP_DOES_NOT_EXIST_RE);
    if (groupMatch) {
      const missingGroup = groupMatch[1];
      return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          <div style={{ fontWeight: 600 }}>
            Cannot grant IAP access: <code>{missingGroup}</code> is not a recognized Google Group
            <span style={{ fontWeight: 400, opacity: 0.9 }}>
              {' '}(GCP IAM returned: <code>Group {missingGroup} does not exist.</code>)
            </span>
          </div>
          <div style={{ fontSize: '12.5px', lineHeight: 1.5, color: '#991b1b' }}>
            <strong>Why this happens:</strong> Google Cloud IAP requires <code>group:</code> principals to be valid
            Google Groups registered in Google Workspace / Cloud Identity or <code>groups.google.com</code>.
          </div>
        </div>
      );
    }
  }

  return <span>{banner.text}</span>;
}

export default function App() {
  const [me, setMe] = useState<MeResponse | null>(null);
  const [impersonateEmail, setImpersonateEmail] = useState<string>('');
  const [services, setServices] = useState<ManagedServiceItem[]>([]);
  const [selectedService, setSelectedService] = useState<string>('');
  const [accessData, setAccessData] = useState<ServiceAccessResponse | null>(null);
  const [activeTab, setActiveTab] = useState<'services' | 'audit'>('services');
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);

  // Inputs
  const [newPrincipalInput, setNewPrincipalInput] = useState('');
  const [principalFilter, setPrincipalFilter] = useState('');
  const [newManagerInput, setNewManagerInput] = useState('');
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});

  const toggleGroup = useCallback((groupKey: string) => {
    setCollapsedGroups((prev) => ({
      ...prev,
      [groupKey]: !prev[groupKey],
    }));
  }, []);

  // Catalog modal (Super Admin only)
  const [showEnrollModal, setShowEnrollModal] = useState(false);
  const [catalog, setCatalog] = useState<CloudRunCatalogItem[]>([]);
  const [catalogSearch, setCatalogSearch] = useState('');
  const [loadingCatalog, setLoadingCatalog] = useState(false);

  // Custom OAuth Client modal (Super Admin only, write-only)
  const [showOAuthModal, setShowOAuthModal] = useState(false);
  const [oauthClientId, setOAuthClientId] = useState('');
  const [oauthClientSecret, setOAuthClientSecret] = useState('');

  const closeOAuthModal = useCallback(() => {
    setOAuthClientSecret('');
    setShowOAuthModal(false);
  }, []);

  // Status & feedback
  const [loadingAccess, setLoadingAccess] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [banner, setBanner] = useState<{ type: 'error' | 'success'; text: string } | null>(null);
  const [bootstrappedImpersonateEmail, setBootstrappedImpersonateEmail] = useState<string | null>(null);

  const bootstrapReqSeqRef = useRef(0);
  const accessReqSeqRef = useRef(0);
  const auditReqSeqRef = useRef(0);

  const handleAttachProjectOAuth = async () => {
    if (!selectedService) return;
    setSubmitting(true);
    setBanner(null);
    try {
      const res = await apiFetch(
        `/api/services/${encodeURIComponent(selectedService)}/oauth`,
        {
          method: 'POST',
          body: JSON.stringify({ use_project_secrets: true }),
        }
      );
      setBanner({
        type: 'success',
        text: `Attached project OAuth client (${res.oauth_status?.client_id || 'configured'}) to ${selectedService}.`,
      });
      await loadServiceAccess(selectedService);
    } catch (err: unknown) {
      setBanner({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const handleAttachManualOAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedService || !oauthClientId.trim() || !oauthClientSecret.trim()) return;
    setSubmitting(true);
    setBanner(null);
    try {
      const res = await apiFetch(
        `/api/services/${encodeURIComponent(selectedService)}/oauth`,
        {
          method: 'POST',
          body: JSON.stringify({
            use_project_secrets: false,
            client_id: oauthClientId.trim(),
            client_secret: oauthClientSecret.trim(),
          }),
        }
      );
      setOAuthClientSecret('');
      setShowOAuthModal(false);
      setBanner({
        type: 'success',
        text: `Attached custom OAuth client (${res.oauth_status?.client_id || oauthClientId.trim()}) to ${selectedService}.`,
      });
      await loadServiceAccess(selectedService);
    } catch (err: unknown) {
      setBanner({ type: 'error', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setOAuthClientSecret('');
      setSubmitting(false);
    }
  };

  const apiFetch = useCallback(
    async (path: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers || {});
      headers.set('Content-Type', 'application/json');
      if (impersonateEmail) {
        headers.set('X-Impersonate-User', impersonateEmail);
      }
      const res = await fetch(path, { ...init, headers });
      if (res.status === 204) {
        return {};
      }
      let data: any = null;
      let parseError: unknown = null;
      try {
        data = await res.json();
      } catch (err) {
        parseError = err;
      }
      if (!res.ok) {
        throw new Error(data?.detail || `Request failed (${res.status})`);
      }
      if (parseError !== null) {
        throw new Error(`Invalid JSON response from server (${res.status})`);
      }
      return data;
    },
    [impersonateEmail]
  );

  const loadBootstrap = useCallback(
    async (signal?: AbortSignal) => {
      const reqId = ++bootstrapReqSeqRef.current;
      try {
        const [meData, svcData] = await Promise.all([
          apiFetch('/api/me', { signal }),
          apiFetch('/api/services', { signal }),
        ]);
        if (signal?.aborted || reqId !== bootstrapReqSeqRef.current) return;
        setMe(meData);
        const list: ManagedServiceItem[] = svcData.services || [];
        setServices(list);
        if (list.length > 0) {
          setSelectedService((prev) =>
            list.some((s) => s.name === prev) ? prev : list[0].name
          );
        } else {
          setSelectedService('');
          setAccessData(null);
        }
        setBootstrappedImpersonateEmail(impersonateEmail);
      } catch (err: unknown) {
        if (signal?.aborted || isAbortError(err) || reqId !== bootstrapReqSeqRef.current) return;
        setBanner({ type: 'error', text: err instanceof Error ? err.message : String(err) });
      }
    },
    [apiFetch, impersonateEmail]
  );

  const loadServiceAccess = useCallback(
    async (serviceName: string, signal?: AbortSignal) => {
      if (!serviceName) return;
      const reqId = ++accessReqSeqRef.current;
      setLoadingAccess(true);
      try {
        const data = await apiFetch(
          `/api/services/${encodeURIComponent(serviceName)}/access`,
          { signal }
        );
        if (signal?.aborted || reqId !== accessReqSeqRef.current) return;
        setAccessData(data);
      } catch (err: unknown) {
        if (signal?.aborted || isAbortError(err) || reqId !== accessReqSeqRef.current) return;
        setBanner({ type: 'error', text: err instanceof Error ? err.message : String(err) });
      } finally {
        if (reqId === accessReqSeqRef.current) {
          setLoadingAccess(false);
        }
      }
    },
    [apiFetch]
  );

  const loadAudit = useCallback(
    async (signal?: AbortSignal) => {
      const reqId = ++auditReqSeqRef.current;
      try {
        const data = await apiFetch('/api/audit', { signal });
        if (signal?.aborted || reqId !== auditReqSeqRef.current) return;
        setAuditEntries(data.entries || []);
      } catch (err: unknown) {
        if (signal?.aborted || isAbortError(err) || reqId !== auditReqSeqRef.current) return;
        setBanner({ type: 'error', text: err instanceof Error ? err.message : String(err) });
      }
    },
    [apiFetch]
  );

  useEffect(() => {
    setAccessData(null);
  }, [selectedService, impersonateEmail]);

  useEffect(() => {
    const controller = new AbortController();
    void loadBootstrap(controller.signal);
    return () => controller.abort();
  }, [loadBootstrap]);

  useEffect(() => {
    if (
      selectedService &&
      activeTab === 'services' &&
      bootstrappedImpersonateEmail === impersonateEmail
    ) {
      const controller = new AbortController();
      void loadServiceAccess(selectedService, controller.signal);
      return () => controller.abort();
    }
  }, [selectedService, activeTab, bootstrappedImpersonateEmail, impersonateEmail, loadServiceAccess]);

  useEffect(() => {
    if (activeTab === 'audit') {
      const controller = new AbortController();
      void loadAudit(controller.signal);
      return () => controller.abort();
    }
  }, [activeTab, loadAudit]);

  const handleGrantAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedService || !newPrincipalInput.trim()) return;
    setSubmitting(true);
    setBanner(null);
    try {
      const res = await apiFetch(`/api/services/${encodeURIComponent(selectedService)}/access/add`, {
        method: 'POST',
        body: JSON.stringify({ members: [newPrincipalInput] }),
      });
      const added: string[] = Array.isArray(res?.added) ? res.added : [];
      setNewPrincipalInput('');
      setBanner({
        type: 'success',
        text:
          added.length > 0
            ? `Granted IAP access on ${selectedService} to ${added.join(', ')}`
            : `Updated IAP access on ${selectedService}.`,
      });
      await loadServiceAccess(selectedService);
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevokeAccess = async (member: string) => {
    if (!selectedService) return;
    setSubmitting(true);
    setBanner(null);
    try {
      const res = await apiFetch(`/api/services/${encodeURIComponent(selectedService)}/access/remove`, {
        method: 'POST',
        body: JSON.stringify({ members: [member] }),
      });
      const removed: string[] = Array.isArray(res?.removed) ? res.removed : [];
      if (removed.length === 0) {
        setBanner({
          type: 'error',
          text: `No matching IAP principal was removed on ${selectedService} for ${member}.`,
        });
      } else {
        setBanner({
          type: 'success',
          text: `Revoked IAP access on ${selectedService} for ${removed.join(', ')}`,
        });
      }
      await loadServiceAccess(selectedService);
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const handleAddManager = async (e: React.FormEvent) => {
    e.preventDefault();
    if (
      !selectedService ||
      !accessData ||
      accessData.service !== selectedService ||
      !newManagerInput.trim()
    ) {
      return;
    }
    setSubmitting(true);
    setBanner(null);
    try {
      const addedManager = newManagerInput.trim().toLowerCase();
      const nextManagers = Array.from(new Set([...accessData.managers, addedManager]));
      const res = await apiFetch(`/api/services/${encodeURIComponent(selectedService)}/managers`, {
        method: 'PUT',
        body: JSON.stringify({ managers: nextManagers }),
      });
      const warnings: string[] = Array.isArray(res?.sync_warnings) ? res.sync_warnings : [];
      setNewManagerInput('');
      if (warnings.length > 0) {
        setBanner({
          type: 'error',
          text: `Designated ${addedManager} as a Service Manager for ${selectedService}, but IAM sync had warnings: ${warnings.join(' ')}`,
        });
      } else {
        setBanner({
          type: 'success',
          text: `Designated ${addedManager} as a Service Manager for ${selectedService}`,
        });
      }
      await Promise.all([loadBootstrap(), loadServiceAccess(selectedService)]);
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const handleRemoveManager = async (managerEmail: string) => {
    if (!selectedService || !accessData || accessData.service !== selectedService) return;
    setSubmitting(true);
    setBanner(null);
    try {
      const nextManagers = accessData.managers.filter((m) => m !== managerEmail);
      const res = await apiFetch(`/api/services/${encodeURIComponent(selectedService)}/managers`, {
        method: 'PUT',
        body: JSON.stringify({ managers: nextManagers }),
      });
      const warnings: string[] = Array.isArray(res?.sync_warnings) ? res.sync_warnings : [];
      if (warnings.length > 0) {
        setBanner({
          type: 'error',
          text: `Removed ${managerEmail} from Service Managers for ${selectedService}, but IAM sync had warnings: ${warnings.join(' ')}`,
        });
      } else {
        setBanner({
          type: 'success',
          text: `Removed ${managerEmail} from Service Managers for ${selectedService}`,
        });
      }
      await Promise.all([loadBootstrap(), loadServiceAccess(selectedService)]);
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const openEnrollCatalog = async () => {
    setShowEnrollModal(true);
    setLoadingCatalog(true);
    try {
      const data = await apiFetch('/api/catalog/cloud-run');
      setCatalog(data.services || []);
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setLoadingCatalog(false);
    }
  };

  const handleEnrollService = async (item: CloudRunCatalogItem) => {
    setSubmitting(true);
    setBanner(null);
    try {
      const res = await apiFetch('/api/services', {
        method: 'POST',
        body: JSON.stringify({
          name: item.name,
          region: item.region,
          description: '',
          managers: [],
        }),
      });
      const warnings: string[] = Array.isArray(res?.sync_warnings) ? res.sync_warnings : [];
      setShowEnrollModal(false);
      if (warnings.length > 0) {
        setBanner({
          type: 'error',
          text: `Enrolled '${item.name}' into IAP Manager, but IAM sync had warnings: ${warnings.join(' ')}`,
        });
      } else {
        setBanner({
          type: 'success',
          text: `Enrolled '${item.name}' into IAP Manager (managed solely by ${me?.real_email} by default).`,
        });
      }
      await loadBootstrap();
      setSelectedService(item.name);
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const handleUnenrollService = async (serviceName: string) => {
    setSubmitting(true);
    setBanner(null);
    try {
      await apiFetch(`/api/services/${encodeURIComponent(serviceName)}`, {
        method: 'DELETE',
      });
      setBanner({
        type: 'success',
        text: `Removed '${serviceName}' from IAP Manager catalog.`,
      });
      await loadBootstrap();
    } catch (err: any) {
      setBanner({ type: 'error', text: err.message });
    } finally {
      setSubmitting(false);
    }
  };

  const internalDomain = me?.internal_domain || 'example.com';
  const activeServiceMeta = services.find((s) => s.name === selectedService);
  const filteredPrincipals = React.useMemo(
    () =>
      (accessData?.principals || []).filter(
        (p) =>
          p.member.toLowerCase().includes(principalFilter.toLowerCase()) ||
          (p.domain || '').toLowerCase().includes(principalFilter.toLowerCase())
      ),
    [accessData?.principals, principalFilter]
  );

  // Group principals: Special/Public warning section first, then Internal (@<internalDomain>), then External domains grouped by @domain
  const groupedPrincipals = React.useMemo(() => {
    const special: PrincipalItem[] = [];
    const internal: PrincipalItem[] = [];
    const externalByDomain: Record<string, PrincipalItem[]> = {};

    for (const p of filteredPrincipals) {
      if (p.type === 'special') {
        special.push(p);
        continue;
      }
      const dom = p.domain || (p.email.includes('@') ? p.email.split('@')[1].toLowerCase() : 'other');
      const isExt = p.is_external ?? dom !== internalDomain;
      if (!isExt) {
        internal.push(p);
      } else {
        if (!externalByDomain[dom]) externalByDomain[dom] = [];
        externalByDomain[dom].push(p);
      }
    }

    const groups: Array<{
      key: string;
      label: string;
      domain: string;
      isExternal: boolean;
      isSpecial?: boolean;
      items: PrincipalItem[];
    }> = [];

    if (special.length > 0) {
      groups.push({
        key: 'special-public',
        label: 'Special / Broad Access Principals (Public / Any Google Account)',
        domain: '',
        isExternal: true,
        isSpecial: true,
        items: special,
      });
    }

    if (internal.length > 0) {
      groups.push({
        key: `internal-${internalDomain}`,
        label: `Internal (@${internalDomain})`,
        domain: internalDomain,
        isExternal: false,
        items: internal,
      });
    }

    for (const dom of Object.keys(externalByDomain).sort()) {
      groups.push({
        key: `external-${dom}`,
        label: `Outside Org / External Domain (@${dom})`,
        domain: dom,
        isExternal: true,
        items: externalByDomain[dom],
      });
    }

    return groups;
  }, [filteredPrincipals, internalDomain]);

  return (
    <div>
      {/* Top Navigation */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon" style={{ background: 'rgba(66, 133, 244, 0.12)', border: '1px solid rgba(66, 133, 244, 0.28)' }}>
            <img src="/favicon.svg" alt="Cloud Run" width={20} height={20} style={{ display: 'block' }} />
          </div>
          <div>
            <h1 className="brand-title">Cloud Run IAP Access Manager</h1>
            <div className="brand-subtitle">
              {me ? `${me.project} · ${me.region} · @${me.internal_domain}` : 'Loading project...'}
            </div>
          </div>
        </div>

        <div className="topbar-controls">
          {me?.real_super_admin && (
            <div className="impersonate-bar" title="Super Admin tool: preview exact permissions as another user">
              <Eye size={14} aria-hidden="true" />
              <label htmlFor="view-as-select" className="impersonate-label">
                View as:
              </label>
              <select
                id="view-as-select"
                className="impersonate-select"
                value={impersonateEmail}
                onChange={(e) => {
                  setAccessData(null);
                  setImpersonateEmail(e.target.value);
                }}
              >
                <option value="">{me.real_email} (Super Admin)</option>
                {me.known_managers
                  .filter((m) => m !== me.real_email)
                  .map((m) => (
                    <option key={m} value={m}>
                      {m} (Service Manager)
                    </option>
                  ))}
              </select>
            </div>
          )}

          {me && (
            <div className="caller-pill">
              <span>{me.email}</span>
              <span className={`role-tag ${me.is_super_admin ? 'super' : 'manager'}`}>
                {me.is_super_admin ? 'Super Admin' : 'Service Manager'}
              </span>
            </div>
          )}
        </div>
      </header>

      <div className="layout">
        {/* Left Sidebar */}
        <aside className="sidebar">
          <div className="sidebar-section-header">
            <span className="sidebar-label">
              Managed Services ({services.length})
            </span>
            {me?.is_super_admin && (
              <button
                id="enroll-service-btn"
                className="btn btn-secondary"
                style={{ padding: '4px 9px', fontSize: '12px' }}
                onClick={openEnrollCatalog}
              >
                <Plus size={14} />
                Add Service
              </button>
            )}
          </div>

          <div className="service-list">
            {services.map((svc) => (
              <button
                key={svc.name}
                id={`select-service-${svc.name}`}
                className={`service-item ${
                  activeTab === 'services' && selectedService === svc.name ? 'active' : ''
                }`}
                onClick={() => {
                  setActiveTab('services');
                  if (svc.name !== selectedService) {
                    setAccessData(null);
                  }
                  setSelectedService(svc.name);
                }}
              >
                <div>
                  <div className="service-item-name">
                    <span className="status-dot" />
                    {svc.name}
                  </div>
                  <div className="service-item-meta">
                    {svc.managers.length} {svc.managers.length === 1 ? 'manager' : 'managers'} · {svc.region}
                  </div>
                </div>
              </button>
            ))}
          </div>

          <div style={{ marginTop: 'auto', borderTop: '1px solid var(--border-hairline)', paddingTop: '12px' }}>
            <button
              id="audit-log-tab-btn"
              className={`service-item ${activeTab === 'audit' ? 'active' : ''}`}
              onClick={() => setActiveTab('audit')}
            >
              <div className="service-item-name">
                <History size={15} />
                Audit Trail
              </div>
            </button>
            {me?.version && (
              <div className="sidebar-version" title={`Cloud Run IAP Access Manager v${me.version}`}>
                v{me.version}
              </div>
            )}
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="workspace">
          {banner && (
            <div className={`banner ${banner.type}`} style={{ alignItems: 'flex-start', gap: '12px' }}>
              {renderBannerContent(banner)}
              <IconButton
                ariaLabel="Dismiss alert"
                className="banner-dismiss-btn"
                icon={<X size={14} />}
                onClick={() => setBanner(null)}
              />
            </div>
          )}

          {activeTab === 'audit' ? (
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">
                    <History size={18} />
                    IAP Access & Delegation Audit Log
                  </h2>
                  <p className="card-subtitle">
                    Every access grant, revocation, and service manager change is recorded.
                  </p>
                </div>
                <button className="btn btn-secondary" onClick={() => void loadAudit()}>
                  <RefreshCw size={14} />
                  Refresh
                </button>
              </div>
              <div className="card-body" style={{ padding: 0 }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp (UTC)</th>
                      <th>Actor</th>
                      <th>Service</th>
                      <th>Action</th>
                      <th>Target Principal(s)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditEntries.map((entry) => (
                      <tr key={entry.id}>
                        <td className="mono-cell">{entry.timestamp}</td>
                        <td className="mono-cell">{entry.actor}</td>
                        <td className="mono-cell">{entry.service}</td>
                        <td>
                          <span className="role-tag accessor">{entry.action}</span>
                        </td>
                        <td className="mono-cell">{entry.target}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : activeServiceMeta ? (
            <>
              {/* Service Header */}
              <div className="service-header-card">
                <div>
                  <div className="service-title-row">
                    <h2 className="service-title">{activeServiceMeta.name}</h2>
                    <span className="iap-pill">
                      <ShieldCheck size={14} />
                      Cloud Run IAP Protected
                    </span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '8px' }}>
                    {(activeServiceMeta.custom_domains || []).map((domainUrl) => (
                      <div key={domainUrl} style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <span className="role-tag super" style={{ fontSize: '10.5px' }}>
                          Custom Domain
                        </span>
                        <a
                          href={domainUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="service-url-link"
                          style={{ marginTop: 0, fontWeight: 600 }}
                        >
                          {domainUrl}
                          <ExternalLink size={13} />
                        </a>
                      </div>
                    ))}
                    {activeServiceMeta.uri && (
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        {(activeServiceMeta.custom_domains || []).length > 0 && (
                          <span className="role-tag accessor" style={{ fontSize: '10.5px' }}>
                            Cloud Run URL
                          </span>
                        )}
                        <a
                          href={activeServiceMeta.uri}
                          target="_blank"
                          rel="noreferrer"
                          className="service-url-link"
                          style={{ marginTop: 0 }}
                        >
                          {activeServiceMeta.uri}
                          <ExternalLink size={13} />
                        </a>
                      </div>
                    )}
                  </div>
                </div>

                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    id="refresh-policy-btn"
                    className="btn btn-secondary"
                    onClick={() => loadServiceAccess(activeServiceMeta.name)}
                    disabled={loadingAccess}
                  >
                    <RefreshCw size={14} />
                    Refresh Live IAM Policy
                  </button>
                  {me?.is_super_admin &&
                    !(me.protected_services ?? []).includes(activeServiceMeta.name) && (
                    <button
                      className="btn btn-danger-ghost"
                      onClick={() => handleUnenrollService(activeServiceMeta.name)}
                    >
                      Unenroll Service
                    </button>
                  )}
                </div>
              </div>

              {/* OAuth Client Diagnostic Banner (Tier 1 & Tier 2) */}
              {accessData?.oauth_status?.scope === 'none' && (
                <div
                  style={{
                    background: 'var(--status-warn-bg)',
                    border: '1px solid var(--status-warn-border)',
                    borderRadius: 'var(--radius-lg)',
                    padding: '14px 16px',
                    marginBottom: '16px',
                    display: 'flex',
                    alignItems: 'flex-start',
                    justifyContent: 'space-between',
                    gap: '16px',
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ display: 'flex', gap: '10px', alignItems: 'flex-start', flex: '1 1 320px' }}>
                    <AlertTriangle size={18} color="#d97706" style={{ flexShrink: 0, marginTop: '2px' }} />
                    <div style={{ fontSize: '13px', color: '#92400e', lineHeight: 1.5 }}>
                      <div style={{ fontWeight: 600 }}>
                        No custom OAuth client configured on IAP settings for <code>{activeServiceMeta.name}</code>
                      </div>
                      <div>
                        On GCP projects outside a Google Cloud Organization, users will see{' '}
                        <code>Empty Google Account OAuth client ID(s)/secret(s)</code> until a custom Web OAuth client
                        is attached at the service or region level.
                      </div>
                    </div>
                  </div>
                  {me?.is_super_admin && (
                    <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                      {me.has_project_oauth_secrets && (
                        <button
                          className="btn btn-primary"
                          style={{ padding: '6px 12px', fontSize: '12.5px' }}
                          onClick={handleAttachProjectOAuth}
                          disabled={submitting}
                        >
                          <KeyRound size={14} />
                          Attach Project OAuth Client
                        </button>
                      )}
                      <button
                        className="btn btn-secondary"
                        style={{ padding: '6px 12px', fontSize: '12.5px' }}
                        onClick={() => {
                          setOAuthClientId('');
                          setOAuthClientSecret('');
                          setShowOAuthModal(true);
                        }}
                        disabled={submitting}
                      >
                        <KeyRound size={14} />
                        Attach Custom OAuth…
                      </button>
                    </div>
                  )}
                </div>
              )}

              {accessData?.oauth_status?.configured && (
                <div
                  style={{
                    background: 'var(--status-success-bg)',
                    border: '1px solid var(--status-success-border)',
                    borderRadius: 'var(--radius-md)',
                    padding: '8px 14px',
                    marginBottom: '16px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '12px',
                    flexWrap: 'wrap',
                    fontSize: '12.5px',
                    color: '#065f46',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <KeyRound size={14} color="#059669" />
                    <span>
                      IAP OAuth client active ({accessData.oauth_status.scope} scope):{' '}
                      <code>{accessData.oauth_status.client_id}</code>
                    </span>
                  </div>
                  {me?.is_super_admin && (
                    <button
                      className="btn btn-secondary"
                      style={{ padding: '4px 10px', fontSize: '12px' }}
                      onClick={() => {
                        setOAuthClientId(accessData.oauth_status?.client_id || '');
                        setOAuthClientSecret('');
                        setShowOAuthModal(true);
                      }}
                      disabled={submitting}
                    >
                      Update OAuth
                    </button>
                  )}
                </div>
              )}

              {/* Card 1: IAP Authorized Principals */}
              <div className="card">
                <div className="card-header">
                  <div>
                    <h3 className="card-title">
                      <Users size={18} />
                      Authorized IAP Users & Groups (`roles/iap.httpsResourceAccessor`)
                    </h3>
                    <p className="card-subtitle">
                      Users and Google Groups below can sign in through Google Identity-Aware Proxy to reach{' '}
                      <code>{activeServiceMeta.name}</code>.
                    </p>
                  </div>
                </div>

                <div className="card-body">
                  <form className="add-form" onSubmit={handleGrantAccess}>
                    <FormField id="grant-access-input" label="Grant IAP access">
                      {(controlId) => (
                        <input
                          id={controlId}
                          type="text"
                          className="input-text"
                          placeholder="e.g. alice@example.com, group:team@example.com, domain:example.com, serviceAccount:bot@proj.iam.gserviceaccount.com"
                          value={newPrincipalInput}
                          onChange={(e) => setNewPrincipalInput(e.target.value)}
                          disabled={submitting}
                        />
                      )}
                    </FormField>
                    <button
                      id="grant-access-submit-btn"
                      type="submit"
                      className="btn btn-primary"
                      disabled={submitting || !newPrincipalInput.trim()}
                    >
                      <UserPlus size={15} />
                      Grant IAP Access
                    </button>
                  </form>

                  <div className="filter-row">
                    <FormField label="Filter principals">
                      {(controlId) => (
                        <div className="filter-input-wrap">
                          <Search size={15} color="#64748b" aria-hidden="true" style={{ flexShrink: 0 }} />
                          <input
                            id={controlId}
                            type="text"
                            className="input-text"
                            style={{ padding: '6px 10px', fontSize: '12.5px' }}
                            placeholder="Filter current IAP principals by email or @domain..."
                            value={principalFilter}
                            onChange={(e) => setPrincipalFilter(e.target.value)}
                          />
                        </div>
                      )}
                    </FormField>
                    {groupedPrincipals.length > 0 && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ padding: '6px 10px', fontSize: '12px', whiteSpace: 'nowrap' }}
                        onClick={() => {
                          const allCollapsed = groupedPrincipals.every((g) => collapsedGroups[g.key]);
                          const next: Record<string, boolean> = {};
                          for (const g of groupedPrincipals) {
                            next[g.key] = !allCollapsed;
                          }
                          setCollapsedGroups(next);
                        }}
                      >
                        {groupedPrincipals.every((g) => collapsedGroups[g.key])
                          ? 'Expand All Domains'
                          : 'Collapse All Domains'}
                      </button>
                    )}
                  </div>

                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Principal</th>
                        <th>Domain</th>
                        <th>Type</th>
                        <th>Service Role</th>
                        <th style={{ textAlign: 'right' }}>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {loadingAccess ? (
                        <tr>
                          <td colSpan={5} style={{ textAlign: 'center', padding: '28px', color: '#64748b' }}>
                            Reading live IAP policy from Google Cloud...
                          </td>
                        </tr>
                      ) : groupedPrincipals.length === 0 ? (
                        <tr>
                          <td colSpan={5} style={{ textAlign: 'center', padding: '24px', color: '#64748b' }}>
                            No matching IAP principals found.
                          </td>
                        </tr>
                      ) : (
                        groupedPrincipals.map((group) => {
                          const isSearching = Boolean(principalFilter.trim());
                          const isCollapsed = !isSearching && Boolean(collapsedGroups[group.key]);
                          return (
                            <React.Fragment key={group.key}>
                              <tr
                                onClick={() => toggleGroup(group.key)}
                                title={isCollapsed ? `Click to expand ${group.label}` : `Click to collapse ${group.label}`}
                                style={{
                                  background: group.isSpecial
                                    ? 'var(--status-danger-bg)'
                                    : group.isExternal
                                    ? 'var(--status-warn-bg)'
                                    : 'var(--bg-subtle)',
                                  cursor: 'pointer',
                                  userSelect: 'none',
                                }}
                              >
                                <td
                                  colSpan={5}
                                  style={{
                                    padding: '8px 14px',
                                    fontSize: '12px',
                                    fontWeight: 600,
                                    color: group.isSpecial
                                      ? 'var(--status-danger)'
                                      : group.isExternal
                                      ? 'var(--status-warn)'
                                      : 'var(--text-secondary)',
                                    borderBottom: '1px solid var(--border-hairline)',
                                  }}
                                >
                                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                                      {isCollapsed ? <ChevronRight size={15} /> : <ChevronDown size={15} />}
                                      {group.isSpecial && <AlertTriangle size={14} />}
                                      <span>{group.label}</span>
                                    </span>
                                    <span className="mono-cell" style={{ fontSize: '11.5px', display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                                      {isCollapsed && (
                                        <span style={{ fontSize: '11px', opacity: 0.75, fontFamily: 'var(--font-sans)' }}>
                                          (collapsed — click to expand)
                                        </span>
                                      )}
                                      <span>
                                        {group.items.length} {group.items.length === 1 ? 'principal' : 'principals'}
                                      </span>
                                    </span>
                                  </div>
                                </td>
                              </tr>
                              {!isCollapsed &&
                                group.items.map((p) => {
                                  const displayDomain = p.domain || group.domain;
                                  const scopeLabel =
                                    p.member === 'allUsers'
                                      ? 'Public (All Users)'
                                      : p.member === 'allAuthenticatedUsers'
                                      ? 'Any Google Account'
                                      : 'Special Scope';
                                  return (
                              <tr key={p.member}>
                                <td className="mono-cell">{p.email}</td>
                                <td>
                                  <span
                                    className="role-tag"
                                    style={
                                      group.isSpecial || !displayDomain
                                        ? {
                                            background: 'var(--status-danger-bg)',
                                            color: 'var(--status-danger)',
                                            border: '1px solid var(--status-danger-border)',
                                            textTransform: 'none',
                                          }
                                        : group.isExternal
                                        ? {
                                            background: 'var(--status-warn-bg)',
                                            color: 'var(--status-warn)',
                                            border: '1px solid var(--status-warn-border)',
                                            textTransform: 'none',
                                          }
                                        : {
                                            background: 'var(--bg-subtle)',
                                            color: 'var(--text-secondary)',
                                            textTransform: 'none',
                                          }
                                    }
                                  >
                                    {displayDomain ? `@${displayDomain}` : scopeLabel}
                                  </span>
                                </td>
                                <td>
                                  <span className="role-tag accessor">{p.type}</span>
                                </td>
                                <td>
                                  <span
                                    className={`role-tag ${
                                      p.role_badge === 'Super Admin'
                                        ? 'super'
                                        : p.role_badge === 'Service Manager'
                                        ? 'manager'
                                        : 'accessor'
                                    }`}
                                  >
                                    {p.role_badge}
                                  </span>
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', justifyContent: 'flex-end' }}>
                                    {accessData?.can_edit_managers &&
                                      !group.isExternal &&
                                      !p.is_external &&
                                      p.type === 'user' &&
                                      p.role_badge === 'Accessor' && (
                                        <button
                                          className="btn btn-secondary"
                                          style={{ padding: '5px 10px', fontSize: '12px' }}
                                          title={`Promote ${p.email} to Service Manager for ${activeServiceMeta.name} (also grants login access to iap-manager)`}
                                          onClick={async () => {
                                            if (
                                              !accessData ||
                                              accessData.service !== selectedService ||
                                              accessData.service !== activeServiceMeta.name
                                            ) {
                                              return;
                                            }
                                            setSubmitting(true);
                                            setBanner(null);
                                            try {
                                              const nextManagers = Array.from(
                                                new Set([...accessData.managers, p.email.toLowerCase()])
                                              );
                                              const res = await apiFetch(
                                                `/api/services/${encodeURIComponent(activeServiceMeta.name)}/managers`,
                                                {
                                                  method: 'PUT',
                                                  body: JSON.stringify({ managers: nextManagers }),
                                                }
                                              );
                                              const warnings: string[] = Array.isArray(res?.sync_warnings)
                                                ? res.sync_warnings
                                                : [];
                                              if (warnings.length > 0) {
                                                setBanner({
                                                  type: 'error',
                                                  text: `Promoted ${p.email} to Service Manager for ${activeServiceMeta.name}, but IAM sync had warnings: ${warnings.join(' ')}`,
                                                });
                                              } else {
                                                setBanner({
                                                  type: 'success',
                                                  text: `Promoted ${p.email} to Service Manager for ${activeServiceMeta.name} (and granted login access to iap-manager).`,
                                                });
                                              }
                                              await Promise.all([
                                                loadBootstrap(),
                                                loadServiceAccess(activeServiceMeta.name),
                                              ]);
                                            } catch (err: any) {
                                              setBanner({ type: 'error', text: err.message });
                                            } finally {
                                              setSubmitting(false);
                                            }
                                          }}
                                          disabled={submitting}
                                        >
                                          <Shield size={13} />
                                          Make Manager
                                        </button>
                                      )}

                                    {accessData?.can_edit_managers &&
                                      p.type === 'user' &&
                                      p.role_badge === 'Service Manager' && (
                                        <button
                                          className="btn btn-secondary"
                                          style={{ padding: '5px 10px', fontSize: '12px' }}
                                          title={`Demote ${p.email} back to regular Accessor on ${activeServiceMeta.name}`}
                                          onClick={() => handleRemoveManager(p.email)}
                                          disabled={submitting}
                                        >
                                          Demote to Accessor
                                        </button>
                                      )}

                                    {p.protected ? (
                                      <span
                                        style={{
                                          display: 'inline-flex',
                                          alignItems: 'center',
                                          gap: '5px',
                                          fontSize: '12px',
                                          color: '#64748b',
                                        }}
                                        title="Protected against accidental lockout"
                                      >
                                        <Lock size={13} />
                                        Protected
                                      </span>
                                    ) : (
                                      <button
                                        className="btn btn-danger-ghost"
                                        onClick={() => handleRevokeAccess(p.member)}
                                        disabled={submitting}
                                      >
                                        <Trash2 size={14} />
                                        Revoke
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>
                                  );
                                })}
                            </React.Fragment>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Card 2: Delegated Service Managers */}
              <div className="card">
                <div className="card-header">
                  <div>
                    <h3 className="card-title">
                      <Shield size={18} />
                      Delegated Service Managers for `{activeServiceMeta.name}`
                    </h3>
                    <p className="card-subtitle">
                      Only <code>@{internalDomain}</code> users may be designated as Service Managers. Service Managers can
                      add or remove IAP users on <code>{activeServiceMeta.name}</code>, but cannot see or manage any
                      other Cloud Run service unless explicitly added there by a Super Admin (
                      <code>{me?.super_admins?.join(', ') || 'Super Admin'}</code>).
                    </p>
                  </div>
                </div>

                <div className="card-body">
                  {accessData?.can_edit_managers && (
                    <form className="add-form" onSubmit={handleAddManager}>
                      <FormField id="add-manager-input" label="Delegate service manager">
                        {(controlId) => (
                          <input
                            id={controlId}
                            type="text"
                            className="input-text"
                            placeholder={`e.g. colleague@${internalDomain}`}
                            value={newManagerInput}
                            onChange={(e) => setNewManagerInput(e.target.value)}
                            disabled={submitting}
                          />
                        )}
                      </FormField>
                      <button
                        id="add-manager-submit-btn"
                        type="submit"
                        className="btn btn-secondary"
                        disabled={submitting || !newManagerInput.trim()}
                      >
                        <Plus size={15} />
                        Add Service Manager
                      </button>
                    </form>
                  )}

                  <div className="manager-grid">
                    {(accessData?.managers || activeServiceMeta.managers).map((mgr) => {
                      const isSuper = Boolean(me?.super_admins?.includes(mgr));
                      return (
                        <div key={mgr} className="manager-chip">
                          <span>{mgr}</span>
                          <span className={`role-tag ${isSuper ? 'super' : 'manager'}`}>
                            {isSuper ? 'Owner' : 'Delegated'}
                          </span>
                          {accessData?.can_edit_managers && !isSuper && (
                            <IconButton
                              className="chip-remove"
                              ariaLabel={`Remove ${mgr} as manager of ${activeServiceMeta.name}`}
                              title={`Remove ${mgr} as manager of ${activeServiceMeta.name}`}
                              icon={<X size={14} />}
                              onClick={() => handleRemoveManager(mgr)}
                              disabled={submitting}
                            />
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="card">
              <div className="card-body" style={{ textAlign: 'center', padding: '48px 24px' }}>
                <Server size={32} color="#64748b" />
                <h3 style={{ marginTop: '12px', marginBottom: '6px' }}>
                  No Managed Services Assigned
                </h3>
                <p style={{ color: '#64748b', fontSize: '14px' }}>
                  You do not currently have any Cloud Run services assigned to your account ({me?.email}).
                </p>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Super Admin Modal: Enroll a Cloud Run Service from Live Project Catalog */}
      {showEnrollModal && (
        <div className="modal-backdrop" onClick={() => setShowEnrollModal(false)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <Server size={18} />
                  Enroll Cloud Run Service from `{me?.project}`
                </h3>
                <p className="card-subtitle">
                  Only you (<code>{me?.real_email}</code>) can enroll services. Newly enrolled services are
                  visible only to you until you delegate a manager.
                </p>
              </div>
              <IconButton
                ariaLabel="Close enroll service dialog"
                className="btn btn-secondary"
                style={{ padding: '5px 8px' }}
                icon={<X size={16} />}
                onClick={() => setShowEnrollModal(false)}
              />
            </div>

            <div className="modal-body">
              <FormField label="Search Cloud Run services" style={{ marginBottom: '14px' }}>
                {(controlId) => (
                  <input
                    id={controlId}
                    type="text"
                    className="input-text"
                    placeholder="Filter by service name..."
                    value={catalogSearch}
                    onChange={(e) => setCatalogSearch(e.target.value)}
                  />
                )}
              </FormField>

              {loadingCatalog ? (
                <div style={{ padding: '24px', textAlign: 'center', color: '#64748b' }}>
                  Querying live Cloud Run services in {me?.project}...
                </div>
              ) : (
                catalog
                  .filter((c) => c.name.toLowerCase().includes(catalogSearch.toLowerCase()))
                  .map((item) => (
                    <div key={item.name} className="catalog-row">
                      <div>
                        <div className="mono-cell" style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          {item.name}
                          {item.iap_enabled && (
                            <span className="role-tag manager">IAP Enabled</span>
                          )}
                          {(item.custom_domains || []).map((d) => (
                            <span key={d} className="role-tag super" style={{ textTransform: 'none' }}>
                              {d.replace(/^https?:\/\//, '')}
                            </span>
                          ))}
                        </div>
                        <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                          {item.uri}
                        </div>
                      </div>

                      {item.enrolled ? (
                        <span className="role-tag accessor">Already Enrolled</span>
                      ) : (
                        <button
                          className="btn btn-primary"
                          style={{ padding: '6px 12px', fontSize: '12.5px' }}
                          onClick={() => handleEnrollService(item)}
                          disabled={submitting}
                        >
                          <Plus size={14} />
                          Enroll
                        </button>
                      )}
                    </div>
                  ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Custom OAuth Client Modal (Super Admin Only, Write-Only) */}
      {showOAuthModal && activeServiceMeta && (
        <div className="modal-backdrop" onClick={closeOAuthModal}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()} style={{ maxWidth: '540px' }}>
            <div className="card-header">
              <div>
                <h3 style={{ margin: 0, fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <KeyRound size={17} />
                  Attach Custom IAP OAuth Client
                </h3>
                <div style={{ fontSize: '12.5px', color: '#64748b', marginTop: '2px' }}>
                  Target service: <code>{activeServiceMeta.name}</code> ({activeServiceMeta.region})
                </div>
              </div>
              <IconButton
                ariaLabel="Close OAuth configuration dialog"
                className="btn btn-secondary"
                style={{ padding: '4px 8px' }}
                icon={<X size={16} />}
                onClick={closeOAuthModal}
              />
            </div>
            <div className="modal-body">
              <p style={{ fontSize: '13px', color: '#475569', marginTop: 0 }}>
                Credentials are sent directly to Google Cloud IAP (<code>:iapSettings</code>) and are{' '}
                <strong>never logged or persisted</strong> by <code>iap-manager</code>. Ensure your Web OAuth client
                includes the Authorized Redirect URI{' '}
                <code style={{ wordBreak: 'break-all' }}>
                  https://iap.googleapis.com/v1/oauth/clientIds/&lt;CLIENT_ID&gt;:handleRedirect
                </code>.
              </p>
              <form onSubmit={handleAttachManualOAuth} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                <FormField label="OAuth Client ID">
                  {(controlId) => (
                    <input
                      id={controlId}
                      type="text"
                      className="input-text"
                      placeholder="123456789-xxxx.apps.googleusercontent.com"
                      value={oauthClientId}
                      onChange={(e) => setOAuthClientId(e.target.value)}
                      required
                      disabled={submitting}
                    />
                  )}
                </FormField>
                <FormField label="OAuth Client Secret (write-only)">
                  {(controlId) => (
                    <input
                      id={controlId}
                      type="password"
                      className="input-text"
                      placeholder="GOCSPX-..."
                      value={oauthClientSecret}
                      onChange={(e) => setOAuthClientSecret(e.target.value)}
                      required
                      disabled={submitting}
                    />
                  )}
                </FormField>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '4px' }}>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={closeOAuthModal}
                    disabled={submitting}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={submitting || !oauthClientId.trim() || !oauthClientSecret.trim()}
                  >
                    <KeyRound size={14} />
                    Attach to IAP Settings
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
