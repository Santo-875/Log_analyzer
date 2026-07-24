import React, { useState } from 'react';
import { ShieldCheck, Copy, Check } from 'lucide-react';

export default function IocSection({ iocs }) {
  const [copiedText, setCopiedText] = useState('');

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
    setCopiedText(text);
    setTimeout(() => setCopiedText(''), 2000);
  };

  const hasIocs = iocs && (
    (iocs.ips && iocs.ips.length > 0) ||
    (iocs.urls && iocs.urls.length > 0) ||
    (iocs.domains && iocs.domains.length > 0) ||
    (iocs.usernames && iocs.usernames.length > 0)
  );

  return (
    <div className="card">
      <div className="card-title-container">
        <h2 className="card-title">
          <ShieldCheck size={18} /> Indicators of Compromise (IOCs)
        </h2>
      </div>

      {!hasIocs ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem', padding: '2rem 0' }}>
          No Indicators of Compromise extracted yet.
        </div>
      ) : (
        <div className="ioc-container">
          {/* IP IOCs */}
          {iocs.ips && iocs.ips.length > 0 && (
            <div className="ioc-group">
              <div className="ioc-group-title">Source IP Addresses</div>
              <div className="ioc-list">
                {iocs.ips.map((ip, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className="ioc-tag"
                    onClick={() => copyToClipboard(ip)}
                    title="Click to copy IP Address"
                  >
                    <span>{ip}</span>
                    {copiedText === ip ? <Check size={10} style={{ color: 'var(--severity-low)' }} /> : <Copy size={10} className="ioc-copy-icon" />}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* User IOCs */}
          {iocs.usernames && iocs.usernames.length > 0 && (
            <div className="ioc-group">
              <div className="ioc-group-title">Targeted Accounts / Users</div>
              <div className="ioc-list">
                {iocs.usernames.map((user, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className="ioc-tag"
                    onClick={() => copyToClipboard(user)}
                    title="Click to copy username"
                  >
                    <span>{user}</span>
                    {copiedText === user ? <Check size={10} style={{ color: 'var(--severity-low)' }} /> : <Copy size={10} className="ioc-copy-icon" />}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* URL IOCs */}
          {iocs.urls && iocs.urls.length > 0 && (
            <div className="ioc-group">
              <div className="ioc-group-title">Targeted URLs / Endpoints</div>
              <div className="ioc-list">
                {iocs.urls.map((url, idx) => {
                  const label = url.length > 40 ? url.substring(0, 40) + '...' : url;
                  return (
                    <button
                      key={idx}
                      type="button"
                      className="ioc-tag"
                      onClick={() => copyToClipboard(url)}
                      title={`Click to copy: ${url}`}
                    >
                      <span>{label}</span>
                      {copiedText === url ? <Check size={10} style={{ color: 'var(--severity-low)' }} /> : <Copy size={10} className="ioc-copy-icon" />}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Domain IOCs */}
          {iocs.domains && iocs.domains.length > 0 && (
            <div className="ioc-group">
              <div className="ioc-group-title">Referrer Domains</div>
              <div className="ioc-list">
                {iocs.domains.map((dom, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className="ioc-tag"
                    onClick={() => copyToClipboard(dom)}
                    title="Click to copy Domain"
                  >
                    <span>{dom}</span>
                    {copiedText === dom ? <Check size={10} style={{ color: 'var(--severity-low)' }} /> : <Copy size={10} className="ioc-copy-icon" />}
                  </button>
                ))}
              </div>
            </div>
          )}

          {copiedText && (
            <div className="copy-tooltip">
              Copied to clipboard!
            </div>
          )}
        </div>
      )}
    </div>
  );
}
