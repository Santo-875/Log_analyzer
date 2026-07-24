import React from 'react';
import { BarChart3, Shield, Users, Radio, AlertTriangle, CheckCircle, ShieldAlert } from 'lucide-react';

export default function SecurityDashboard({ stats, report }) {
  const { total, failedLogins, successfulLogins, uniqueIps, warnings, errors, suspicious } = stats;
  
  // Calculate severity placement for gauge
  const severityMap = {
    'LOW': { score: 15, color: 'var(--severity-low)', text: 'Low Threat Level', dash: '35, 100' },
    'MEDIUM': { score: 45, color: 'var(--severity-medium)', text: 'Medium Risk Detected', dash: '70, 100' },
    'HIGH': { score: 75, color: 'var(--severity-high)', text: 'High Risk - Mitigate Now', dash: '105, 100' },
    'CRITICAL': { score: 95, color: 'var(--severity-critical)', text: 'CRITICAL COMPROMISE INDICATORS', dash: '141, 100' }
  };

  const currentSev = severityMap[report?.severity || 'LOW'];

  // Assemble dynamic threat count list
  const threatGroups = {};
  report?.threats?.forEach(threat => {
    threatGroups[threat.type] = (threatGroups[threat.type] || 0) + 1;
  });

  return (
    <div className="metrics-row" style={{ gridColumn: '1 / -1' }}>
      
      {/* 1. Metric Counts Row */}
      <div className="metric-card accent">
        <div className="metric-header">
          <span>Total Log Entries</span>
          <BarChart3 size={14} style={{ color: 'var(--accent-blue)' }} />
        </div>
        <div className="metric-value">{total}</div>
        <div className="metric-footer" style={{ color: 'var(--text-muted)' }}>
          Processed events
        </div>
      </div>

      <div className="metric-card warning">
        <div className="metric-header">
          <span>Failed Logins</span>
          <Users size={14} style={{ color: 'var(--severity-medium)' }} />
        </div>
        <div className="metric-value">{failedLogins}</div>
        <div className="metric-footer" style={{ color: 'var(--severity-medium)' }}>
          {successfulLogins} successful logins
        </div>
      </div>

      <div className="metric-card success">
        <div className="metric-header">
          <span>Unique Source IPs</span>
          <Radio size={14} style={{ color: 'var(--severity-low)' }} />
        </div>
        <div className="metric-value">{uniqueIps}</div>
        <div className="metric-footer" style={{ color: 'var(--text-muted)' }}>
          Active sources tracked
        </div>
      </div>

      <div className="metric-card danger">
        <div className="metric-header">
          <span>Suspicious Anomalies</span>
          <ShieldAlert size={14} style={{ color: 'var(--severity-critical)' }} />
        </div>
        <div className="metric-value">{report?.threats?.length || 0}</div>
        <div className="metric-footer" style={{ color: 'var(--severity-critical)' }}>
          Requires analyst review
        </div>
      </div>

      {/* 2. Main Dashboard Cards: Speedometer Gauge & Threat Summary */}
      <div className="card" style={{ gridColumn: 'span 1', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
        <div className="card-title-container" style={{ width: '100%' }}>
          <h3 className="card-title">
            <Shield size={16} /> Threat Severity Indicator
          </h3>
        </div>

        <div className="severity-gauge-container">
          <svg viewBox="0 0 200 130" className="gauge-svg">
            {/* Background Arch */}
            <path
              className="gauge-track"
              d="M 30,110 A 70,70 0 0,1 170,110"
            />
            {/* Foreground Arch */}
            <path
              className={`gauge-fill ${report?.severity?.toLowerCase() || 'low'}`}
              d="M 30,110 A 70,70 0 0,1 170,110"
              strokeDasharray="141"
              strokeDashoffset={141 - (141 * (currentSev?.score || 15)) / 100}
            />
            {/* Speedometer text */}
            <text x="100" y="80" className="gauge-label">
              {report?.severity || 'LOW'}
            </text>
            <text x="100" y="105" className="gauge-sublabel">
              CONFIDENCE: {report?.confidence || 0}%
            </text>
          </svg>
          <div style={{
            fontSize: '0.85rem',
            fontWeight: 600,
            color: currentSev?.color,
            marginTop: '-10px',
            textAlign: 'center',
            textTransform: 'uppercase',
            letterSpacing: '0.5px'
          }}>
            {currentSev?.text}
          </div>
        </div>
      </div>

      {/* 3. Threat Breakdown Summary List */}
      <div className="card" style={{ gridColumn: 'span 2' }}>
        <div className="card-title-container">
          <h3 className="card-title">
            <ShieldAlert size={16} /> Detected Threat Vectors
          </h3>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', height: '100%', justifyContent: 'center' }}>
          {report?.threats?.length === 0 ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--severity-low)', fontSize: '0.9rem' }}>
              <CheckCircle size={20} />
              <span>No active threats detected. Logs correspond to benign behaviors.</span>
            </div>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
              {Object.keys(threatGroups).map((threatName, index) => {
                const count = threatGroups[threatName];
                return (
                  <div key={index} style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    backgroundColor: 'var(--bg-input)',
                    padding: '0.75rem 1rem',
                    border: '1px solid var(--border-dim)',
                    borderRadius: 'var(--radius-md)'
                  }}>
                    <span style={{ fontSize: '0.85rem', fontWeight: 500, color: 'var(--text-title)' }}>
                      {threatName}
                    </span>
                    <span className="badge critical" style={{ fontSize: '0.7rem' }}>
                      {count} {count === 1 ? 'event' : 'events'}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

    </div>
  );
}
