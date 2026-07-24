import React from 'react';
import { ShieldAlert, AlertTriangle, ShieldCheck, HelpCircle } from 'lucide-react';

export default function IncidentReport({ report }) {
  const { executiveSummary, threats, severity } = report;

  const getSeverityIcon = () => {
    switch (severity) {
      case 'CRITICAL':
      case 'HIGH':
        return <ShieldAlert size={20} style={{ color: 'var(--severity-critical)' }} />;
      case 'MEDIUM':
        return <AlertTriangle size={20} style={{ color: 'var(--severity-medium)' }} />;
      default:
        return <ShieldCheck size={20} style={{ color: 'var(--severity-low)' }} />;
    }
  };

  return (
    <div className="card">
      <div className="card-title-container">
        <h2 className="card-title">
          {getSeverityIcon()} Threat Intelligence Report Summary
        </h2>
      </div>

      <div className="report-content">
        {/* Executive Summary */}
        <div className="report-section">
          <h3>Executive Summary</h3>
          <p style={{ whiteSpace: 'pre-line' }}>{executiveSummary}</p>
        </div>

        {/* Threat List Detail */}
        {threats && threats.length > 0 && (
          <div className="report-section" style={{ marginTop: '0.5rem' }}>
            <h3>Anomalous Event Details</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', marginTop: '0.5rem' }}>
              {threats.map((threat, index) => (
                <div key={index} style={{
                  border: '1px solid var(--border-dim)',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: 'var(--bg-input)',
                  padding: '1rem'
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                    <span style={{ fontSize: '0.9rem', fontWeight: 700, color: 'var(--text-title)' }}>
                      {threat.type}
                    </span>
                    <span className={`badge ${threat.severity.toLowerCase()}`}>
                      {threat.severity}
                    </span>
                  </div>
                  
                  <p style={{ fontSize: '0.82rem', color: 'var(--text-body)', marginBottom: '0.75rem' }}>
                    {threat.description}
                  </p>

                  <div className="threat-details-grid">
                    <div>
                      <span className="threat-field-label">Attacker Source</span>
                      <div className="threat-field-value" style={{ fontFamily: 'var(--font-mono)' }}>
                        {threat.sourceIp || '-'}
                      </div>
                    </div>
                    <div>
                      <span className="threat-field-label">AI Confidence</span>
                      <div className="threat-field-value">
                        {threat.confidence}%
                      </div>
                    </div>
                    {threat.evidence && (
                      <div style={{ gridColumn: 'span 2' }}>
                        <span className="threat-field-label">Supporting Evidence / Raw Event Log</span>
                        <div style={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '0.75rem',
                          backgroundColor: 'var(--bg-darker)',
                          padding: '0.5rem',
                          borderRadius: 'var(--radius-sm)',
                          marginTop: '0.25rem',
                          overflowX: 'auto',
                          border: '1px solid rgba(255,255,255,0.03)',
                          color: 'var(--text-muted)'
                        }}>
                          {threat.evidence}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
