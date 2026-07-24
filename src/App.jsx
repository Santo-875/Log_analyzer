import React, { useState, useEffect } from 'react';
import { ShieldAlert, Download, RefreshCw, Cpu, Brain, CheckSquare, Terminal } from 'lucide-react';
import GeminiConfig from './components/GeminiConfig';
import LogInput from './components/LogInput';
import SecurityDashboard from './components/SecurityDashboard';
import IncidentReport from './components/IncidentReport';
import TimelineView from './components/TimelineView';
import IocSection from './components/IocSection';
import RecommendationsView from './components/RecommendationsView';
import RawLogViewer from './components/RawLogViewer';
import { parseLogs } from './utils/logParser';
import { analyzeLogsLocally } from './utils/localAnalyzer';
import { analyzeLogsWithGemini } from './utils/geminiClient';

export default function App() {
  const [apiKey, setApiKey] = useState('');
  const [mode, setMode] = useState('local'); // 'local' (offline) or 'ai' (Gemini)
  const [rawLogs, setRawLogs] = useState('');
  const [parsedEntries, setParsedEntries] = useState([]);
  const [report, setReport] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('summary'); // 'summary', 'timeline', 'checklist', 'iocs'

  // Load API key and initialize engine mode
  useEffect(() => {
    const savedKey = localStorage.getItem('gemini_api_key');
    if (savedKey) {
      setApiKey(savedKey);
      setMode('ai');
    } else {
      setMode('local');
    }
  }, []);

  const handleAnalyze = async (logsText) => {
    setIsLoading(true);
    setError('');
    setRawLogs(logsText);

    try {
      // 1. Parse raw logs into structured array
      const parsed = parseLogs(logsText);
      setParsedEntries(parsed);

      if (parsed.length === 0) {
        throw new Error('Logs parser could not extract any events. Please check log format or input content.');
      }

      // 2. Perform Heuristic or LLM diagnostics
      let diagnosticReport;
      if (mode === 'ai' && apiKey) {
        diagnosticReport = await analyzeLogsWithGemini(apiKey, parsed, logsText);
      } else {
        diagnosticReport = analyzeLogsLocally(parsed);
      }

      setReport(diagnosticReport);
    } catch (err) {
      console.error('Analysis error:', err);
      setError(err.message || 'An unexpected error occurred during diagnostics.');
      
      // Fallback to local analysis on error so the app remains fully functional
      if (parsedEntries.length > 0) {
        setError(`${err.message}. Falling back to local offline heuristic diagnostics...`);
        const fallbackReport = analyzeLogsLocally(parsedEntries);
        setReport(fallbackReport);
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleToggleRecommendation = (recId) => {
    if (!report) return;
    const updatedRecs = report.recommendations.map(rec => 
      rec.id === recId ? { ...rec, completed: !rec.completed } : rec
    );
    setReport({ ...report, recommendations: updatedRecs });
  };

  const handlePrint = () => {
    window.print();
  };

  // Compile overall statistics for dashboard metrics
  const getStats = () => {
    if (!parsedEntries.length) {
      return { total: 0, failedLogins: 0, successfulLogins: 0, uniqueIps: 0, warnings: 0, errors: 0, suspicious: 0 };
    }

    const ips = new Set();
    let failedLogins = 0;
    let successfulLogins = 0;
    let warnings = 0;
    let errors = 0;

    parsedEntries.forEach(e => {
      if (e.ip && e.ip !== '-') ips.add(e.ip);
      if (e.type === 'ssh') {
        if (e.category === 'error') failedLogins++;
        if (e.category === 'success') successfulLogins++;
      }
      if (e.type === 'web') {
        if (e.status >= 500) errors++;
        else if (e.status >= 400) warnings++;
      }
      if (e.category === 'error' && e.type !== 'ssh') {
        errors++;
      }
    });

    return {
      total: parsedEntries.length,
      failedLogins,
      successfulLogins,
      uniqueIps: ips.size,
      warnings,
      errors,
      suspicious: report?.threats?.length || 0
    };
  };

  return (
    <div className="app-container">
      {/* Print Notice (Screen-only) */}
      <div className="notification-banner">
        <ShieldAlert size={16} style={{ color: 'var(--severity-high)' }} />
        <span style={{ fontWeight: 500 }}>
          SOC Assistant Operations Console Active. Running version 1.0.0 (Local Heuristics Engine).
        </span>
      </div>

      {/* Header */}
      <header className="header">
        <div className="logo-section">
          <div style={{
            background: 'linear-gradient(135deg, #ef4444 0%, #b91c1c 100%)',
            padding: '0.4rem',
            borderRadius: 'var(--radius-sm)',
            boxShadow: 'var(--shadow-glow-danger)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <ShieldAlert size={22} color="white" />
          </div>
          <div>
            <h1>🛡️ AI Log Analyzer</h1>
            <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '-2px' }}>
              Mini Security Operations Center (SOC) Assistant
            </p>
          </div>
          <span className="logo-badge">SOC Assistant</span>
        </div>

        <div className="nav-controls">
          {report && (
            <button 
              type="button" 
              className="btn-primary"
              onClick={handlePrint}
              style={{ padding: '0.5rem 1rem', fontSize: '0.85rem' }}
            >
              <Download size={14} /> Export Report (PDF)
            </button>
          )}
        </div>
      </header>

      {/* Main Grid */}
      <main className="dashboard-grid">
        {/* API Engine Configuration */}
        <GeminiConfig 
          apiKey={apiKey} 
          setApiKey={setApiKey} 
          mode={mode} 
          setMode={setMode} 
        />

        {/* Diagnostic Input Area */}
        <div style={{ gridColumn: '1 / -1' }}>
          <LogInput onAnalyze={handleAnalyze} isLoading={isLoading} />
        </div>

        {/* Loading overlay/notice */}
        {isLoading && (
          <div className="card" style={{ gridColumn: '1 / -1' }}>
            <div className="loading-container">
              <div className="loading-spinner" />
              <h3 style={{ color: 'var(--text-title)' }}>Running AI/Heuristic threat intelligence modules...</h3>
              <p style={{ fontSize: '0.85rem' }}>Extracting vectors, chronologizing events, compiling recommendations...</p>
            </div>
          </div>
        )}

        {/* Diagnostic Error Alerts */}
        {error && (
          <div className="card" style={{ gridColumn: '1 / -1', borderColor: 'var(--severity-critical)', backgroundColor: 'var(--severity-critical-bg)' }}>
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
              <ShieldAlert size={20} style={{ color: 'var(--severity-critical)' }} />
              <div>
                <h4 style={{ color: 'var(--text-title)', fontSize: '0.9rem' }}>Diagnostic Notice</h4>
                <p style={{ fontSize: '0.82rem', color: 'var(--text-body)' }}>{error}</p>
              </div>
            </div>
          </div>
        )}

        {/* Security Reports & Dashboard (Conditional Render) */}
        {report && !isLoading && (
          <>
            {/* Dashboard Telemetry Metrics */}
            <SecurityDashboard stats={getStats()} report={report} />

            {/* Left side analysis section (Tabs and Viewports) */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              {/* Tab Controls */}
              <div className="card" style={{ padding: '1rem' }}>
                <div className="tabs-container">
                  <button 
                    type="button" 
                    className={`tab-btn ${activeTab === 'summary' ? 'active' : ''}`}
                    onClick={() => setActiveTab('summary')}
                  >
                    Executive Summary
                  </button>
                  <button 
                    type="button" 
                    className={`tab-btn ${activeTab === 'timeline' ? 'active' : ''}`}
                    onClick={() => setActiveTab('timeline')}
                  >
                    Chronological Timeline
                  </button>
                  <button 
                    type="button" 
                    className={`tab-btn ${activeTab === 'checklist' ? 'active' : ''}`}
                    onClick={() => setActiveTab('checklist')}
                  >
                    Security Checklist ({report.recommendations.filter(r => r.completed).length}/{report.recommendations.length})
                  </button>
                  <button 
                    type="button" 
                    className={`tab-btn ${activeTab === 'iocs' ? 'active' : ''}`}
                    onClick={() => setActiveTab('iocs')}
                  >
                    IOC Catalog
                  </button>
                </div>

                {/* Tab content viewports */}
                {activeTab === 'summary' && <IncidentReport report={report} />}
                {activeTab === 'timeline' && <TimelineView timeline={report.timeline} />}
                {activeTab === 'checklist' && (
                  <RecommendationsView 
                    recommendations={report.recommendations} 
                    onToggleComplete={handleToggleRecommendation} 
                  />
                )}
                {activeTab === 'iocs' && <IocSection iocs={report.iocs} />}
              </div>
            </div>

            {/* Right side quick references */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              <IocSection iocs={report.iocs} />
              <RecommendationsView 
                recommendations={report.recommendations} 
                onToggleComplete={handleToggleRecommendation} 
              />
            </div>

            {/* Bottom Console: Parsed Logs Table */}
            <RawLogViewer parsedEntries={parsedEntries} />
          </>
        )}
      </main>

      {/* Footer */}
      <footer className="footer">
        <p>© 2026 AI Log Analyzer (Mini SOC Assistant). Secure client-side execution.</p>
        <p style={{ color: 'var(--text-dim)', fontSize: '0.72rem', marginTop: '0.25rem' }}>
          Design engineered with Outfit & JetBrains Mono variables in Vanilla CSS.
        </p>
      </footer>
    </div>
  );
}
