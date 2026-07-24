import React, { useState } from 'react';
import { Key, Eye, EyeOff, Cpu, Brain, Lock } from 'lucide-react';

export default function GeminiConfig({ apiKey, setApiKey, mode, setMode }) {
  const [showKey, setShowKey] = useState(false);
  const [tempKey, setTempKey] = useState(apiKey || '');

  const saveKey = () => {
    setApiKey(tempKey);
    localStorage.setItem('gemini_api_key', tempKey);
    if (tempKey) {
      setMode('ai');
    } else {
      setMode('local');
    }
  };

  const clearKey = () => {
    setTempKey('');
    setApiKey('');
    localStorage.removeItem('gemini_api_key');
    setMode('local');
  };

  return (
    <div className="api-config-card">
      <div className="api-flex">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <div style={{
            background: mode === 'ai' ? 'var(--accent-cyan-bg)' : 'var(--accent-purple-bg)',
            padding: '0.5rem',
            borderRadius: 'var(--radius-sm)',
            border: `1px solid ${mode === 'ai' ? 'var(--accent-cyan)' : 'var(--accent-purple)'}`
          }}>
            {mode === 'ai' ? <Brain size={20} className="text-cyan" /> : <Cpu size={20} className="text-purple" />}
          </div>
          <div>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-title)' }}>
              Analysis Mode Engine
            </h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              {mode === 'ai' 
                ? 'Active: Google Gemini 2.5 Flash (Advanced Threat Analytics)' 
                : 'Active: Local SOC Heuristics (100% Offline, Privacy-First Security Heuristics)'}
            </p>
          </div>
        </div>

        <div className="api-inputs">
          <div className="api-input-wrapper">
            <input
              type={showKey ? 'text' : 'password'}
              className="api-key-input"
              placeholder="Enter Gemini API Key..."
              value={tempKey}
              onChange={(e) => setTempKey(e.target.value)}
              style={{ paddingLeft: '2.25rem' }}
            />
            <Key size={14} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <button
              type="button"
              className="api-visibility-btn"
              onClick={() => setShowKey(!showKey)}
            >
              {showKey ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </div>
          
          <button 
            type="button" 
            className="btn-sample" 
            onClick={saveKey}
            style={{ borderColor: 'var(--accent-blue)', color: 'white', fontWeight: 500, padding: '0.45rem 1rem' }}
          >
            Apply Key
          </button>
          
          {apiKey && (
            <button 
              type="button" 
              className="btn-sample" 
              onClick={clearKey}
              style={{ borderColor: 'rgba(239,68,68,0.3)', color: 'var(--severity-critical)', fontSize: '0.75rem' }}
            >
              Clear
            </button>
          )}
        </div>

        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <div className={`api-status ${mode === 'local' ? 'offline' : 'online'}`}>
            <span style={{
              width: '6px',
              height: '6px',
              borderRadius: '50%',
              backgroundColor: mode === 'local' ? 'var(--accent-purple)' : 'var(--severity-low)',
              display: 'inline-block'
            }} />
            {mode === 'local' ? 'Offline Engine' : 'AI Powered'}
          </div>
        </div>
      </div>
      
      <p style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
        <Lock size={10} /> 
        Your API key is saved solely inside your local browser's storage and sent direct to Google API endpoints. Safe to push project to public Git repos.
      </p>
    </div>
  );
}
