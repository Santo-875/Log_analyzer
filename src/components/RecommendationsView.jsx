import React from 'react';
import { ClipboardCheck } from 'lucide-react';

export default function RecommendationsView({ recommendations, onToggleComplete }) {
  return (
    <div className="card">
      <div className="card-title-container">
        <h2 className="card-title">
          <ClipboardCheck size={18} /> Recommended Mitigation Checklist
        </h2>
      </div>

      {recommendations && recommendations.length > 0 ? (
        <div className="checklist-container">
          {recommendations.map((rec) => (
            <div 
              key={rec.id} 
              className="checklist-item"
              style={{ opacity: rec.completed ? 0.6 : 1 }}
            >
              <input
                type="checkbox"
                className="chk-box"
                checked={rec.completed}
                onChange={() => onToggleComplete(rec.id)}
              />
              <div className="chk-content">
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <span className="chk-title" style={{ textDecoration: rec.completed ? 'line-through' : 'none' }}>
                    {rec.title}
                  </span>
                  <span className={`priority-indicator ${rec.priority?.toLowerCase() || 'low'}`}>
                    {rec.priority}
                  </span>
                </div>
                <p className="chk-desc">{rec.description}</p>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem', padding: '2rem 0' }}>
          No recommendations available. Load logs to diagnostic center.
        </div>
      )}
    </div>
  );
}
