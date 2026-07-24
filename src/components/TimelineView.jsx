import React from 'react';
import { CalendarRange, Sparkles } from 'lucide-react';

export default function TimelineView({ timeline }) {
  const formatTime = (dateObj) => {
    if (!dateObj || !(dateObj instanceof Date)) return '';
    return dateObj.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  };

  const formatDate = (dateObj) => {
    if (!dateObj || !(dateObj instanceof Date)) return '';
    return dateObj.toLocaleDateString([], { month: 'short', day: '2-digit', year: 'numeric' });
  };

  return (
    <div className="card">
      <div className="card-title-container">
        <h2 className="card-title">
          <CalendarRange size={18} /> Incident Timeline Reconstruction
        </h2>
      </div>

      {timeline && timeline.length > 0 ? (
        <div className="timeline-wrapper">
          {timeline.map((event) => (
            <div key={event.id} className="timeline-node">
              {/* Timeline Marker Circle */}
              <div className={`timeline-dot ${event.severity?.toLowerCase() || 'info'}`} />
              
              {/* Event Content Box */}
              <div className="timeline-content">
                <div className="timeline-header-info">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <span style={{ fontSize: '0.9rem', fontWeight: 700, color: 'var(--text-title)' }}>
                      {event.title}
                    </span>
                    <span className={`badge ${event.severity?.toLowerCase() || 'info'}`} style={{ fontSize: '0.65rem', padding: '0.1rem 0.4rem' }}>
                      {event.severity}
                    </span>
                  </div>
                  
                  <div className="timeline-time">
                    {formatDate(event.timestamp)} {formatTime(event.timestamp)}
                  </div>
                </div>

                <p className="timeline-desc">{event.description}</p>
                
                {event.mitigation && (
                  <div style={{
                    fontSize: '0.78rem',
                    color: 'var(--accent-cyan)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.25rem',
                    backgroundColor: 'rgba(6, 182, 212, 0.04)',
                    padding: '0.4rem 0.6rem',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid rgba(6, 182, 212, 0.1)',
                    marginTop: '0.5rem'
                  }}>
                    <Sparkles size={12} />
                    <span><strong>Mitigation Action:</strong> {event.mitigation}</span>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div style={{
          textAlign: 'center',
          color: 'var(--text-muted)',
          fontSize: '0.85rem',
          padding: '2rem 0'
        }}>
          No timeline events generated. Complete log diagnostic runs first.
        </div>
      )}
    </div>
  );
}
