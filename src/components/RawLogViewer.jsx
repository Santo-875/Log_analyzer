import React, { useState, useMemo } from 'react';
import { Eye, Search, Filter, Shield } from 'lucide-react';

export default function RawLogViewer({ parsedEntries }) {
  const [searchTerm, setSearchTerm] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);

  const filteredEntries = useMemo(() => {
    return parsedEntries.filter((entry) => {
      const matchesSearch = 
        entry.raw.toLowerCase().includes(searchTerm.toLowerCase()) ||
        (entry.ip && entry.ip.includes(searchTerm)) ||
        (entry.username && entry.username.toLowerCase().includes(searchTerm.toLowerCase()));
      
      const matchesCategory = 
        categoryFilter === 'all' || 
        entry.category === categoryFilter;

      return matchesSearch && matchesCategory;
    });
  }, [parsedEntries, searchTerm, categoryFilter]);

  // Reset page when filter or search changes
  React.useEffect(() => {
    setCurrentPage(1);
  }, [searchTerm, categoryFilter, pageSize]);

  // Pagination bounds
  const totalEntries = filteredEntries.length;
  const totalPages = Math.max(1, Math.ceil(totalEntries / pageSize));
  const startIndex = (currentPage - 1) * pageSize;
  const paginatedEntries = filteredEntries.slice(startIndex, startIndex + pageSize);

  const getRowClass = (entry) => {
    if (entry.category === 'error') {
      if (entry.raw.toLowerCase().includes('failed') || entry.raw.toLowerCase().includes('invalid')) {
        return 'log-entry-row threat';
      }
      return 'log-entry-row error';
    }
    return 'log-entry-row';
  };

  const getCategoryBadge = (category) => {
    switch (category) {
      case 'error':
        return <span className="badge critical" style={{ fontSize: '0.65rem', padding: '0.1rem 0.4rem' }}>Error</span>;
      case 'success':
        return <span className="badge low" style={{ fontSize: '0.65rem', padding: '0.1rem 0.4rem' }}>Success</span>;
      default:
        return <span className="badge info" style={{ fontSize: '0.65rem', padding: '0.1rem 0.4rem' }}>Info</span>;
    }
  };

  return (
    <div className="card" style={{ gridColumn: '1 / -1' }}>
      <div className="card-title-container">
        <h2 className="card-title">
          <Eye size={18} /> Raw Parsed Logs Console
        </h2>
        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
          Showing {filteredEntries.length} of {parsedEntries.length} entries
        </span>
      </div>

      {/* Toolbar Filters */}
      <div className="toolbar-container">
        <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
          
          {/* Search */}
          <div style={{ position: 'relative' }}>
            <input
              type="text"
              className="search-input"
              placeholder="Search logs, IPs, users..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{ paddingLeft: '2rem' }}
            />
            <Search size={14} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          </div>

          {/* Type Filter */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <Filter size={14} style={{ color: 'var(--text-muted)' }} />
            <select
              className="filter-select"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              <option value="all">All Logs</option>
              <option value="error">Errors & Warnings</option>
              <option value="success">Success Logs</option>
              <option value="info">Info Logs</option>
            </select>
          </div>

        </div>

        {/* Page Size Selector */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>Page Size:</span>
          <select
            className="filter-select"
            value={pageSize}
            onChange={(e) => setPageSize(parseInt(e.target.value))}
            style={{ padding: '0.3rem 0.5rem' }}
          >
            <option value={10}>10</option>
            <option value={15}>15</option>
            <option value={30}>30</option>
            <option value={50}>50</option>
          </select>
        </div>
      </div>

      {/* Log Entries Table */}
      {parsedEntries.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '3rem 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
          No logs loaded. Pastes or upload a log file above to populate the parsed console.
        </div>
      ) : filteredEntries.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '3rem 0', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
          No logs match the active query filters.
        </div>
      ) : (
        <div className="log-table-container">
          <table className="log-table">
            <thead>
              <tr>
                <th style={{ width: '80px' }}>Type</th>
                <th style={{ width: '120px' }}>Timestamp</th>
                <th style={{ width: '130px' }}>Source IP</th>
                <th style={{ width: '100px' }}>User</th>
                <th>Log Message Details</th>
                <th style={{ width: '80px' }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {paginatedEntries.map((entry) => (
                <tr key={entry.id} className={getRowClass(entry)}>
                  <td style={{ textTransform: 'uppercase', fontSize: '0.72rem', fontWeight: 700 }}>
                    {entry.type}
                  </td>
                  <td style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    {entry.timestampStr || entry.timestamp.toLocaleString()}
                  </td>
                  <td style={{ fontWeight: 600 }}>
                    {entry.ip}
                  </td>
                  <td>
                    {entry.username}
                  </td>
                  <td style={{ overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: '400px' }} title={entry.raw}>
                    {entry.details}
                  </td>
                  <td>
                    {getCategoryBadge(entry.category)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {/* Pagination Footer */}
          <div className="pagination-container">
            <div className="pagination-text">
              Showing entries {startIndex + 1} to {Math.min(totalEntries, startIndex + pageSize)} of {totalEntries}
            </div>

            <div className="pagination-btns">
              <button
                type="button"
                className="btn-page"
                onClick={() => setCurrentPage(1)}
                disabled={currentPage === 1}
              >
                First
              </button>
              <button
                type="button"
                className="btn-page"
                onClick={() => setCurrentPage(currentPage - 1)}
                disabled={currentPage === 1}
              >
                Prev
              </button>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-title)', padding: '0.3rem 0.5rem', display: 'flex', alignItems: 'center' }}>
                Page {currentPage} of {totalPages}
              </span>
              <button
                type="button"
                className="btn-page"
                onClick={() => setCurrentPage(currentPage + 1)}
                disabled={currentPage === totalPages}
              >
                Next
              </button>
              <button
                type="button"
                className="btn-page"
                onClick={() => setCurrentPage(totalPages)}
                disabled={currentPage === totalPages}
              >
                Last
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
