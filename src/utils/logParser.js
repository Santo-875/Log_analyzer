/**
 * Log Parser Utility for AI Log Analyzer
 * Extracts structure from standard server, SSH, web server (Apache/Nginx), and firewall logs.
 */

// Helper to parse dates from various log formats into standard JavaScript Date objects
export function parseTimestamp(timestampStr) {
  if (!timestampStr) return new Date();
  
  // Clean brackets if present
  let cleanStr = timestampStr.replace(/[\[\]]/g, '');
  
  // Format: 24/Jul/2026:14:02:30 +0530 (Apache/Nginx style)
  const apacheRegex = /^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/;
  const matchApache = cleanStr.match(apacheRegex);
  if (matchApache) {
    const months = {
      Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
      Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11
    };
    const [_, day, monthStr, year, hour, min, sec, timezone] = matchApache;
    return new Date(Date.UTC(
      parseInt(year),
      months[monthStr],
      parseInt(day),
      parseInt(hour),
      parseInt(min),
      parseInt(sec)
    ));
  }
  
  // Format: Jul 24 14:02:30 (Syslog style - missing year, assume current year)
  const syslogRegex = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/;
  const matchSyslog = cleanStr.match(syslogRegex);
  if (matchSyslog) {
    const months = {
      Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
      Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11
    };
    const [_, monthStr, day, hour, min, sec] = matchSyslog;
    const currentYear = new Date().getFullYear();
    return new Date(
      currentYear,
      months[monthStr],
      parseInt(day),
      parseInt(hour),
      parseInt(min),
      parseInt(sec)
    );
  }

  // Fallback direct parsing
  const parsed = new Date(cleanStr);
  return isNaN(parsed.getTime()) ? new Date() : parsed;
}

export function parseLogs(rawLogs) {
  if (!rawLogs || typeof rawLogs !== 'string') return [];
  
  const lines = rawLogs.split(/\r?\n/).filter(line => line.trim().length > 0);
  const parsedEntries = [];
  
  lines.forEach((line, index) => {
    let parsed = null;
    
    // 1. Check for Apache/Nginx Web Server logs (Common Log Format or Combined Log Format)
    // Example: 192.168.1.1 - - [24/Jul/2026:14:02:30 +0530] "GET /index.html HTTP/1.1" 200 2326 "http://referrer.com" "User-Agent"
    const webLogRegex = /^([\d\.:a-fA-F]+)\s+[-\w]+\s+[-\w]+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+([^"]+)"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;
    const matchWeb = line.match(webLogRegex);
    
    if (matchWeb) {
      const [_, ip, timestamp, method, url, protocol, status, size, referrer, userAgent] = matchWeb;
      parsed = {
        id: `web-${index}`,
        raw: line,
        type: 'web',
        ip: ip,
        timestampStr: timestamp,
        timestamp: parseTimestamp(timestamp),
        method: method,
        url: url,
        status: parseInt(status),
        size: size === '-' ? 0 : parseInt(size),
        referrer: referrer || '',
        userAgent: userAgent || '',
        username: '-', // Web access is usually anonymous
        details: `${method} ${url} - Status ${status}`,
        category: parseInt(status) >= 400 ? 'error' : 'success'
      };
    }
    
    // 2. Check for SSH Logs (Secure Syslog style)
    // Example: Jul 24 14:02:30 server sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 54321 ssh2
    // Example: Jul 24 14:02:35 server sshd[1234]: Accepted publickey for root from 192.168.1.100 port 54322 ssh2
    if (!parsed && line.includes('sshd')) {
      const sshdRegex = /^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([\w\.-]+)\s+sshd\[(\d+)\]:\s+(.*)$/;
      const matchSsh = line.match(sshdRegex);
      
      if (matchSsh) {
        const [_, timestamp, hostname, pid, message] = matchSsh;
        
        let ip = '-';
        let username = '-';
        let isSuccess = false;
        let isFailed = false;
        
        // Extract IP and User from different SSH states
        if (message.includes('Failed password') || message.includes('failed password')) {
          isFailed = true;
          const ipMatch = message.match(/from\s+([\d\.:a-fA-F]+)/);
          const userMatch = message.match(/for\s+(?:invalid\s+user\s+)?(\S+)/);
          if (ipMatch) ip = ipMatch[1];
          if (userMatch) username = userMatch[1];
        } else if (message.includes('Accepted') || message.includes('accepted')) {
          isSuccess = true;
          const ipMatch = message.match(/from\s+([\d\.:a-fA-F]+)/);
          const userMatch = message.match(/for\s+(\S+)/);
          if (ipMatch) ip = ipMatch[1];
          if (userMatch) username = userMatch[1];
        } else if (message.includes('Invalid user') || message.includes('invalid user')) {
          isFailed = true;
          const userMatch = message.match(/user\s+(\S+)/);
          const ipMatch = message.match(/from\s+([\d\.:a-fA-F]+)/);
          if (userMatch) username = userMatch[1];
          if (ipMatch) ip = ipMatch[1];
        }
        
        parsed = {
          id: `ssh-${index}`,
          raw: line,
          type: 'ssh',
          ip: ip,
          username: username,
          timestampStr: timestamp,
          timestamp: parseTimestamp(timestamp),
          hostname: hostname,
          pid: pid,
          message: message,
          category: isFailed ? 'error' : (isSuccess ? 'success' : 'info'),
          details: message
        };
      }
    }

    // 3. Check for Firewall / Router logs (KV formatting)
    // Example: Jul 24 14:02:30 firewall src=192.168.1.100 dst=10.0.0.5 action=BLOCK proto=TCP sport=4523 dport=22 msg="Port scan detected"
    if (!parsed && (line.includes('src=') || line.includes('action=') || line.includes('proto='))) {
      const kvRegex = /([a-zA-Z0-9_\-]+)=("([^"]*)"|([^\s]+))/g;
      const kvPairs = {};
      let match;
      while ((match = kvRegex.exec(line)) !== null) {
        kvPairs[match[1]] = match[3] || match[4];
      }
      
      // Try to extract timestamp at the beginning
      const timestampMatch = line.match(/^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)/);
      const timestampStr = timestampMatch ? (timestampMatch[1] || timestampMatch[2]) : '';
      
      if (kvPairs.src || kvPairs.action) {
        const isBlock = kvPairs.action === 'BLOCK' || kvPairs.action === 'DENY' || kvPairs.action === 'DROP';
        parsed = {
          id: `fw-${index}`,
          raw: line,
          type: 'firewall',
          ip: kvPairs.src || '-',
          destIp: kvPairs.dst || '-',
          action: kvPairs.action || '-',
          protocol: kvPairs.proto || '-',
          sourcePort: kvPairs.sport || '-',
          destPort: kvPairs.dport || '-',
          timestampStr: timestampStr,
          timestamp: parseTimestamp(timestampStr),
          category: isBlock ? 'error' : 'info',
          username: '-',
          details: `Firewall: ${kvPairs.action || 'TRAFFIC'} ${kvPairs.proto || ''} ${kvPairs.src || ''}:${kvPairs.sport || ''} -> ${kvPairs.dst || ''}:${kvPairs.dport || ''}`
        };
      }
    }
    
    // 4. Generic Fallback Parser (For Syslog, Application logs, unknown formats)
    if (!parsed) {
      // Look for IP addresses
      const ipMatch = line.match(/(\b25[0-5]|\b2[0-4][0-9]|\b[01]?[0-9][0-9]?)\.(\b25[0-5]|\b2[0-4][0-9]|\b[01]?[0-9][0-9]?)\.(\b25[0-5]|\b2[0-4][0-9]|\b[01]?[0-9][0-9]?)\.(\b25[0-5]|\b2[0-4][0-9]|\b[01]?[0-9][0-9]?)/);
      const ip = ipMatch ? ipMatch[0] : '-';
      
      // Look for timestamps
      const timestampMatch = line.match(/^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)|^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/);
      const timestampStr = timestampMatch ? (timestampMatch[1] || timestampMatch[2]) : '';
      
      // Determine category based on keywords
      let category = 'info';
      if (line.toLowerCase().includes('error') || line.toLowerCase().includes('failed') || line.toLowerCase().includes('fatal') || line.toLowerCase().includes('critical')) {
        category = 'error';
      } else if (line.toLowerCase().includes('success') || line.toLowerCase().includes('accepted') || line.toLowerCase().includes('login')) {
        category = 'success';
      }
      
      parsed = {
        id: `generic-${index}`,
        raw: line,
        type: 'generic',
        ip: ip,
        timestampStr: timestampStr,
        timestamp: parseTimestamp(timestampStr),
        category: category,
        username: '-',
        details: line.length > 80 ? line.substring(0, 80) + '...' : line
      };
    }
    
    parsedEntries.push(parsed);
  });
  
  // Sort parsed entries chronologically
  return parsedEntries.sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());
}
