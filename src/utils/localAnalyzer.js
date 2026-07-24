/**
 * Local Threat Heuristics Engine (Offline Mode)
 * Analyzes parsed logs using regex signatures and behavioral heuristics to detect cyber attacks.
 * Produces structured reports identical in schema to the Gemini AI Analysis reports.
 */

export function analyzeLogsLocally(parsedEntries) {
  if (!parsedEntries || parsedEntries.length === 0) {
    return createEmptyReport();
  }

  const stats = calculateStats(parsedEntries);
  const detectedThreats = [];
  const timelineEvents = [];
  const iocs = {
    ips: new Set(),
    urls: new Set(),
    domains: new Set(),
    usernames: new Set()
  };

  // Heuristic Trackers
  const ipFailedLogins = {}; // IP -> count
  const ipTargetedUsers = {}; // IP -> Set(usernames)
  const ipPortConnections = {}; // IP -> Set(ports)
  const ipRequestCounts = {}; // IP -> count for DDoS detection
  
  // Scans through parsed logs to build entity heuristics
  parsedEntries.forEach(entry => {
    const { ip, username, url, type, category, raw, details, timestamp } = entry;

    // Collect baseline IOCs
    if (ip && ip !== '-') {
      iocs.ips.add(ip);
      ipRequestCounts[ip] = (ipRequestCounts[ip] || 0) + 1;
    }
    if (username && username !== '-') iocs.usernames.add(username);
    if (url && url !== '-') {
      iocs.urls.add(url);
      try {
        const domain = url.startsWith('http') ? new URL(url).hostname : url.split('/')[0];
        if (domain && !domain.startsWith('/') && domain.includes('.')) {
          iocs.domains.add(domain);
        }
      } catch (e) {
        // Silently catch malformed URLs
      }
    }

    // 1. SSH Heuristics (Brute Force & Credential Stuffing)
    if (type === 'ssh') {
      if (category === 'error' && (raw.includes('Failed password') || raw.includes('Invalid user') || raw.includes('Authentication failure'))) {
        ipFailedLogins[ip] = (ipFailedLogins[ip] || 0) + 1;
        if (!ipTargetedUsers[ip]) ipTargetedUsers[ip] = new Set();
        if (username && username !== '-') ipTargetedUsers[ip].add(username);
      }
    }

    // 2. Firewall Heuristics (Port Scanning)
    if (type === 'firewall') {
      if (entry.destPort && entry.destPort !== '-') {
        if (!ipPortConnections[ip]) ipPortConnections[ip] = new Set();
        ipPortConnections[ip].add(entry.destPort);
      }
    }
  });

  // Threshold evaluations & Threat triggers
  // A. SSH Brute Force
  Object.keys(ipFailedLogins).forEach(ip => {
    const failedCount = ipFailedLogins[ip];
    const uniqueUsers = ipTargetedUsers[ip]?.size || 0;
    
    if (failedCount >= 5) {
      const isCredentialStuffing = uniqueUsers >= 3;
      const attackType = isCredentialStuffing ? 'Credential Stuffing Attack' : 'SSH Brute Force Attack';
      const severity = failedCount >= 15 ? 'CRITICAL' : 'HIGH';
      const confidence = Math.min(80 + failedCount, 98);
      
      detectedThreats.push({
        type: attackType,
        severity: severity,
        confidence: confidence,
        sourceIp: ip,
        description: `Source IP ${ip} generated ${failedCount} failed login attempts targeting ${uniqueUsers} unique user account(s) (${Array.from(ipTargetedUsers[ip] || []).join(', ')}).`,
        evidence: `Failed SSH attempts count: ${failedCount}`
      });

      // Find logs matching this incident for timeline
      parsedEntries.filter(e => e.ip === ip && e.category === 'error').slice(0, 3).forEach(e => {
        timelineEvents.push({
          timestamp: e.timestamp,
          severity: severity,
          title: `${attackType} Attempt`,
          description: `Failed login attempt from IP ${ip} to user '${e.username}'`,
          mitigation: 'Block IP in firewall rules'
        });
      });
    }
  });

  // B. Port Scanning
  Object.keys(ipPortConnections).forEach(ip => {
    const ports = ipPortConnections[ip];
    if (ports.size >= 5) {
      const severity = ports.size >= 15 ? 'HIGH' : 'MEDIUM';
      const confidence = Math.min(75 + ports.size, 95);
      
      detectedThreats.push({
        type: 'Port Scanning / Reconnaissance',
        severity: severity,
        confidence: confidence,
        sourceIp: ip,
        description: `Source IP ${ip} targeted ${ports.size} different network ports in a short duration, indicating automated host discovery or port scanning.`,
        evidence: `Ports targeted: ${Array.from(ports).slice(0, 10).join(', ')}${ports.size > 10 ? '...' : ''}`
      });

      timelineEvents.push({
        timestamp: parsedEntries.find(e => e.ip === ip)?.timestamp || new Date(),
        severity: severity,
        title: 'Reconnaissance Detected',
        description: `Port scan initiated by IP ${ip} covering ${ports.size} ports.`,
        mitigation: 'Close unused ports and enable firewall rate limiting.'
      });
    }
  });

  // C. Web Server Payload Inspection (SQLi, XSS, Directory Traversal)
  parsedEntries.forEach(entry => {
    if (entry.type === 'web') {
      const decodedUrl = decodeURIComponent(entry.url || '').toLowerCase();
      
      // SQL Injection
      const sqliSignatures = [
        'union select', 'select ', 'insert into', 'delete from', 'update ', 'drop table',
        '\' or 1=1', '" or 1=1', 'or \'1\'=\'1\'', 'concat(', 'group_concat', 'sysdatabases', 'information_schema'
      ];
      const hasSqlSignature = sqliSignatures.some(sig => decodedUrl.includes(sig));
      
      if (hasSqlSignature) {
        detectedThreats.push({
          type: 'SQL Injection (SQLi) Attempt',
          severity: 'HIGH',
          confidence: 90,
          sourceIp: entry.ip,
          description: `Malicious SQL query parameters detected in URL path requested by IP ${entry.ip}.`,
          evidence: `Requested URI: ${entry.url}`,
          entry: entry
        });

        timelineEvents.push({
          timestamp: entry.timestamp,
          severity: 'HIGH',
          title: 'SQL Injection Attempt',
          description: `IP ${entry.ip} attempted SQL injection injection payload on ${entry.url.split('?')[0]}`,
          mitigation: 'Implement parameterized SQL queries and web application firewall (WAF) filters.'
        });
      }

      // Cross-Site Scripting (XSS)
      const xssSignatures = [
        '<script>', '</script>', 'javascript:', 'onerror=', 'onload=', 'alert(', 'prompt(', 'document.cookie', 'eval('
      ];
      const hasXssSignature = xssSignatures.some(sig => decodedUrl.includes(sig));
      
      if (hasXssSignature) {
        detectedThreats.push({
          type: 'Cross-Site Scripting (XSS) Attempt',
          severity: 'MEDIUM',
          confidence: 88,
          sourceIp: entry.ip,
          description: `Browser-executable code/script injection payload detected in URL query from IP ${entry.ip}.`,
          evidence: `Requested URI: ${entry.url}`,
          entry: entry
        });

        timelineEvents.push({
          timestamp: entry.timestamp,
          severity: 'MEDIUM',
          title: 'XSS Attempt Detected',
          description: `IP ${entry.ip} sent payload attempting to execute browser scripts via URL parameter.`,
          mitigation: 'Implement strict input encoding, sanitize output fields, and use Content Security Policies (CSP).'
        });
      }

      // Directory Traversal
      const traversalSignatures = [
        '../', '..\\', '..%2f', '..%5cc', '/etc/passwd', 'win.ini', 'boot.ini', '/bin/sh', '/bin/bash'
      ];
      const hasTraversalSignature = traversalSignatures.some(sig => decodedUrl.includes(sig));
      
      if (hasTraversalSignature) {
        detectedThreats.push({
          type: 'Directory Traversal / Local File Inclusion',
          severity: 'HIGH',
          confidence: 92,
          sourceIp: entry.ip,
          description: `Path traversal markers detected in requested path from IP ${entry.ip}, attempting to access file system resources outside web root.`,
          evidence: `Requested URI: ${entry.url}`,
          entry: entry
        });

        timelineEvents.push({
          timestamp: entry.timestamp,
          severity: 'HIGH',
          title: 'Directory Traversal Attempt',
          description: `IP ${entry.ip} requested traversal path: ${entry.url}`,
          mitigation: 'Validate file paths, disable absolute path mapping in files, run web service in containerized sandbox.'
        });
      }
    }
  });

  // D. DDoS Detection Heuristic
  Object.keys(ipRequestCounts).forEach(ip => {
    const count = ipRequestCounts[ip];
    if (count > 50 && parsedEntries.length > 0) {
      const percentage = Math.round((count / parsedEntries.length) * 100);
      if (percentage > 40) {
        detectedThreats.push({
          type: 'Denial of Service (DDoS) / Flooding',
          severity: 'HIGH',
          confidence: 85,
          sourceIp: ip,
          description: `IP ${ip} represents ${count} requests (${percentage}% of total logs). Indicates request flooding or automated scraper traffic.`,
          evidence: `Requests: ${count} entries`
        });

        timelineEvents.push({
          timestamp: parsedEntries.find(e => e.ip === ip)?.timestamp || new Date(),
          severity: 'HIGH',
          title: 'Traffic Spike / DoS Triggered',
          description: `IP ${ip} flooded application with ${count} requests.`,
          mitigation: 'Enable Cloudflare/WAF rate-limiting rules and null-route malicious IPs.'
        });
      }
    }
  });

  // E. Privilege Escalation & Command Execution Heuristics (generic keyword parsing)
  parsedEntries.forEach(entry => {
    const rawLower = entry.raw.toLowerCase();
    
    // Reverse Shell / Command executions
    if (rawLower.includes('/bin/bash') || rawLower.includes('/bin/sh') || rawLower.includes('nc -e') || rawLower.includes('python -c') || rawLower.includes('socket.socket')) {
      detectedThreats.push({
        type: 'Reverse Shell / Execution Attack',
        severity: 'CRITICAL',
        confidence: 95,
        sourceIp: entry.ip,
        description: `Command shell keywords detected in logs, indicating possible remote command execution or reverse shell trigger.`,
        evidence: `Log: ${entry.raw}`,
        entry: entry
      });

      timelineEvents.push({
        timestamp: entry.timestamp,
        severity: 'CRITICAL',
        title: 'Reverse Shell Active',
        description: `Shell command invocation signature matched: ${entry.details}`,
        mitigation: 'Terminate associated process immediately, audit system sockets, and rebuild server.'
      });
    }

    // Privilege Escalation
    if (rawLower.includes('sudo') && (rawLower.includes('root') || rawLower.includes('privilege escalation') || rawLower.includes('su -'))) {
      detectedThreats.push({
        type: 'Privilege Escalation Attempt',
        severity: 'HIGH',
        confidence: 85,
        sourceIp: entry.ip,
        description: `Sudo privilege escalation keywords or root login attempts detected in log sequence.`,
        evidence: `Log: ${entry.raw}`,
        entry: entry
      });

      timelineEvents.push({
        timestamp: entry.timestamp,
        severity: 'HIGH',
        title: 'Privilege Elevation Triggered',
        description: `Elevation check matched: ${entry.details}`,
        mitigation: 'Audit sudoers configuration files, inspect access logs, and enforce least-privilege principles.'
      });
    }
  });

  // Determine overall report severity & confidence
  let overallSeverity = 'LOW';
  let overallConfidence = 90; // Default confidence in heuristic checks
  
  if (detectedThreats.some(t => t.severity === 'CRITICAL')) {
    overallSeverity = 'CRITICAL';
  } else if (detectedThreats.some(t => t.severity === 'HIGH')) {
    overallSeverity = 'HIGH';
  } else if (detectedThreats.some(t => t.severity === 'MEDIUM')) {
    overallSeverity = 'MEDIUM';
  }

  // If no threats detected, provide general analysis
  if (detectedThreats.length === 0) {
    if (stats.errors > 0) {
      overallSeverity = 'MEDIUM';
      detectedThreats.push({
        type: 'System Errors Detected',
        severity: 'MEDIUM',
        confidence: 90,
        sourceIp: '-',
        description: `Heuristic parsing found ${stats.errors} server/system errors. No active cyber attacks matching database signatures were detected.`,
        evidence: `Errors count: ${stats.errors}`
      });
    }
  }

  // Compile Executive Summary
  const executiveSummary = compileSummary(stats, detectedThreats, overallSeverity);

  // Compile security recommendations
  const recommendations = compileRecommendations(detectedThreats, stats);

  // Deduplicate and finalize timeline
  const finalTimeline = timelineEvents
    .sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime())
    .map((e, idx) => ({ ...e, id: `timeline-${idx}` }));

  return {
    executiveSummary,
    severity: overallSeverity,
    confidence: overallConfidence,
    threats: detectedThreats,
    timeline: finalTimeline,
    iocs: {
      ips: Array.from(iocs.ips).filter(ip => ip !== '-'),
      urls: Array.from(iocs.urls).filter(url => url !== '-'),
      domains: Array.from(iocs.domains),
      usernames: Array.from(iocs.usernames).filter(u => u !== '-')
    },
    recommendations: recommendations
  };
}

function calculateStats(entries) {
  const stats = {
    total: entries.length,
    failedLogins: 0,
    successfulLogins: 0,
    uniqueIps: new Set(),
    warnings: 0,
    errors: 0,
    suspicious: 0
  };

  entries.forEach(entry => {
    if (entry.ip && entry.ip !== '-') stats.uniqueIps.add(entry.ip);
    
    // Failed logins
    if (entry.type === 'ssh' && entry.category === 'error' && (entry.raw.includes('Failed') || entry.raw.includes('Invalid'))) {
      stats.failedLogins++;
      stats.suspicious++;
    }
    
    // Successful logins
    if (entry.type === 'ssh' && entry.category === 'success' && entry.raw.includes('Accepted')) {
      stats.successfulLogins++;
    }

    // Web logs success vs error
    if (entry.type === 'web') {
      if (entry.status >= 500) {
        stats.errors++;
      } else if (entry.status >= 400) {
        stats.warnings++;
      }
    }

    // Generic categorization
    if (entry.category === 'error' && entry.type !== 'ssh') {
      stats.errors++;
    }
  });

  return {
    ...stats,
    uniqueIps: stats.uniqueIps.size
  };
}

function compileSummary(stats, threats, severity) {
  if (threats.length === 0) {
    return `Security analysis completed successfully. Parsed ${stats.total} total log entries originating from ${stats.uniqueIps} unique IP address(es). No signs of active compromise, brute force attempts, web exploits, or malicious activities were found. The system appears secure under normal operating parameters.`;
  }

  const threatNames = Array.from(new Set(threats.map(t => t.type)));
  const uniqueAttackingIps = Array.from(new Set(threats.map(t => t.sourceIp).filter(ip => ip !== '-')));

  return `CRITICAL SECURITY BULLETIN: The local SOC heuristics analyzer detected multiple security anomalies and active cyber attack indicators in the parsed logs. 

Anomalies were categorized with an overall ${severity} severity rating. Detected threat vectors include: ${threatNames.join(', ')}. Attacks are originating from source IP(s): ${uniqueAttackingIps.join(', ')}. 

We recommend immediate remediation actions to isolate targeted accounts, modify firewall rules to drop packets from attacking IPs, and secure application database queries to avoid service compromise.`;
}

function compileRecommendations(threats, stats) {
  const recs = [];
  let id = 1;

  if (threats.length === 0) {
    recs.push({
      id: id++,
      title: 'Maintain Log Monitoring',
      description: 'Continue normal monitoring intervals. Set up automated email reports for daily security summaries.',
      priority: 'LOW',
      completed: false
    });
    return recs;
  }

  // Collect attacking IPs
  const attackingIps = Array.from(new Set(threats.map(t => t.sourceIp).filter(ip => ip !== '-')));
  
  attackingIps.forEach(ip => {
    recs.push({
      id: id++,
      title: `Block IP ${ip} on Firewall`,
      description: `Add drop/reject firewall rules (iptables/UFW/AWS Security Groups) for malicious source IP ${ip} to block active traffic.`,
      priority: 'HIGH',
      completed: false
    });
  });

  // Check for SSH brute force
  if (threats.some(t => t.type.includes('SSH') || t.type.includes('Stuffing'))) {
    recs.push({
      id: id++,
      title: 'Enforce MFA / Key Authentication',
      description: 'Disable password-based SSH logins and enforce publickey-only authentication combined with Multi-Factor Authentication (MFA).',
      priority: 'HIGH',
      completed: false
    });
    recs.push({
      id: id++,
      title: 'Implement Fail2Ban / IP Rate-Limiting',
      description: 'Install and configure Fail2Ban to automatically ban IPs that demonstrate multiple failed authentication attempts within a short timeframe.',
      priority: 'MEDIUM',
      completed: false
    });
  }

  // Check for Web exploits (SQLi, XSS)
  if (threats.some(t => t.type.includes('SQL') || t.type.includes('XSS') || t.type.includes('Traversal'))) {
    recs.push({
      id: id++,
      title: 'Sanitize Inputs & Parameterize Queries',
      description: 'Audit server codebases to ensure all user parameters are fully validated, sanitized, and bound using prepared SQL statements.',
      priority: 'HIGH',
      completed: false
    });
    recs.push({
      id: id++,
      title: 'Deploy Web Application Firewall (WAF)',
      description: 'Deploy a WAF (e.g. Cloudflare, AWS WAF, ModSecurity) to automatically inspect incoming HTTP payloads and block SQLi/XSS signatures.',
      priority: 'MEDIUM',
      completed: false
    });
  }

  // Check for Reverse Shells
  if (threats.some(t => t.type.includes('Shell') || t.type.includes('Execution'))) {
    recs.push({
      id: id++,
      title: 'Isolate and Rebuild Impacted Server',
      description: 'Isolate the host machine immediately from the local network, audit all active TCP/UDP ports, terminate rogue shells, and restore from a verified clean backup.',
      priority: 'CRITICAL',
      completed: false
    });
  }

  return recs;
}

function createEmptyReport() {
  return {
    executiveSummary: 'No log entries available for analysis. Please upload or paste a security log file.',
    severity: 'LOW',
    confidence: 100,
    threats: [],
    timeline: [],
    iocs: { ips: [], urls: [], domains: [], usernames: [] },
    recommendations: []
  };
}
