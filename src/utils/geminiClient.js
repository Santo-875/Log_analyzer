/**
 * Gemini API Client Utility
 * Handles direct browser-to-API queries to the Gemini 2.5 Flash model.
 * Requests structured JSON security reports from log samples.
 */

export async function analyzeLogsWithGemini(apiKey, parsedEntries, rawLogs) {
  if (!apiKey) {
    throw new Error('Gemini API Key is missing. Configure it in the API settings.');
  }

  // Pre-process logs to avoid sending excessively large files to stay within rate-limits
  // We send stats plus a snippet of the logs (first 50, middle 20, last 30, and error logs)
  const stats = {
    total: parsedEntries.length,
    failedSSHCount: parsedEntries.filter(e => e.type === 'ssh' && e.category === 'error').length,
    webErrorCount: parsedEntries.filter(e => e.type === 'web' && e.status >= 400).length,
    uniqueIps: Array.from(new Set(parsedEntries.map(e => e.ip).filter(ip => ip !== '-'))).slice(0, 15),
    uniqueUsers: Array.from(new Set(parsedEntries.map(e => e.username).filter(u => u !== '-'))).slice(0, 15),
  };

  const sampleSize = 80;
  let logSample = '';
  if (parsedEntries.length <= sampleSize) {
    logSample = rawLogs;
  } else {
    // Take a mix of lines: starting entries, ending entries, and any entries that are marked as 'error'
    const startLines = parsedEntries.slice(0, 20).map(e => e.raw);
    const endLines = parsedEntries.slice(-20).map(e => e.raw);
    const errorLines = parsedEntries.filter(e => e.category === 'error').slice(0, 40).map(e => e.raw);
    logSample = [
      '--- START LOGS SNIPPET ---',
      ...startLines,
      '--- SUSPICIOUS / ERROR LOGS SNIPPET ---',
      ...errorLines,
      '--- END LOGS SNIPPET ---',
      ...endLines
    ].join('\n');
  }

  const systemInstruction = `You are an expert Senior Security Operations Center (SOC) Analyst and Threat Intelligence specialist. 
Your task is to analyze raw server/application/firewall/SSH logs, summarize incidents, detect attacks (e.g. Brute Force, SQL Injection, XSS, Port Scanning, Directory Traversal, Privilege Escalation, Malware, Reverse Shells, DDoS, Ransomware), and output a structured security incident report.

You MUST respond ONLY in valid JSON. Do not wrap it in markdown code blocks like \\\`json. Output raw JSON matching this schema:
{
  "executiveSummary": "A concise executive summary of the logs, stating if a compromise occurred, what attacks were detected, the origin, and impact.",
  "severity": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "confidence": 92, // integer percentage representing your confidence
  "threats": [
    {
      "type": "Name of the attack pattern",
      "severity": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
      "confidence": 95, // confidence in this threat detection
      "sourceIp": "IP address of attacker, or '-'",
      "description": "Details of what this IP did and how it constitutes this threat.",
      "evidence": "Raw log line matching the threat or statistic count"
    }
  ],
  "timeline": [
    {
      "timestamp": "Chronological ISO date or log timestamp",
      "severity": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
      "title": "Short title of event (e.g. Reconnaissance, Initial Access, Brute Force Spike)",
      "description": "Chronological narrative of what happened",
      "mitigation": "Immediate local fix for this step"
    }
  ],
  "iocs": {
    "ips": ["list of malicious or highly suspicious IPs"],
    "urls": ["list of targeted/compromised URLs or endpoints"],
    "domains": ["malicious domains or referrers if present"],
    "usernames": ["compromised or targeted usernames"]
  },
  "recommendations": [
    {
      "id": 1, // incremental integer
      "title": "Short action title",
      "description": "Detailed explanation of what firewall rule to add, what credential to reset, or code change to make.",
      "priority": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
      "completed": false
    }
  ]
}`;

  const prompt = `Here is the log data summary and log sample. Analyze them and provide the SOC Incident Report in the exact JSON schema requested.

LOG STATISTICS:
- Total raw logs parsed: ${stats.total} entries
- Failed logins counted: ${stats.failedSSHCount}
- Web errors (status >= 400): ${stats.webErrorCount}
- Distinct active IPs: ${stats.uniqueIps.join(', ')}
- Targeted usernames found: ${stats.uniqueUsers.join(', ')}

RAW LOG SAMPLE SUBSET:
\`\`\`
${logSample}
\`\`\`

Analyze the log pattern carefully for:
1. SSH Brute Force / Credential Stuffing (many fails, followed by a success, or targeting multiple usernames from one IP).
2. Web vulnerability scanning / exploitation (SQL injection keywords like UNION SELECT, XSS tags, path traversal ../, shell commands).
3. Network reconnaissance (multiple block hits, port probing).
4. Command injections or privilege escalations (sudo, root access, shell spawns).
5. DDoS request volumes.

Response:`;

  const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${apiKey}`;

  const requestBody = {
    contents: [
      {
        parts: [
          { text: prompt }
        ]
      }
    ],
    systemInstruction: {
      parts: [
        { text: systemInstruction }
      ]
    },
    generationConfig: {
      responseMimeType: "application/json",
      temperature: 0.1
    }
  };

  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(requestBody)
  });

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    const message = errorData?.error?.message || `HTTP ${response.status} Error`;
    throw new Error(`Gemini API Error: ${message}`);
  }

  const result = await response.json();
  
  try {
    const textResponse = result.candidates[0].content.parts[0].text;
    const parsedReport = JSON.parse(textResponse);
    
    // Normalize dates in the parsed report
    if (parsedReport.timeline && Array.isArray(parsedReport.timeline)) {
      parsedReport.timeline = parsedReport.timeline.map((item, idx) => {
        // Try parsing timestamp to Date, or fallback
        let dateObj = new Date(item.timestamp);
        if (isNaN(dateObj.getTime())) {
          dateObj = new Date();
        }
        return {
          ...item,
          id: `timeline-${idx}`,
          timestamp: dateObj
        };
      });
    }

    return parsedReport;
  } catch (err) {
    console.error('Failed to parse Gemini JSON output', err, result);
    throw new Error('Failed to parse AI response. The model output was not in correct JSON structure.');
  }
}
