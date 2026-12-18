function openTab(tabId, btn) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  document.getElementById(tabId).classList.add('active');
  btn.classList.add('active');
}

function analyzePassword() {
  const pw = document.getElementById('pwInput').value;
  const bar = document.getElementById('pwBar');
  const res = document.getElementById('pwResult');

  if (!pw) {
    bar.style.width = '0%';
    res.textContent = 'Start typing to see analysis...';
    return;
  }

  let charset = 0;
  if (/[a-z]/.test(pw)) charset += 26;
  if (/[A-Z]/.test(pw)) charset += 26;
  if (/[0-9]/.test(pw)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) charset += 32;

  const entropy = Math.round(pw.length * Math.log2(charset || 1));
  let rating = 'Weak', color = '#ef4444', width = 25;
  if (entropy >= 80) { rating = 'Very Strong'; color = '#22c55e'; width = 100; }
  else if (entropy >= 60) { rating = 'Strong'; color = '#22c55e'; width = 75; }
  else if (entropy >= 40) { rating = 'Moderate'; color = '#eab308'; width = 50; }

  bar.style.width = width + '%';
  bar.style.background = color;
  res.textContent = `Length: ${pw.length} characters\nCharacter Pool Size: ${charset}\nEstimated Entropy: ~${entropy} bits\nStrength Rating: ${rating}`;
}

function loadSampleSSH() {
  document.getElementById('sshInput').value = [
    'Dec 18 09:12:01 ubuntu sshd[1021]: Failed password for invalid user admin from 198.51.100.14 port 44120 ssh2',
    'Dec 18 09:12:04 ubuntu sshd[1022]: Failed password for invalid user root from 198.51.100.14 port 44124 ssh2',
    'Dec 18 09:12:09 ubuntu sshd[1023]: Failed password for root from 203.0.113.45 port 51200 ssh2',
    'Dec 18 09:12:15 ubuntu sshd[1024]: Failed password for invalid user test from 198.51.100.14 port 44130 ssh2',
    'Dec 18 09:12:20 ubuntu sshd[1025]: Accepted password for student from 10.0.2.15 port 55210 ssh2'
  ].join('\n');
}

function analyzeSSH() {
  const lines = document.getElementById('sshInput').value.split('\n');
  const counts = {};
  let totalFailed = 0;

  lines.forEach(line => {
    if (line.includes('Failed password')) {
      totalFailed++;
      const match = line.match(/from (\d+\.\d+\.\d+\.\d+)/);
      if (match) counts[match[1]] = (counts[match[1]] || 0) + 1;
    }
  });

  if (totalFailed === 0) {
    document.getElementById('sshResult').textContent = 'No failed SSH password attempts detected.';
    return;
  }

  let output = `Total Failed Attempts Detected: ${totalFailed}\n\nBreakdown by Source IP:\n`;
  Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .forEach(([ip, count]) => {
      const flag = count >= 3 ? ' [ALERT: Possible Brute Force]' : '';
      output += `- ${ip}: ${count} failed attempt(s)${flag}\n`;
    });
  document.getElementById('sshResult').textContent = output;
}

function loadSampleEmail() {
  document.getElementById('emailInput').value = [
    'From: Security Team <alerts@paypa1-verify-example.com>',
    'Return-Path: <bounce@unknown-sender-example.net>',
    'Received: from mail.unknown-sender-example.net (203.0.113.99)',
    'Authentication-Results: spf=fail; dkim=none; dmarc=fail'
  ].join('\n');
}

function analyzeEmail() {
  const text = document.getElementById('emailInput').value;
  if (!text.trim()) {
    document.getElementById('emailResult').textContent = 'Please paste email headers first.';
    return;
  }

  const spf = /spf=pass/i.test(text) ? 'PASS' : (/spf=fail/i.test(text) ? 'FAIL (Suspicious)' : 'NOT FOUND');
  const dkim = /dkim=pass/i.test(text) ? 'PASS' : (/dkim=(fail|none)/i.test(text) ? 'FAIL / NONE (Suspicious)' : 'NOT FOUND');
  const dmarc = /dmarc=pass/i.test(text) ? 'PASS' : (/dmarc=fail/i.test(text) ? 'FAIL (Suspicious)' : 'NOT FOUND');
  const ips = text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || [];

  document.getElementById('emailResult').textContent =
    `SPF Check   : ${spf}\n` +
    `DKIM Check  : ${dkim}\n` +
    `DMARC Check : ${dmarc}\n` +
    `IPs Found   : ${ips.length ? [...new Set(ips)].join(', ') : 'None'}`;
}
