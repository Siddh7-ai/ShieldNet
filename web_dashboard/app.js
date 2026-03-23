/* ShieldNet Dashboard — App Logic */
let deviceChart = null;

/* ── Loader ── */
const LOAD_MSGS = [
  'Initializing modules...', 'Loading vulnerability DB...',
  'Starting AI advisor...', 'Preparing network scanner...', 'All systems ready!'
];
let loadIdx = 0;
const loadEl = document.getElementById('loader-status');
const loadInterval = setInterval(() => {
  loadIdx++;
  if (loadIdx < LOAD_MSGS.length) loadEl.textContent = LOAD_MSGS[loadIdx];
  else clearInterval(loadInterval);
}, 420);

window.addEventListener('load', () => {
  setTimeout(() => {
    document.getElementById('loader').classList.add('hidden');
    doScan(false);
  }, 2500);
});

/* ── Gauge (SVG-based) ── */
function drawGauge(score, color) {
  const svg = document.getElementById('gauge-svg');
  const R = 90, cx = 110, cy = 115;
  const C = 2 * Math.PI * R;
  const startAngle = 135, endAngle = 405;
  const totalArc = endAngle - startAngle;
  const arcLen = (totalArc / 360) * C;
  const dashLen = (score / 100) * arcLen;

  // Track
  const track = svg.querySelector('.gauge-track');
  track.setAttribute('cx', cx); track.setAttribute('cy', cy); track.setAttribute('r', R);
  track.setAttribute('stroke-dasharray', `${arcLen} ${C}`);
  track.setAttribute('stroke-dashoffset', -(C - arcLen) / 2 - (startAngle / 360) * C + C * 0.25);

  // Progress arc
  const arc = svg.querySelector('.gauge-arc');
  arc.setAttribute('cx', cx); arc.setAttribute('cy', cy); arc.setAttribute('r', R);
  arc.setAttribute('stroke', color);
  arc.setAttribute('stroke-dasharray', `${dashLen} ${C}`);
  arc.setAttribute('stroke-dashoffset', -(C - arcLen) / 2 - (startAngle / 360) * C + C * 0.25);

  // Glow
  const glow = svg.querySelector('.gauge-glow');
  if (glow) {
    glow.setAttribute('cx', cx); glow.setAttribute('cy', cy); glow.setAttribute('r', R);
    glow.setAttribute('stroke', color);
    glow.setAttribute('stroke-dasharray', `${dashLen} ${C}`);
    glow.setAttribute('stroke-dashoffset', -(C - arcLen) / 2 - (startAngle / 360) * C + C * 0.25);
  }

  // Ticks
  const ticksG = svg.querySelector('.gauge-ticks');
  if (ticksG) {
    ticksG.innerHTML = '';
    for (let i = 0; i <= 20; i++) {
      const angle = (startAngle + (i / 20) * totalArc) * Math.PI / 180;
      const isMajor = i % 5 === 0;
      const r1 = R + 4, r2 = R + (isMajor ? 14 : 8);
      const x1 = cx + Math.cos(angle) * r1, y1 = cy + Math.sin(angle) * r1;
      const x2 = cx + Math.cos(angle) * r2, y2 = cy + Math.sin(angle) * r2;
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', x1); line.setAttribute('y1', y1);
      line.setAttribute('x2', x2); line.setAttribute('y2', y2);
      line.setAttribute('stroke', i <= (score / 100 * 20) ? color : 'rgba(255,255,255,0.06)');
      line.setAttribute('stroke-width', isMajor ? 2 : 1);
      line.setAttribute('stroke-linecap', 'round');
      ticksG.appendChild(line);
    }
  }
}

function scoreColor(s) {
  if (s >= 85) return '#22c55e'; if (s >= 70) return '#06b6d4';
  if (s >= 55) return '#f59e0b'; if (s >= 35) return '#f97316'; return '#ef4444';
}

/* ── Scan ── */
async function doScan(force = false) {
  const btn = document.getElementById('btn-scan');
  btn.disabled = true; btn.textContent = '⏳ SCANNING...';
  document.getElementById('nav-status-text').textContent = 'SCANNING...';
  try {
    const res = await fetch('/api/scan' + (force ? '?force=true' : ''));
    const json = await res.json();
    if (json.success) { renderAll(json.data); toast('✓ Scan complete!'); }
    else toast('⚠ Error: ' + json.error);
  } catch (e) { toast('⚠ Cannot connect — is Flask running?'); }
  finally {
    btn.disabled = false; btn.textContent = '⚡ SCAN NETWORK';
    document.getElementById('nav-status-text').textContent = 'SYSTEM ONLINE';
  }
}

function downloadPDF() {
  toast('⬇ Generating PDF...'); window.location.href = '/api/report/pdf';
}

/* ── Render All ── */
function renderAll(data) {
  const { networks, devices, vulnerabilities, score, recommendations } = data;
  const sv = score.score, col = scoreColor(sv);

  // Metrics
  animateCount('metric-score', sv, col);
  document.getElementById('metric-score-detail').textContent = `Grade ${score.grade} — ${score.label}`;
  animateCount('metric-networks', networks.length, 'var(--accent-cyan)');
  animateCount('metric-devices', devices.length, 'var(--accent-violet)');
  const sus = devices.filter(d => d.is_suspicious);
  document.getElementById('metric-devices-detail').textContent =
    sus.length > 0 ? `⚠️ ${sus.length} unknown` : '✅ All recognized';
  animateCount('metric-vulns', vulnerabilities.length, 'var(--accent-pink)');
  const cr = vulnerabilities.filter(v => v.severity === 'critical');
  document.getElementById('metric-vulns-detail').textContent =
    cr.length > 0 ? `🔴 ${cr.length} critical` : '✅ No critical issues';

  // Gauge
  drawGauge(sv, col);
  setEl('gauge-number', sv, col);
  setEl('gauge-grade-text', 'Grade ' + score.grade, col);
  document.getElementById('gauge-label-text').textContent = score.label.toUpperCase();
  document.getElementById('score-badge').textContent = score.label.toUpperCase();

  // Render sections
  renderScoreBreakdown(score);
  renderNetworks(networks);
  renderDevices(devices);
  renderDeviceChart(devices);
  renderVulns(vulnerabilities);
  renderAI(recommendations);

  // Badges
  document.getElementById('networks-badge').textContent = networks.length;
  document.getElementById('devices-badge').textContent = `${devices.length} DEVICES`;
  document.getElementById('vulns-badge').textContent = `${vulnerabilities.length} FOUND`;
  document.getElementById('ai-badge-count').textContent = `${recommendations.total_recommendations} TIPS`;
}

function setEl(id, val, color) {
  const el = document.getElementById(id);
  el.textContent = val; if (color) el.style.color = color;
}

function animateCount(id, target, color) {
  const el = document.getElementById(id);
  el.style.color = color;
  let cur = 0; const step = Math.ceil(target / 28);
  const t = setInterval(() => {
    cur = Math.min(cur + step, target);
    el.textContent = cur; if (cur >= target) clearInterval(t);
  }, 38);
}

/* ── Score Breakdown ── */
function renderScoreBreakdown(score) {
  const items = [
    ...score.breakdown.map(b => ({ l: b.detail, v: parseInt(b.points), max: 100, pos: b.positive })),
    ...score.bonuses.map(b => ({ l: b.reason, v: b.points, max: 20, pos: true })),
    ...score.penalties.map(p => ({ l: p.reason, v: Math.abs(p.points), max: 30, pos: false }))
  ].slice(0, 7);
  document.getElementById('breakdown-list').innerHTML = items.map(i => `
    <div class="breakdown-item">
      <div class="breakdown-label">${esc(i.l)}</div>
      <div class="breakdown-track"><div class="breakdown-fill" style="width:${Math.min(100, (i.v / i.max) * 100)}%;background:${i.pos ? 'linear-gradient(90deg,#3b82f6,#14b8a6)' : 'linear-gradient(90deg,#ef4444,#f97316)'};"></div></div>
      <div class="breakdown-pts" style="color:${i.pos ? 'var(--accent-teal)' : 'var(--accent-red)'}">${i.pos ? '+' : '-'}${i.v}</div>
    </div>`).join('');
}

/* ── Networks ── */
function renderNetworks(nets) {
  const el = document.getElementById('networks-list');
  if (!nets.length) { el.innerHTML = '<div class="empty-state"><div class="empty-icon">📡</div><p>No networks found</p></div>'; return; }
  const encClass = { WPA3: 'enc-wpa3', WPA2: 'enc-wpa2', WPA: 'enc-wpa', WEP: 'enc-wep', OPEN: 'enc-open' };
  el.innerHTML = nets.map(n => `
    <div class="network-item ${n.is_current ? 'current' : ''}">
      <div class="network-icon-wrap">${n.is_current ? '★' : '📶'}</div>
      <div class="network-info">
        <div class="network-ssid ${n.is_current ? 'connected' : ''}">${esc(n.ssid)}${n.is_current ? ' ◄ YOURS' : ''}</div>
        <div class="network-meta">${n.bssid || 'N/A'} · Ch${n.channel || '?'} · ${n.signal || 0}%${n.wps ? ' · ⚠️ WPS' : ''}</div>
      </div>
      <span class="enc-badge ${encClass[n.encryption] || 'enc-wpa2'}">${n.encryption}</span>
    </div>`).join('');
}

/* ── Devices ── */
function renderDevices(devs) {
  const el = document.getElementById('devices-list');
  if (!devs.length) { el.innerHTML = '<div class="empty-state"><div class="empty-icon">🔌</div><p>No devices found</p></div>'; return; }
  el.innerHTML = '<div class="device-grid">' + devs.map(d => `
    <div class="device-card ${d.is_suspicious ? 'suspicious' : ''}">
      <div class="device-icon">${deviceEmoji(d.device_type)}</div>
      <div style="min-width:0;flex:1">
        <div class="device-name">${esc(d.manufacturer || 'Unknown')}</div>
        <div class="device-ip">${d.ip}</div>
        <div class="device-mac">${d.mac || 'N/A'}</div>
        <div class="device-tag ${d.is_router ? 'tag-router' : d.is_suspicious ? 'tag-suspicious' : 'tag-ok'}">${d.is_router ? '📡 Router' : d.is_suspicious ? '⚠️ Unknown' : '✅ Known Device'}</div>
      </div>
    </div>`).join('') + '</div>';
}

function deviceEmoji(t) {
  if (!t) return '📱'; const s = t.toLowerCase();
  if (s.includes('galaxy') || s.includes('iphone')) return '📱';
  if (s.includes('macbook') || s.includes('laptop') || s.includes('apple')) return '💻';
  if (s.includes('router') || s.includes('switch')) return '📡';
  if (s.includes('iot') || s.includes('bulb')) return '💡';
  if (s.includes('gaming')) return '🎮';
  if (s.includes('raspberry')) return '🔧';
  if (s.includes('unknown')) return '❓';
  return '📱';
}

/* ── Device Chart ── */
function renderDeviceChart(devs) {
  const ctx = document.getElementById('device-chart').getContext('2d');
  if (deviceChart) deviceChart.destroy();
  const map = {};
  devs.forEach(d => {
    const k = d.is_suspicious ? 'Unknown ⚠️' : (d.is_router ? 'Router' : d.manufacturer || 'Other');
    map[k] = (map[k] || 0) + 1;
  });
  const labels = Object.keys(map), data = Object.values(map);
  const palette = ['#3b82f6', '#8b5cf6', '#22c55e', '#f59e0b', '#ef4444', '#14b8a6', '#f97316'];
  deviceChart = new Chart(ctx, {
    type: 'doughnut',
    data: { labels, datasets: [{ data,
      backgroundColor: palette.slice(0, labels.length).map(c => c + '18'),
      borderColor: palette.slice(0, labels.length), borderWidth: 2,
      hoverBackgroundColor: palette.slice(0, labels.length).map(c => c + '30')
    }] },
    options: {
      responsive: true, cutout: '68%',
      plugins: {
        legend: { position: 'bottom', labels: { color: '#64748b', font: { family: "'JetBrains Mono'", size: 10 }, boxWidth: 10, padding: 8 } },
        tooltip: { backgroundColor: '#111827', borderColor: 'rgba(59,130,246,0.2)', borderWidth: 1,
          titleColor: '#3b82f6', bodyColor: '#64748b',
          titleFont: { family: "'JetBrains Mono'", size: 11 },
          bodyFont: { family: "'JetBrains Mono'", size: 10 } }
      }
    }
  });
}

/* ── Vulnerabilities ── */
function renderVulns(vulns) {
  const el = document.getElementById('vulns-list');
  if (!vulns.length) {
    el.innerHTML = `<div style="text-align:center;padding:32px"><div style="font-size:48px;margin-bottom:10px">✅</div><div style="font-family:var(--font-mono);font-size:12px;color:var(--accent-green);letter-spacing:2px">NO VULNERABILITIES DETECTED</div><div style="font-family:var(--font-mono);font-size:10px;color:var(--text-muted);margin-top:6px">Network appears secure</div></div>`;
    return;
  }
  const classMap = { critical: ['vuln-critical', 'sev-critical'], high: ['vuln-high', 'sev-high'], medium: ['vuln-medium', 'sev-medium'], low: ['vuln-low', 'sev-low'] };
  el.innerHTML = vulns.map((v, i) => {
    const [vc, sc] = classMap[v.severity] || ['vuln-medium', 'sev-medium'];
    return `<div class="vuln-item ${vc}" id="vuln-${i}">
      <div class="vuln-header" onclick="toggleVuln(${i})">
        <span class="severity-badge ${sc}">${v.severity.toUpperCase()}</span>
        <span class="vuln-title">${esc(v.title)}</span>
        <span class="vuln-arrow">▼</span>
      </div>
      <div class="vuln-body">
        <div class="vuln-section"><div class="vuln-section-label">What does this mean?</div><div class="vuln-text">${esc(v.description)}</div></div>
        <div class="vuln-section"><div class="vuln-section-label">What could happen?</div><div class="vuln-text">${esc(v.impact)}</div></div>
        <div class="vuln-section"><div class="vuln-section-label">How to fix it</div><div class="vuln-fix">${esc(v.fix)}</div></div>
      </div>
    </div>`;
  }).join('');
}

function toggleVuln(i) { document.getElementById('vuln-' + i).classList.toggle('open'); }

/* ── AI Advisor ── */
function renderAI(recs) {
  const el = document.getElementById('ai-list');
  const all = [
    ...recs.immediate_actions.map(r => ({ ...r, cls: 'rec-immediate' })),
    ...recs.soon_actions.map(r => ({ ...r, cls: 'rec-soon' })),
    ...recs.optional_tips.map(r => ({ ...r, cls: 'rec-optional' }))
  ];
  let html = `<div class="ai-summary"><div class="ai-badge">🤖 AI ANALYSIS</div>${esc(recs.summary)}</div>`;
  html += all.map((r, i) => `
    <div class="rec-card ${r.cls}" id="rec-${i}">
      <div class="rec-header" onclick="toggleRec(${i})">
        <span class="rec-icon">${r.icon || '💡'}</span>
        <div><div class="rec-title">${esc(r.title)}</div><div class="rec-meta">${r.difficulty || ''} · ${r.time_estimate || ''}</div></div>
      </div>
      <div class="rec-body">
        <div class="rec-why">${esc(r.why_it_matters || '')}</div>
        <ol class="rec-steps">${(r.steps || []).map(s => `<li>${esc(s)}</li>`).join('')}</ol>
      </div>
    </div>`).join('');
  el.innerHTML = html;
}

function toggleRec(i) { document.getElementById('rec-' + i).classList.toggle('open'); }

/* ── Utils ── */
function esc(s) {
  if (!s) return '';
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 3200);
}

// Initial gauge
drawGauge(0, '#f59e0b');
