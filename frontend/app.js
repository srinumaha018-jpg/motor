/**
 * Intelligent Industrial IoT Threat Detection & 4-Component Condition Monitor
 * Frontend Interactive Dashboard Controller
 * Hardware: Flame (GPIO 27) + SW-420 Vibration (GPIO 25) + ACS712 Current (GPIO 34) + Active Buzzer (GPIO 26)
 */

lucide.createIcons();

// ======================== GLOBAL APPLICATION STATE ========================
const state = {
  mode: 'simulation', // 'simulation' | 'live'
  activeScenario: 'normal',

  sensors: {
    flameDetected: false,
    flameStatus: 'Clear',
    vibrationDetected: false,
    vibrationPulses: 2,
    vibrationLevel: 5.0,
    current: 0.48,
    currentStatus: 'Normal',
    healthScore: 98,
    rulHours: 1450,
    severityZone: 'Zone A (Normal)',
    probFlame: 2.0,
    probVibration: 2.0,
    probOvercurrent: 1.5,
    actionRecommendation: 'All 4 hardware channels operating normally'
  },

  buzzer: {
    active: false,
    muted: false,
    mode: 'AUTO', // 'AUTO' | 'MANUAL_ON' | 'MUTED' | 'TEST'
    reason: 'Standby'
  },

  thresholds: {
    vibWarn: 15,
    vibCrit: 40,
    currentWarn: 2.5,
    currentCrit: 3.5
  },

  cyber: {
    packetRate: 42,
    threatLevel: 'SECURE',
    classifiedClass: 'Normal (Baseline Flow)',
    confidence: 99.4,
    probDDoS: 0.2,
    probSQLi: 0.1,
    probMITM: 0.3,
    probScan: 0.0,
    quarantined: false
  },

  network: {
    rssi: 0,
    ip: 'Not Connected',
    esp32Connected: false,
    seq: 0
  },

  history: {
    maxPoints: 20,
    labels: [],
    vibLevels: [],
    vibPulses: [],
    currents: [],
    flameFlags: [],
    packetRates: []
  },

  alerts: []
};

// Seed initial history buffers
const initNow = new Date();
for (let i = 19; i >= 0; i--) {
  const t = new Date(initNow.getTime() - i * 1000);
  state.history.labels.push(t.toTimeString().split(' ')[0]);
  state.history.vibLevels.push(4);
  state.history.vibPulses.push(1);
  state.history.currents.push(0.46);
  state.history.flameFlags.push(0);
  state.history.packetRates.push(40);
}

state.alerts = [
  {
    id: 1,
    time: new Date(Date.now() - 60000).toTimeString().split(' ')[0],
    domain: 'CYBER',
    event: 'Edge-IIoTset Baseline Synced',
    severity: 'INFO',
    details: 'Traffic anomaly classifier online and monitoring telemetry payloads.'
  },
  {
    id: 2,
    time: new Date(Date.now() - 25000).toTimeString().split(' ')[0],
    domain: 'SENSOR',
    event: '4-Channel Hardware Initialized',
    severity: 'INFO',
    details: 'Flame DO (GPIO 27), SW-420 Vib (GPIO 25), ACS712 (GPIO 34), Buzzer (GPIO 26) ready.'
  }
];

// ======================== CHART.JS SETUP ========================
const chartCommonOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 300 },
  plugins: {
    legend: { display: false },
    tooltip: {
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      titleColor: '#e2e8f0',
      bodyColor: '#94a3b8',
      borderColor: 'rgba(51, 65, 85, 0.8)',
      borderWidth: 1,
      padding: 8,
      cornerRadius: 6
    }
  },
  scales: {
    x: {
      grid: { color: 'rgba(255, 255, 255, 0.05)' },
      ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 9 }, maxTicksLimit: 7 }
    },
    y: {
      grid: { color: 'rgba(255, 255, 255, 0.05)' },
      ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 9 } }
    }
  }
};

const telemetryChart = new Chart(document.getElementById('telemetryChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [
      {
        label: 'Vibration (%)',
        data: [...state.history.vibLevels],
        borderColor: '#6366f1',
        backgroundColor: 'rgba(99, 102, 241, 0.08)',
        borderWidth: 2,
        tension: 0.35,
        fill: true,
        pointRadius: 0
      },
      {
        label: 'Current x10 (A)',
        data: state.history.currents.map(c => c * 10),
        borderColor: '#10b981',
        backgroundColor: 'transparent',
        borderWidth: 2,
        tension: 0.35,
        fill: false,
        pointRadius: 0
      },
      {
        label: 'Flame Alert (0/100)',
        data: [...state.history.flameFlags],
        borderColor: '#f43f5e',
        backgroundColor: 'rgba(244, 63, 94, 0.1)',
        borderWidth: 2,
        stepped: true,
        fill: true,
        pointRadius: 0
      }
    ]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 100 }
    }
  }
});

const vibChart = new Chart(document.getElementById('vibChart').getContext('2d'), {
  type: 'bar',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'SW-420 Pulses/sec',
      data: [...state.history.vibPulses],
      backgroundColor: '#6366f1',
      borderRadius: 4
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 50 }
    }
  }
});

const networkChart = new Chart(document.getElementById('networkChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'Packets/sec',
      data: [...state.history.packetRates],
      borderColor: '#a855f7',
      backgroundColor: 'rgba(168, 85, 247, 0.15)',
      borderWidth: 2,
      tension: 0.2,
      fill: true,
      pointRadius: 0
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 100 }
    }
  }
});

// ======================== CHART PUSH HELPER ========================
function pushHistorySample(vibLevel, vibPulses, current, flameDetected, packetRate) {
  const timeStr = new Date().toTimeString().split(' ')[0];
  const h = state.history;

  h.labels.shift(); h.labels.push(timeStr);
  h.vibLevels.shift(); h.vibLevels.push(vibLevel);
  h.vibPulses.shift(); h.vibPulses.push(vibPulses);
  h.currents.shift(); h.currents.push(current);
  h.flameFlags.shift(); h.flameFlags.push(flameDetected ? 100 : 0);
  h.packetRates.shift(); h.packetRates.push(packetRate);

  telemetryChart.data.labels = h.labels;
  telemetryChart.data.datasets[0].data = h.vibLevels;
  telemetryChart.data.datasets[1].data = h.currents.map(c => c * 10);
  telemetryChart.data.datasets[2].data = h.flameFlags;
  telemetryChart.update('none');

  vibChart.data.labels = h.labels;
  vibChart.data.datasets[0].data = h.vibPulses;
  vibChart.data.datasets[0].backgroundColor = h.vibPulses.map(p =>
    p >= state.thresholds.vibCrit ? '#ef4444' : (p >= state.thresholds.vibWarn ? '#f59e0b' : '#6366f1')
  );
  vibChart.update('none');

  networkChart.data.labels = h.labels;
  networkChart.data.datasets[0].data = h.packetRates;
  networkChart.update('none');
}

// ======================== UI RENDER LOGIC ========================
function updateDashboardUI() {
  const s = state.sensors;
  const b = state.buzzer;
  const c = state.cyber;
  const th = state.thresholds;

  // 1. Health Score
  document.getElementById('metric-health').textContent = `${Math.round(s.healthScore)}%`;
  const healthBar = document.getElementById('metric-health-bar');
  const healthBadge = document.getElementById('metric-health-badge');
  healthBar.style.width = `${Math.max(0, Math.min(100, s.healthScore))}%`;

  if (s.healthScore >= 80) {
    healthBadge.className = 'text-[10px] px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800';
    healthBadge.textContent = 'OPTIMAL';
    healthBar.className = 'bg-emerald-500 h-full transition-all duration-500';
  } else if (s.healthScore >= 50) {
    healthBadge.className = 'text-[10px] px-1.5 py-0.5 rounded bg-amber-950 text-amber-400 border border-amber-800';
    healthBadge.textContent = 'WARNING';
    healthBar.className = 'bg-amber-500 h-full transition-all duration-500';
  } else {
    healthBadge.className = 'text-[10px] px-1.5 py-0.5 rounded bg-rose-950 text-rose-400 border border-rose-800';
    healthBadge.textContent = 'CRITICAL';
    healthBar.className = 'bg-rose-500 h-full transition-all duration-500';
  }

  // 2. Digital Flame Sensor (GPIO 27)
  const flameValEl = document.getElementById('metric-flame-val');
  const flameStateEl = document.getElementById('metric-flame-state');
  const flameIcon = document.getElementById('metric-flame-icon');
  const flameCard = document.getElementById('flame-kpi-card');

  if (s.flameDetected) {
    flameValEl.textContent = 'FIRE!';
    flameValEl.className = 'text-2xl lg:text-3xl font-extrabold text-rose-500 font-mono animate-pulse';
    flameStateEl.textContent = 'FLAME DETECTED!';
    flameStateEl.className = 'text-rose-400 font-bold';
    flameIcon.className = 'w-4 h-4 text-rose-500';
    flameCard.classList.add('critical-glow');
  } else {
    flameValEl.textContent = 'CLEAR';
    flameValEl.className = 'text-2xl lg:text-3xl font-extrabold text-emerald-400 font-mono';
    flameStateEl.textContent = s.flameStatus === 'Waiting...' ? 'Waiting...' : 'No Flame';
    flameStateEl.className = 'text-emerald-400 font-semibold';
    flameIcon.className = 'w-4 h-4 text-emerald-400';
    flameCard.classList.remove('critical-glow');
  }
  document.getElementById('metric-flame-zone').textContent = s.severityZone;

  // 3. SW-420 Vibration (GPIO 25)
  document.getElementById('metric-vib-pulses').textContent = s.vibrationPulses;
  document.getElementById('metric-vib-limit').textContent = `Crit: ${th.vibCrit} pps`;
  const vibStateEl = document.getElementById('metric-vib-state');
  if (s.vibrationPulses >= th.vibCrit) {
    vibStateEl.textContent = 'SHOCK ALERT!';
    vibStateEl.className = 'text-rose-400 font-bold';
  } else if (s.vibrationDetected || s.vibrationPulses >= th.vibWarn) {
    vibStateEl.textContent = 'VIBRATING';
    vibStateEl.className = 'text-amber-400 font-semibold';
  } else {
    vibStateEl.textContent = 'IDLE';
    vibStateEl.className = 'text-emerald-400 font-semibold';
  }
  document.getElementById('vib-level-pct').textContent = `${s.vibrationLevel.toFixed(1)}%`;
  document.getElementById('metric-rul').textContent = `${s.rulHours.toLocaleString()} hrs`;

  // 4. ACS712 Current (GPIO 34)
  document.getElementById('metric-current').textContent = s.current.toFixed(2);
  document.getElementById('metric-current-limit').textContent = `Crit: ${th.currentCrit}A`;
  const currStateEl = document.getElementById('metric-current-state');
  if (s.current >= th.currentCrit) {
    currStateEl.textContent = 'OVERCURRENT!';
    currStateEl.className = 'text-rose-400 font-bold';
  } else if (s.current >= th.currentWarn) {
    currStateEl.textContent = 'Elevated';
    currStateEl.className = 'text-amber-400 font-semibold';
  } else {
    currStateEl.textContent = s.currentStatus === 'Offline' ? 'Offline' : 'Normal';
    currStateEl.className = s.currentStatus === 'Offline' ? 'text-slate-400 font-semibold' : 'text-emerald-400 font-semibold';
  }

  // 5. Active Buzzer KPI & Controls
  const buzzerStatusEl = document.getElementById('metric-buzzer-status');
  const buzzerIcon = document.getElementById('metric-buzzer-icon');
  const buzzerCard = document.getElementById('buzzer-kpi-card');
  const buzzerReasonEl = document.getElementById('metric-buzzer-reason');

  buzzerReasonEl.textContent = `Reason: ${b.reason}`;
  document.getElementById('buzzer-mode-badge').textContent = `MODE: ${b.mode}`;
  document.getElementById('buzzer-mute-text').textContent = b.muted ? 'Unmute Buzzer' : 'Mute Buzzer';
  document.getElementById('header-mute-label').textContent = b.muted ? 'UNMUTE' : 'MUTE BUZZER';
  document.getElementById('buzzer-force-text').textContent = b.mode === 'MANUAL_ON' ? 'Force OFF' : 'Force ON';

  if (b.muted) {
    buzzerStatusEl.textContent = 'MUTED';
    buzzerStatusEl.className = 'text-xl lg:text-2xl font-extrabold text-amber-400 font-mono';
    buzzerIcon.className = 'w-4 h-4 text-amber-400';
    buzzerCard.classList.remove('critical-glow');
  } else if (b.active) {
    buzzerStatusEl.textContent = 'SOUNDING';
    buzzerStatusEl.className = 'text-xl lg:text-2xl font-extrabold text-rose-500 font-mono animate-pulse';
    buzzerIcon.className = 'w-4 h-4 text-rose-500';
    buzzerCard.classList.add('critical-glow');
  } else {
    buzzerStatusEl.textContent = 'STANDBY';
    buzzerStatusEl.className = 'text-xl lg:text-2xl font-extrabold text-emerald-400 font-mono';
    buzzerIcon.className = 'w-4 h-4 text-emerald-400';
    buzzerCard.classList.remove('critical-glow');
  }

  // 6. Fault Risk Matrix
  document.getElementById('prob-flame').textContent = `${s.probFlame.toFixed(1)}%`;
  document.getElementById('bar-flame').style.width = `${s.probFlame}%`;
  document.getElementById('prob-vib').textContent = `${s.probVibration.toFixed(1)}%`;
  document.getElementById('bar-vib').style.width = `${s.probVibration}%`;
  document.getElementById('prob-current').textContent = `${s.probOvercurrent.toFixed(1)}%`;
  document.getElementById('bar-current').style.width = `${s.probOvercurrent}%`;
  document.getElementById('pdm-action-recommendation').textContent = s.actionRecommendation;

  const diagBadge = document.getElementById('diagnostic-ml-badge');
  if (s.probFlame >= 60 || s.probVibration >= 60 || s.probOvercurrent >= 60) {
    diagBadge.className = 'text-[10px] px-1.5 py-0.5 rounded bg-rose-950 text-rose-400 border border-rose-800';
    diagBadge.textContent = 'ALARM';
  } else if (s.probVibration >= 30 || s.probOvercurrent >= 30) {
    diagBadge.className = 'text-[10px] px-1.5 py-0.5 rounded bg-amber-950 text-amber-400 border border-amber-800';
    diagBadge.textContent = 'WARNING';
  } else {
    diagBadge.className = 'text-[10px] px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800';
    diagBadge.textContent = 'HEALTHY';
  }

  // 7. Cyber Threat Center
  const threatLevelEl = document.getElementById('metric-threat-level');
  const threatIcon = document.getElementById('metric-threat-icon');
  const threatBadge = document.getElementById('threat-badge');
  const classifiedAttackName = document.getElementById('classified-attack-name');

  threatLevelEl.textContent = c.threatLevel;
  document.getElementById('metric-threat-detail').textContent = c.classifiedClass;
  classifiedAttackName.textContent = c.classifiedClass;
  document.getElementById('threat-confidence').textContent = `${c.confidence.toFixed(1)}%`;
  document.getElementById('packet-rate-val').textContent = `${c.packetRate.toLocaleString()} pps`;

  if (c.threatLevel === 'CRITICAL THREAT') {
    threatLevelEl.className = 'text-xl lg:text-2xl font-extrabold text-rose-500 font-mono animate-pulse';
    threatIcon.className = 'w-4 h-4 text-rose-500';
    threatBadge.className = 'px-2 py-0.5 rounded text-[11px] font-semibold bg-rose-950 text-rose-400 border border-rose-800';
    threatBadge.textContent = 'ATTACK DETECTED';
    classifiedAttackName.className = 'text-rose-400 font-bold';
  } else if (c.threatLevel === 'WARNING') {
    threatLevelEl.className = 'text-xl lg:text-2xl font-extrabold text-amber-400 font-mono';
    threatIcon.className = 'w-4 h-4 text-amber-400';
    threatBadge.className = 'px-2 py-0.5 rounded text-[11px] font-semibold bg-amber-950 text-amber-400 border border-amber-800';
    threatBadge.textContent = 'SUSPICIOUS';
    classifiedAttackName.className = 'text-amber-400 font-semibold';
  } else {
    threatLevelEl.className = 'text-xl lg:text-2xl font-extrabold text-emerald-400 font-mono';
    threatIcon.className = 'w-4 h-4 text-emerald-400';
    threatBadge.className = 'px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800';
    threatBadge.textContent = 'NORMAL_TRAFFIC';
    classifiedAttackName.className = 'text-emerald-400';
  }

  document.getElementById('prob-ddos').textContent = `${c.probDDoS.toFixed(1)}%`;
  document.getElementById('bar-ddos').style.width = `${c.probDDoS}%`;
  document.getElementById('prob-sqli').textContent = `${c.probSQLi.toFixed(1)}%`;
  document.getElementById('bar-sqli').style.width = `${c.probSQLi}%`;
  document.getElementById('prob-mitm').textContent = `${c.probMITM.toFixed(1)}%`;
  document.getElementById('bar-mitm').style.width = `${c.probMITM}%`;
  document.getElementById('prob-scan').textContent = `${c.probScan.toFixed(1)}%`;
  document.getElementById('bar-scan').style.width = `${c.probScan}%`;

  // 8. ESP32 Network Card & Local IP Web Link (Top Header + Bottom Footer + Card)
  document.getElementById('esp-ip').textContent = state.network.ip || 'Not Connected';
  document.getElementById('esp-rssi').textContent = `${state.network.rssi || 0} dBm`;
  const espBadge = document.getElementById('esp-link-badge');
  const espLink = document.getElementById('esp-local-web-link');
  const headerIpPill = document.getElementById('header-esp-ip-pill');
  const footerIpEl = document.getElementById('footer-esp-ip');

  const hasValidEspIp =
    state.network.esp32Connected &&
    state.network.ip &&
    state.network.ip !== '0.0.0.0' &&
    state.network.ip !== 'Not Connected' &&
    !state.network.ip.endsWith('.x');

  if (state.mode === 'live') {
    if (hasValidEspIp) {
      const espUrl = `http://${state.network.ip}/`;
      espBadge.textContent = 'ESP32: LIVE';
      espBadge.className = 'text-emerald-400 font-mono font-semibold';
      espLink.href = espUrl;
      espLink.classList.remove('hidden');

      headerIpPill.href = espUrl;
      headerIpPill.textContent = `ESP32 IP: ${state.network.ip} ↗`;
      headerIpPill.classList.remove('hidden');

      footerIpEl.innerHTML = `ESP32 Local IP: <a href="${espUrl}" target="_blank" class="text-cyan-400 hover:underline">${state.network.ip} ↗</a>`;
    } else {
      espBadge.textContent = 'ESP32: Waiting';
      espBadge.className = 'text-amber-400 font-mono';
      espLink.classList.add('hidden');
      headerIpPill.classList.add('hidden');
      footerIpEl.textContent = 'ESP32 Local IP: Waiting for ESP32...';
    }
  } else {
    espBadge.textContent = 'ESP32: Sim';
    espBadge.className = 'text-slate-400 font-mono';
    espLink.classList.add('hidden');
    headerIpPill.classList.add('hidden');
    footerIpEl.textContent = 'ESP32 Local IP: Simulation Dataset Mode';
  }

  // 9. Critical Banner
  const banner = document.getElementById('critical-alert-banner');
  if (c.threatLevel === 'CRITICAL THREAT' || s.healthScore < 50 || b.active) {
    banner.classList.remove('hidden');
    if (c.threatLevel === 'CRITICAL THREAT') {
      document.getElementById('banner-alert-title').textContent = `CRITICAL CYBER THREAT: ${c.classifiedClass.toUpperCase()}`;
      document.getElementById('banner-alert-desc').textContent = `Edge-IIoTset detected anomalous traffic (${c.packetRate.toLocaleString()} pps).`;
    } else {
      document.getElementById('banner-alert-title').textContent = `ACTIVE BUZZER ALARM: ${b.reason.toUpperCase()}`;
      document.getElementById('banner-alert-desc').textContent = `Flame: ${s.flameDetected ? 'FIRE!' : 'CLEAR'} · Vib: ${s.vibrationPulses} pps · Current: ${s.current.toFixed(2)}A`;
    }
  } else {
    banner.classList.add('hidden');
  }

  checkAndShowSensorPopups();
  renderAlertTable();
}

// ======================== BOTTOM-RIGHT POPUP TOASTS ========================
const toastState = {
  lastActive: { fire: false, vibration: false, current: false },
  lastShownAt: { fire: 0, vibration: 0, current: 0 }
};

function showCornerPopup(key, title, message, level = 'critical') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const styles = level === 'critical'
    ? 'bg-rose-950/95 border-rose-500/80 text-rose-100 shadow-rose-950/60'
    : level === 'warning'
      ? 'bg-amber-950/95 border-amber-500/80 text-amber-100 shadow-amber-950/60'
      : 'bg-indigo-950/95 border-indigo-500/80 text-indigo-100 shadow-indigo-950/60';

  const badgeStyles = level === 'critical'
    ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
    : level === 'warning'
      ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
      : 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40';

  const toast = document.createElement('div');
  toast.className = `pointer-events-auto rounded-xl border p-3.5 shadow-2xl backdrop-blur-md transition-all duration-300 ${styles}`;
  toast.innerHTML = `
    <div class="flex items-start justify-between gap-2">
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-2 mb-1">
          <span class="text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${badgeStyles}">${level}</span>
          <span class="text-xs font-bold tracking-wide truncate">${title}</span>
        </div>
        <p class="text-[11px] opacity-90 leading-snug">${message}</p>
      </div>
      <button class="text-xs opacity-70 hover:opacity-100 px-1.5 py-0.5 rounded bg-black/20" aria-label="Close">✕</button>
    </div>
  `;

  toast.querySelector('button').addEventListener('click', () => toast.remove());
  container.appendChild(toast);

  // Keep at most 4 visible popups
  while (container.children.length > 4) {
    container.firstElementChild.remove();
  }

  setTimeout(() => {
    toast.classList.add('opacity-0', 'translate-y-2');
    setTimeout(() => toast.remove(), 250);
  }, 6000);
}

function checkAndShowSensorPopups() {
  const s = state.sensors;
  const th = state.thresholds;
  const now = Date.now();
  const COOLDOWN_MS = 8000;

  const isLiveWaiting = state.mode === 'live' && !state.network.esp32Connected;
  if (isLiveWaiting) return;

  // 1. Fire Detected
  const fireActive = Boolean(s.flameDetected);
  if (fireActive && (!toastState.lastActive.fire || now - toastState.lastShownAt.fire >= COOLDOWN_MS)) {
    toastState.lastShownAt.fire = now;
    showCornerPopup('fire', 'FIRE DETECTED!', 'Digital Flame Sensor (GPIO 27) triggered. Active buzzer alarm sounding.', 'critical');
  }
  toastState.lastActive.fire = fireActive;

  // 2. Vibration Detected
  const vibCrit = s.vibrationPulses >= th.vibCrit;
  const vibActive = Boolean(s.vibrationDetected) || s.vibrationPulses >= th.vibWarn;
  if (vibActive && (!toastState.lastActive.vibration || now - toastState.lastShownAt.vibration >= COOLDOWN_MS)) {
    toastState.lastShownAt.vibration = now;
    if (vibCrit) {
      showCornerPopup('vibration', 'VIBRATION OVER LIMIT!', `SW-420 detected ${s.vibrationPulses} pps (critical limit: ${th.vibCrit} pps).`, 'critical');
    } else {
      showCornerPopup('vibration', 'VIBRATION DETECTED', `SW-420 vibration sensor triggered (${s.vibrationPulses} pps).`, 'info');
    }
  }
  toastState.lastActive.vibration = vibActive;

  // 3. Current Over Limit
  const currCrit = s.current >= th.currentCrit;
  const currActive = s.current >= th.currentWarn;
  if (currActive && (!toastState.lastActive.current || now - toastState.lastShownAt.current >= COOLDOWN_MS)) {
    toastState.lastShownAt.current = now;
    if (currCrit) {
      showCornerPopup('current', 'CURRENT OVER LIMIT!', `ACS712 load current at ${s.current.toFixed(2)} A (critical limit: ${th.currentCrit} A).`, 'critical');
    } else {
      showCornerPopup('current', 'CURRENT OVER WARNING LIMIT', `ACS712 load current at ${s.current.toFixed(2)} A (warn limit: ${th.currentWarn} A).`, 'warning');
    }
  }
  toastState.lastActive.current = currActive;
}

function renderAlertTable() {
  const tbody = document.getElementById('alert-table-body');
  tbody.innerHTML = '';

  state.alerts.slice(0, 8).forEach(alert => {
    const tr = document.createElement('tr');
    tr.className = 'hover:bg-slate-800/40 transition';

    const domainBadge = alert.domain === 'CYBER'
      ? '<span class="px-1.5 py-0.5 rounded bg-purple-950 text-purple-400 border border-purple-800 text-[10px]">CYBER</span>'
      : '<span class="px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 text-[10px]">SENSOR</span>';

    const sevBadge = alert.severity === 'CRITICAL'
      ? '<span class="text-rose-400 font-bold">CRITICAL</span>'
      : alert.severity === 'WARNING'
        ? '<span class="text-amber-400 font-semibold">WARNING</span>'
        : '<span class="text-emerald-400">INFO</span>';

    tr.innerHTML = `
      <td class="py-2.5 px-4 text-slate-400 text-[11px]">${alert.time}</td>
      <td class="py-2.5 px-4">${domainBadge}</td>
      <td class="py-2.5 px-4 font-semibold text-slate-200">${alert.event}</td>
      <td class="py-2.5 px-4">${sevBadge}</td>
      <td class="py-2.5 px-4 text-slate-300 font-sans text-xs">${alert.details}</td>
      <td class="py-2.5 px-4 text-right">
        <button onclick="ackAlert(${alert.id})" class="text-[10px] px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded border border-slate-700">Ack</button>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

window.ackAlert = function(id) {
  state.alerts = state.alerts.filter(a => a.id !== id);
  renderAlertTable();
};

function addAlert(domain, event, severity, details) {
  state.alerts.unshift({
    id: Date.now() + Math.random(),
    time: new Date().toTimeString().split(' ')[0],
    domain,
    event,
    severity,
    details
  });
  if (state.alerts.length > 25) state.alerts.pop();
  renderAlertTable();
}

// ======================== SIMULATION ENGINE ========================
function evaluateLocalSimHealth() {
  const s = state.sensors;
  const th = state.thresholds;
  let penalty = 0;

  if (s.flameDetected) {
    penalty += 65;
    s.flameStatus = 'FIRE ALERT';
    s.probFlame = 99.0;
  } else {
    s.flameStatus = 'Clear';
    s.probFlame = 2.0;
  }

  if (s.vibrationPulses >= th.vibCrit) penalty += 38;
  else if (s.vibrationPulses >= th.vibWarn) penalty += 18;

  if (s.current >= th.currentCrit) penalty += 38;
  else if (s.current >= th.currentWarn) penalty += 18;

  s.vibrationLevel = Math.min(100, (s.vibrationPulses / Math.max(1, th.vibCrit)) * 100);
  s.healthScore = Math.max(5, 100 - penalty);
  s.rulHours = Math.round(Math.max(10, Math.pow(s.healthScore / 100, 1.6) * 1500));
  s.probVibration = Math.min(100, Math.max(2, (s.vibrationPulses / Math.max(1, th.vibCrit)) * 92));
  s.probOvercurrent = Math.min(100, Math.max(1.5, Math.pow(s.current / Math.max(0.5, th.currentCrit), 1.8) * 85));

  if (s.flameDetected || s.vibrationPulses >= th.vibCrit || s.current >= th.currentCrit || s.healthScore < 45) s.severityZone = 'Zone D (Critical)';
  else if (s.vibrationPulses >= th.vibWarn || s.current >= th.currentWarn || s.healthScore < 70) s.severityZone = 'Zone C (Warning)';
  else if (s.healthScore < 90) s.severityZone = 'Zone B (Elevated)';
  else s.severityZone = 'Zone A (Normal)';

  const b = state.buzzer;
  if (b.mode !== 'MANUAL_ON' && b.mode !== 'TEST') {
    if (s.flameDetected) {
      b.active = !b.muted;
      b.reason = 'CRITICAL: Flame Detected!';
    } else if (s.vibrationPulses >= th.vibCrit) {
      b.active = !b.muted;
      b.reason = `High Vibration (${s.vibrationPulses} pps)`;
    } else if (s.current >= th.currentCrit) {
      b.active = !b.muted;
      b.reason = `Overcurrent Surge (${s.current.toFixed(2)}A)`;
    } else if (s.vibrationPulses >= th.vibWarn || s.current >= th.currentWarn) {
      b.active = !b.muted;
      b.reason = 'Sensor Threshold Warning';
    } else {
      b.active = false;
      b.reason = 'Standby';
    }
  }
}

function applyScenario(scenarioName) {
  state.activeScenario = scenarioName;
  document.querySelectorAll('.scenario-btn').forEach(btn => {
    btn.classList.toggle('ring-2', btn.getAttribute('data-scenario') === scenarioName);
    btn.classList.toggle('ring-cyan-500', btn.getAttribute('data-scenario') === scenarioName);
  });

  state.buzzer.muted = false;
  state.buzzer.mode = 'AUTO';

  switch (scenarioName) {
    case 'normal':
      state.sensors.flameDetected = false;
      state.sensors.vibrationPulses = 2;
      state.sensors.vibrationDetected = false;
      state.sensors.current = 0.48;
      state.sensors.actionRecommendation = 'All 4 hardware channels operating normally';
      state.cyber = { packetRate: 42, threatLevel: 'SECURE', classifiedClass: 'Normal (Baseline Flow)', confidence: 99.4, probDDoS: 0.2, probSQLi: 0.1, probMITM: 0.3, probScan: 0.0, quarantined: false };
      addAlert('SENSOR', 'Baseline Restored', 'INFO', 'Flame clear, SW-420 idle, ACS712 normal, and buzzer on standby.');
      break;
    case 'flame-alert':
      state.sensors.flameDetected = true;
      state.sensors.actionRecommendation = 'CRITICAL: Flame detected on GPIO 27! Disconnect power & activate suppression';
      addAlert('SENSOR', 'Flame Detected (GPIO 27)', 'CRITICAL', 'Digital flame sensor DO pulled LOW. Active buzzer sounding.');
      break;
    case 'vibration-spike':
      state.sensors.flameDetected = false;
      state.sensors.vibrationPulses = 48;
      state.sensors.vibrationDetected = true;
      state.sensors.actionRecommendation = 'CRITICAL: Severe SW-420 vibration shock! Inspect mounts & bearings';
      addAlert('SENSOR', 'SW-420 Vibration Shock', 'CRITICAL', 'Vibration impulse rate surged to 48 pps. Active buzzer sounding.');
      break;
    case 'current-surge':
      state.sensors.flameDetected = false;
      state.sensors.current = 4.15;
      state.sensors.actionRecommendation = 'CRITICAL: Overcurrent surge on ACS712! Check for short circuit or overload';
      addAlert('SENSOR', 'ACS712 Overcurrent Surge', 'CRITICAL', 'Load current spiked to 4.15A (exceeds 3.5A threshold). Buzzer activated.');
      break;
    case 'ddos-flood':
      state.cyber = { packetRate: 84500, threatLevel: 'CRITICAL THREAT', classifiedClass: 'Edge-IIoTset: DDoS_UDP_Flood', confidence: 99.8, probDDoS: 98.9, probSQLi: 0.1, probMITM: 0.2, probScan: 0.8, quarantined: false };
      addAlert('CYBER', 'DDoS Volumetric Flood', 'CRITICAL', 'Edge-IIoTset detected 84,500 pps attack traffic.');
      break;
    case 'mitm-injection':
      state.cyber = { packetRate: 210, threatLevel: 'CRITICAL THREAT', classifiedClass: 'Edge-IIoTset: MITM_ARP_Spoofing', confidence: 97.4, probDDoS: 0.4, probSQLi: 2.1, probMITM: 96.2, probScan: 1.3, quarantined: false };
      addAlert('CYBER', 'MITM ARP Spoofing', 'CRITICAL', 'Suspicious ARP spoofing detected between ESP32 and backend gateway.');
      break;
  }

  evaluateLocalSimHealth();
  updateDashboardUI();
}

// Predetermined motor & Edge-IIoTset fluctuation dataset for Simulation mode
const SIM_DATASET_TRACE = {
  normal: [
    { vibPulses: 1, current: 0.42, packetRate: 38 },
    { vibPulses: 2, current: 0.46, packetRate: 41 },
    { vibPulses: 3, current: 0.51, packetRate: 44 },
    { vibPulses: 1, current: 0.49, packetRate: 40 },
    { vibPulses: 2, current: 0.55, packetRate: 47 },
    { vibPulses: 4, current: 0.62, packetRate: 52 },
    { vibPulses: 2, current: 0.58, packetRate: 46 },
    { vibPulses: 1, current: 0.47, packetRate: 39 },
    { vibPulses: 0, current: 0.44, packetRate: 42 },
    { vibPulses: 2, current: 0.53, packetRate: 45 },
    { vibPulses: 5, current: 0.68, packetRate: 55 },
    { vibPulses: 3, current: 0.64, packetRate: 49 },
    { vibPulses: 2, current: 0.50, packetRate: 43 },
    { vibPulses: 1, current: 0.45, packetRate: 37 },
    { vibPulses: 2, current: 0.48, packetRate: 41 },
    { vibPulses: 3, current: 0.57, packetRate: 48 }
  ],
  vibrationSpike: [44, 48, 52, 46, 55, 49, 43, 51, 47, 53],
  currentSurge: [3.65, 3.88, 4.12, 4.35, 4.20, 3.95, 4.18, 4.42, 4.10, 3.82]
};
let simTraceIndex = 0;

function simulateTick() {
  if (state.mode !== 'simulation') return;
  const s = state.sensors;

  if (state.activeScenario === 'normal') {
    const sample = SIM_DATASET_TRACE.normal[simTraceIndex % SIM_DATASET_TRACE.normal.length];
    s.flameDetected = false;
    s.vibrationPulses = sample.vibPulses;
    s.vibrationDetected = sample.vibPulses > 1;
    s.current = sample.current;
    state.cyber.packetRate = sample.packetRate;
  } else if (state.activeScenario === 'vibration-spike') {
    s.vibrationPulses = SIM_DATASET_TRACE.vibrationSpike[simTraceIndex % SIM_DATASET_TRACE.vibrationSpike.length];
    s.vibrationDetected = true;
  } else if (state.activeScenario === 'current-surge') {
    s.current = SIM_DATASET_TRACE.currentSurge[simTraceIndex % SIM_DATASET_TRACE.currentSurge.length];
  }
  simTraceIndex++;

  evaluateLocalSimHealth();
  pushHistorySample(
    s.vibrationLevel,
    s.vibrationPulses,
    s.current,
    s.flameDetected,
    state.cyber.packetRate
  );
  updateDashboardUI();
}
setInterval(simulateTick, 1000);

// ======================== BACKEND CONTROL DISPATCH ========================
async function sendControlToBackend(command, thresholds = null) {
  if (state.mode !== 'live') return;
  const host = window.location.host || 'localhost:8080';
  const proto = window.location.protocol.startsWith('http') ? window.location.protocol : 'http:';
  try {
    await fetch(`${proto}//${host}/api/control`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command, thresholds })
    });
  } catch (e) {
    console.warn('Control POST failed:', e);
  }
}

function handleMuteToggle() {
  state.buzzer.muted = !state.buzzer.muted;
  if (state.buzzer.muted) {
    state.buzzer.active = false;
    state.buzzer.mode = 'MUTED';
    sendControlToBackend('BUZZER_MUTE');
    addAlert('SENSOR', 'Buzzer Muted', 'WARNING', 'Operator silenced active buzzer alarm.');
  } else {
    state.buzzer.mode = 'AUTO';
    sendControlToBackend('BUZZER_UNMUTE');
    addAlert('SENSOR', 'Buzzer Unmuted', 'INFO', 'Automatic buzzer monitoring resumed.');
  }
  updateDashboardUI();
}

// ======================== EVENT LISTENERS ========================
document.querySelectorAll('.scenario-btn').forEach(btn => {
  btn.addEventListener('click', () => applyScenario(btn.getAttribute('data-scenario')));
});

document.getElementById('buzzer-test-btn').addEventListener('click', () => {
  state.buzzer.muted = false;
  state.buzzer.active = true;
  state.buzzer.mode = 'TEST';
  state.buzzer.reason = 'Manual Buzzer Test';
  sendControlToBackend('BUZZER_TEST');
  addAlert('SENSOR', 'Buzzer Test Triggered', 'INFO', 'Dispatched 1.5s test beep to ESP32 GPIO 26.');
  updateDashboardUI();
  setTimeout(() => {
    if (state.mode === 'simulation' && state.buzzer.mode === 'TEST') {
      state.buzzer.mode = 'AUTO';
      evaluateLocalSimHealth();
      updateDashboardUI();
    }
  }, 1600);
});

document.getElementById('buzzer-force-btn').addEventListener('click', () => {
  if (state.buzzer.mode === 'MANUAL_ON') {
    state.buzzer.mode = 'AUTO';
    state.buzzer.active = false;
    sendControlToBackend('BUZZER_OFF');
    addAlert('SENSOR', 'Buzzer Manual Override Cleared', 'INFO', 'Returned buzzer to automatic sensor mode.');
  } else {
    state.buzzer.muted = false;
    state.buzzer.mode = 'MANUAL_ON';
    state.buzzer.active = true;
    state.buzzer.reason = 'Manual Operator Override';
    sendControlToBackend('BUZZER_ON');
    addAlert('SENSOR', 'Buzzer Forced ON', 'WARNING', 'Operator manually energized buzzer alarm.');
  }
  updateDashboardUI();
});

document.getElementById('buzzer-mute-btn').addEventListener('click', handleMuteToggle);
document.getElementById('header-mute-btn').addEventListener('click', handleMuteToggle);
document.getElementById('banner-mute-btn').addEventListener('click', () => {
  if (!state.buzzer.muted) handleMuteToggle();
});

function resetAlarmState() {
  state.buzzer.muted = false;
  state.buzzer.active = false;
  state.buzzer.mode = 'AUTO';
  state.buzzer.reason = 'Standby';
  sendControlToBackend('RESET_ALARM');
  if (state.mode === 'simulation') applyScenario('normal');
  else updateDashboardUI();
}
document.getElementById('buzzer-reset-btn').addEventListener('click', resetAlarmState);
document.getElementById('banner-reset-btn').addEventListener('click', resetAlarmState);

document.getElementById('apply-thresholds-btn').addEventListener('click', () => {
  state.thresholds.vibCrit = parseInt(document.getElementById('th-vib-crit').value, 10) || 40;
  state.thresholds.currentWarn = parseFloat(document.getElementById('th-curr-warn').value) || 2.5;
  state.thresholds.currentCrit = parseFloat(document.getElementById('th-curr-crit').value) || 3.5;
  sendControlToBackend('UPDATE_THRESHOLDS', state.thresholds);
  addAlert('SENSOR', 'Thresholds Updated', 'INFO', `Vib Crit >= ${state.thresholds.vibCrit} pps, Current Warn >= ${state.thresholds.currentWarn}A, Crit >= ${state.thresholds.currentCrit}A`);
  updateDashboardUI();
});

document.getElementById('quarantine-btn').addEventListener('click', () => {
  state.cyber = { packetRate: 42, threatLevel: 'SECURE', classifiedClass: 'Normal (Baseline Flow)', confidence: 99.4, probDDoS: 0.1, probSQLi: 0.1, probMITM: 0.1, probScan: 0.0, quarantined: true };
  sendControlToBackend('QUARANTINE_IP');
  addAlert('CYBER', 'SDN IP Quarantine Enforced', 'INFO', 'Malicious source traffic blocked and baseline restored.');
  updateDashboardUI();
});

document.getElementById('mqtt-sanitize-btn').addEventListener('click', () => {
  sendControlToBackend('SANITIZE_MQTT');
  addAlert('CYBER', 'Telemetry Link Sanitized', 'INFO', 'Authentication tokens & payload schema re-verified.');
  updateDashboardUI();
});

document.getElementById('clear-alerts-btn').addEventListener('click', () => {
  state.alerts = [];
  renderAlertTable();
});

document.getElementById('banner-dismiss-btn').addEventListener('click', () => {
  document.getElementById('critical-alert-banner').classList.add('hidden');
});

// ======================== MODE TOGGLE & WEBSOCKET ========================
const simBtn = document.getElementById('mode-sim-btn');
const liveBtn = document.getElementById('mode-live-btn');
const connStatus = document.getElementById('conn-status');
const connIndicator = document.getElementById('conn-indicator');
let socket = null;

simBtn.addEventListener('click', () => {
  state.mode = 'simulation';
  if (socket) { socket.close(); socket = null; }
  simBtn.className = 'px-2.5 py-1 rounded-md font-medium bg-cyan-600 text-white shadow-sm transition';
  liveBtn.className = 'px-2.5 py-1 rounded-md font-medium text-slate-400 hover:text-white transition';
  connStatus.textContent = 'Simulator Active';
  connStatus.className = 'font-medium text-emerald-400';
  connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse';
  document.getElementById('sim-scenario-bar').classList.remove('hidden');
  updateDashboardUI();
});

liveBtn.addEventListener('click', () => {
  state.mode = 'live';
  liveBtn.className = 'px-2.5 py-1 rounded-md font-medium bg-indigo-600 text-white shadow-sm transition';
  simBtn.className = 'px-2.5 py-1 rounded-md font-medium text-slate-400 hover:text-white transition';
  connStatus.textContent = 'Connecting Backend...';
  connStatus.className = 'font-medium text-amber-400';
  connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-amber-500 animate-pulse';
  document.getElementById('sim-scenario-bar').classList.add('hidden');
  connectToBackendWebSocket();
});

function connectToBackendWebSocket() {
  const host = window.location.host || 'localhost:8080';
  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${wsProto}//${host}/ws`;

  try {
    if (socket) socket.close();
    socket = new WebSocket(wsUrl);

    socket.onopen = () => {
      connStatus.textContent = 'Backend Live (WS)';
      connStatus.className = 'font-medium text-cyan-400';
      connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-cyan-500 animate-pulse';
      addAlert('CYBER', 'WebSocket Link Established', 'INFO', `Streaming live from ${wsUrl}`);
    };

    socket.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.sensors) Object.assign(state.sensors, payload.sensors);
        if (payload.buzzer) Object.assign(state.buzzer, payload.buzzer);
        if (payload.thresholds) Object.assign(state.thresholds, payload.thresholds);
        if (payload.cyber) Object.assign(state.cyber, payload.cyber);
        if (payload.network) Object.assign(state.network, payload.network);

        // In Live Backend mode, only plot real ESP32 hardware readings
        if (payload.source === 'esp32_live') {
          pushHistorySample(
            state.sensors.vibrationLevel,
            state.sensors.vibrationPulses,
            state.sensors.current,
            state.sensors.flameDetected,
            state.cyber.packetRate
          );
        }
        updateDashboardUI();
      } catch (e) {
        console.error('Error parsing backend payload:', e);
      }
    };

    socket.onerror = () => {
      connStatus.textContent = 'Backend Offline';
      connStatus.className = 'font-medium text-rose-400';
      connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-rose-500';
    };

    socket.onclose = () => {
      if (state.mode === 'live') {
        connStatus.textContent = 'Backend Offline';
        connStatus.className = 'font-medium text-rose-400';
        connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-rose-500';
      }
    };
  } catch (err) {
    console.warn('WebSocket error:', err);
  }
}

if (window.location.protocol.startsWith('http')) {
  liveBtn.click();
} else {
  applyScenario('normal');
  updateDashboardUI();
}
