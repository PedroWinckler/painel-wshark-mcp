const state = {
  hosts: [],
  analysis: null,
  radarAngle: 0,
  radarView: 'radar'
};

const $ = (id) => document.getElementById(id);

function showAlert(type, msg) {
  const el = $('global-alert');
  el.className = 'alert show ' + type;
  el.textContent = msg;
}

function clearAlert() {
  const el = $('global-alert');
  el.className = 'alert';
  el.textContent = '';
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function loadHealth() {
  try {
    const resp = await fetch('/api/health', { cache: 'no-store' });
    const data = await resp.json();
    const orb = $('mcp-orb');
    if (data.mcpConnected) {
      orb.classList.add('online');
      $('mcp-status').textContent = 'Conectado (' + data.toolCount + ' tools)';
    } else {
      orb.classList.remove('online');
      $('mcp-status').textContent = 'Modo Local (Radar + PCAP)';
    }
    $('mcp-detail').textContent = data.detail || '';
    if (data.primaryInterface) {
      $('side-iface').textContent = data.primaryInterface.name;
      $('side-ip').textContent = 'IPv4: ' + data.primaryInterface.ipv4;
      $('side-subnet').textContent = 'Sub-rede: ' + (data.primaryInterface.subnet || '—');
      if (!$('verify-ip').value) $('verify-ip').value = data.primaryInterface.ipv4;
    }
  } catch (e) {
    $('mcp-status').textContent = 'Servidor offline';
  }
}

async function runRadarScan(probePorts) {
  clearAlert();
  if (!$('consent-check').checked) {
    showAlert('warn', 'Marque a caixa de autorização antes de executar o Radar na rede local.');
    return;
  }
  showAlert('ok', probePorts ? 'Executando Radar Ativo (ARP + portas TCP)... aguarde.' : 'Executando Radar Passivo (tabela ARP)...');
  try {
    const resp = await fetch('/api/radar/scan?consent=true&savePcap=true&probePorts=' + (probePorts ? 'true' : 'false'), { method: 'POST' });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showAlert('err', data.error || 'Falha no Radar LAN.');
      return;
    }
    state.hosts = data.hosts || [];
    renderHostList();
    if (data.analysis) {
      applyAnalysis(data.analysis);
      showAlert('ok', 'Radar concluído: ' + state.hosts.length + ' host(s) observados e captura salva em data/captures/' + data.analysis.fileName);
    } else {
      showAlert('ok', 'Radar concluído: ' + state.hosts.length + ' host(s) encontrados.');
    }
  } catch (e) {
    showAlert('err', 'Erro de comunicação com o servidor local.');
  }
}

async function handleUpload(file) {
  if (!file) return;
  clearAlert();
  showAlert('ok', 'Analisando ' + file.name + '...');
  try {
    const resp = await fetch('/api/captures/upload?filename=' + encodeURIComponent(file.name), {
      method: 'POST',
      body: file
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showAlert('err', data.error || 'Falha ao analisar arquivo PCAP.');
      return;
    }
    applyAnalysis(data);
    showAlert('ok', 'Captura ' + file.name + ' analisada (' + data.summary.packetCount + ' pacotes).');
  } catch (e) {
    showAlert('err', 'Erro ao enviar arquivo PCAP.');
  }
}

async function verifyHost() {
  clearAlert();
  if (!$('consent-check').checked) {
    showAlert('warn', 'Marque a caixa de autorização antes de sondar um host.');
    return;
  }
  const ip = $('verify-ip').value.trim();
  const ports = $('verify-ports').value.trim();
  $('probe-results').innerHTML = '<div class="empty">Sondando portas em ' + esc(ip) + '...</div>';
  try {
    const resp = await fetch('/api/radar/verify-host?consent=true&ip=' + encodeURIComponent(ip) + '&ports=' + encodeURIComponent(ports), { method: 'POST' });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      $('probe-results').innerHTML = '<div class="empty">' + esc(data.error || 'Falha na verificação.') + '</div>';
      return;
    }
    const items = data.results || [];
    const openCount = items.filter((r) => r.open).length;
    $('probe-results').innerHTML =
      '<div class="meta">Host <b>' + esc(data.ip) + '</b> — ' + openCount + ' porta(s) aberta(s) de ' + items.length + ' testadas:</div>' +
      '<div class="probe-grid">' + items.map((r) =>
        '<span class="probe-chip ' + (r.open ? 'open' : 'closed') + '">' +
        r.port + '/' + esc(r.service) + ' · ' + (r.open ? 'ABERTA (' + r.latencyMs + 'ms)' : 'fechada') +
        '</span>'
      ).join('') + '</div>';
  } catch (e) {
    $('probe-results').innerHTML = '<div class="empty">Erro ao consultar /api/radar/verify-host.</div>';
  }
}

function applyAnalysis(data) {
  state.analysis = data;
  const s = data.summary;
  $('top-eyebrow').textContent = 'ANÁLISE REAL · ' + (data.source || 'PCAP');
  $('current-capture-pill').textContent = data.fileName;
  $('btn-download').disabled = false;

  $('kpi-packets').textContent = s.packetCount;
  $('kpi-bytes').textContent = s.totalBytes + ' bytes totais';
  $('kpi-hosts').textContent = s.hostCount;
  $('kpi-findings').textContent = s.findingCount;
  $('kpi-findings-sub').textContent = s.findingCount === 0
    ? 'nenhum alerta acionável nesta captura'
    : 'clique em um achado para validar';
  $('kpi-protocols').textContent = s.protocolCount;
  $('kpi-duration').textContent = 'duração: ' + Number(s.durationSeconds || 0).toFixed(2) + 's';

  renderTimeline(data.timeline || []);
  renderDonut(data.protocols || []);
  renderTopology(data.hosts || [], data.conversations || []);
  renderFindings(data.findings || []);
  renderPacketTable();
}

function renderHostList() {
  $('host-count-pill').textContent = state.hosts.length + ' host' + (state.hosts.length === 1 ? '' : 's');
  if (!state.hosts.length) {
    $('host-list').innerHTML = '<div class="empty">Nenhum host encontrado na tabela ARP local.</div>';
    return;
  }
  $('host-list').innerHTML = state.hosts.map((h) => {
    const ports = (h.openPorts && h.openPorts.length)
      ? '<div class="meta">Portas abertas: <span class="mono">' + h.openPorts.join(', ') + '</span></div>'
      : '';
    const badge = h.localHost
      ? '<span class="pill pill-blue">Este Host</span>'
      : h.randomizedMac
        ? '<span class="pill pill-orange">MAC Privado (U/L)</span>'
        : '<span class="pill pill-green">' + esc(h.role) + '</span>';
    return '<div class="host-item">' +
      '<div class="item-top"><strong class="mono">' + esc(h.ip) + '</strong>' + badge + '</div>' +
      '<div class="meta">MAC: <span class="mono">' + esc(h.mac || '—') + '</span> · ' + esc(h.discovery) + '</div>' +
      ports +
      '</div>';
  }).join('');
}

function renderTimeline(buckets) {
  const box = $('timeline-box');
  if (!buckets.length) {
    box.innerHTML = '<div class="empty">Sem pontos temporais nesta captura.</div>';
    return;
  }
  const maxPkt = Math.max(1, ...buckets.map((b) => b.packets));
  const w = 520, h = 195, padL = 36, padR = 16, padT = 16, padB = 28;
  const plotW = w - padL - padR, plotH = h - padT - padB;
  const step = buckets.length > 1 ? plotW / (buckets.length - 1) : plotW / 2;
  const pts = buckets.map((b, i) => ({
    x: buckets.length === 1 ? padL + plotW / 2 : padL + i * step,
    y: padT + plotH - (b.packets / maxPkt) * plotH,
    b
  }));
  const linePath = pts.map((p, i) => (i === 0 ? 'M' : 'L') + p.x.toFixed(1) + ' ' + p.y.toFixed(1)).join(' ');
  const areaPath = pts.length > 1
    ? linePath + ' L' + pts[pts.length - 1].x.toFixed(1) + ' ' + (padT + plotH) + ' L' + pts[0].x.toFixed(1) + ' ' + (padT + plotH) + ' Z'
    : '';
  const circles = pts.map((p) =>
    '<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="4.5" fill="#38bdf8"><title>' +
    esc(p.b.label) + ': ' + p.b.packets + ' pacotes (' + p.b.bytes + ' B)</title></circle>'
  ).join('');
  const labels = pts.filter((_, i) => i === 0 || i === pts.length - 1 || i % Math.max(1, Math.floor(pts.length / 5)) === 0)
    .map((p) => '<text x="' + p.x.toFixed(1) + '" y="' + (h - 6) + '" fill="#94a3b8" font-size="10" text-anchor="middle">' + esc(p.b.label) + '</text>').join('');

  box.innerHTML = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;height:195px">' +
    '<line x1="' + padL + '" y1="' + padT + '" x2="' + padL + '" y2="' + (padT + plotH) + '" stroke="#223354"/>' +
    '<line x1="' + padL + '" y1="' + (padT + plotH) + '" x2="' + (w - padR) + '" y2="' + (padT + plotH) + '" stroke="#223354"/>' +
    '<text x="' + (padL - 6) + '" y="' + (padT + 6) + '" fill="#94a3b8" font-size="10" text-anchor="end">' + maxPkt + '</text>' +
    '<text x="' + (padL - 6) + '" y="' + (padT + plotH) + '" fill="#94a3b8" font-size="10" text-anchor="end">0</text>' +
    (areaPath ? '<path d="' + areaPath + '" fill="rgba(56,189,248,0.18)"/>' : '') +
    (pts.length > 1 ? '<path d="' + linePath + '" fill="none" stroke="#38bdf8" stroke-width="2.5"/>' : '') +
    circles + labels + '</svg>';
}

function renderDonut(protocols) {
  const box = $('donut-box');
  if (!protocols.length) {
    box.innerHTML = '<div class="empty">Nenhum protocolo observado.</div>';
    return;
  }
  const colors = ['#38bdf8', '#4ade80', '#fb923c', '#a78bfa', '#f87171', '#facc15'];
  const total = protocols.reduce((s, p) => s + p.count, 0) || 1;
  const r = 56, circ = 2 * Math.PI * r;
  let offset = 0;

  const slices = protocols.slice(0, 6).map((p, i) => {
    const len = (p.count / total) * circ;
    const seg = '<circle cx="75" cy="75" r="' + r + '" fill="none" stroke="' + colors[i % colors.length] +
      '" stroke-width="20" stroke-dasharray="' + len.toFixed(2) + ' ' + circ.toFixed(2) +
      '" stroke-dashoffset="' + (-offset).toFixed(2) + '" transform="rotate(-90 75 75)"/>';
    offset += len;
    return seg;
  }).join('');

  const legend = protocols.slice(0, 6).map((p, i) =>
    '<div class="proto-row"><span><i class="proto-swatch" style="background:' + colors[i % colors.length] +
    '"></i><b>' + esc(p.name) + '</b></span><span class="meta">' + p.count + ' (' + p.percent + '%)</span></div>'
  ).join('');

  box.innerHTML = '<div class="donut-wrap">' +
    '<svg width="150" height="150" viewBox="0 0 150 150">' +
    '<circle cx="75" cy="75" r="' + r + '" fill="none" stroke="#1e293b" stroke-width="20"/>' +
    slices +
    '<text x="75" y="72" text-anchor="middle" fill="#e2e8f0" font-size="22" font-weight="800">' + protocols.length + '</text>' +
    '<text x="75" y="88" text-anchor="middle" fill="#94a3b8" font-size="10">protocolos</text>' +
    '</svg><div class="proto-legend">' + legend + '</div></div>';
}

function renderTopology(hosts, conversations) {
  const stage = $('topology-stage');
  if (!hosts.length) {
    stage.innerHTML = '<div class="empty">Nenhum host IP observado na captura.</div>';
    return;
  }
  const w = 460, h = 280, cx = w / 2, cy = h / 2, rx = 160, ry = 95;
  const topHosts = hosts.slice(0, 12);
  const pos = {};
  topHosts.forEach((host, i) => {
    const ang = (2 * Math.PI * i) / topHosts.length - Math.PI / 2;
    pos[host.ip] = {
      x: topHosts.length === 1 ? cx : cx + rx * Math.cos(ang),
      y: topHosts.length === 1 ? cy : cy + ry * Math.sin(ang)
    };
  });
  const edges = conversations.map((c) => {
    const a = pos[c.src], b = pos[c.dst];
    if (!a || !b || c.src === c.dst) return '';
    return '<line x1="' + a.x.toFixed(1) + '" y1="' + a.y.toFixed(1) + '" x2="' + b.x.toFixed(1) + '" y2="' + b.y.toFixed(1) +
      '" stroke="rgba(56,189,248,0.55)" stroke-width="' + Math.min(5, 1.5 + c.packets / 6).toFixed(1) + '"/>';
  }).join('');
  const nodes = topHosts.map((host) => {
    const p = pos[host.ip];
    return '<g><circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="15" fill="#0b1324" stroke="#4ade80" stroke-width="2.2"/>' +
      '<text x="' + p.x.toFixed(1) + '" y="' + (p.y + 4).toFixed(1) + '" text-anchor="middle" fill="#4ade80" font-size="10" font-weight="700">' + host.packets + '</text>' +
      '<text x="' + p.x.toFixed(1) + '" y="' + (p.y + 28).toFixed(1) + '" text-anchor="middle" fill="#e2e8f0" font-size="10.5" font-family="Consolas,monospace">' + esc(host.ip) + '</text></g>';
  }).join('');
  stage.innerHTML = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;height:280px">' + edges + nodes + '</svg>';
}

function renderFindings(findings) {
  const box = $('findings-list');
  if (!findings.length) {
    box.innerHTML = '<div class="empty">Nenhum alerta acionável nesta captura — isso não comprova que toda a rede esteja segura.</div>';
    return;
  }
  box.innerHTML = findings.map((f, idx) => {
    const conf = f.confidence === 'confirmed' ? 'Confirmado' : f.confidence === 'candidate' ? 'Candidato' : 'Não resolvido';
    const sevClass = (f.severity === 'critical' || f.severity === 'high') ? 'pill-red' : 'pill-orange';
    return '<div class="finding-item sev-' + esc(f.severity) + '" data-finding="' + idx + '">' +
      '<div class="item-top"><strong>' + esc(f.title) + '</strong><span class="pill ' + sevClass + '">' + esc(f.severity).toUpperCase() + '</span></div>' +
      '<div class="meta">' + esc(f.category) + ' · <b>' + conf + '</b> · <span class="mono">' + esc(f.displayFilter) + '</span></div>' +
      '</div>';
  }).join('');
  box.querySelectorAll('[data-finding]').forEach((el) => {
    el.addEventListener('click', () => openDrawer(Number(el.dataset.finding)));
  });
}

function openDrawer(idx) {
  if (!state.analysis) return;
  const f = state.analysis.findings[idx];
  if (!f) return;
  $('dr-cat').textContent = f.category;
  $('dr-title').textContent = f.title;
  $('dr-sev').textContent = f.severity.toUpperCase();
  $('dr-conf').textContent = f.confidence === 'confirmed' ? 'Confirmado nos pacotes' : f.confidence === 'candidate' ? 'Candidato — validar' : 'Não resolvido';
  $('dr-mitre').textContent = f.mitreAttack || 'Blue Team';
  $('dr-summary').textContent = f.summary;
  $('dr-evidence').innerHTML = (f.evidence || []).map((e) => '<li>' + esc(e) + '</li>').join('');
  $('dr-filter').textContent = f.displayFilter || '';
  $('dr-tshark').textContent = f.tsharkCommand || '';
  $('dr-impact').textContent = f.impact || '';
  $('dr-mitigation').innerHTML = (f.mitigation || []).map((m) => '<li>' + esc(m) + '</li>').join('');
  $('drawer-backdrop').classList.add('open');
  $('evidence-drawer').classList.add('open');
}

function closeDrawer() {
  $('drawer-backdrop').classList.remove('open');
  $('evidence-drawer').classList.remove('open');
}

function renderPacketTable() {
  const tbody = $('pkt-tbody');
  if (!state.analysis || !state.analysis.packets) return;
  const q = $('pkt-filter').value.trim().toLowerCase();
  const list = state.analysis.packets.filter((p) => {
    if (!q) return true;
    return (p.protocol + ' ' + p.src + ' ' + p.dst + ' ' + p.info + ' ' + p.payload).toLowerCase().includes(q);
  });
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Nenhum pacote corresponde ao filtro.</td></tr>';
    return;
  }
  tbody.innerHTML = list.map((p) =>
    '<tr class="pkt-row" data-frame="' + p.frame + '">' +
    '<td>#' + p.frame + '</td>' +
    '<td>T+' + Number(p.time).toFixed(3) + 's</td>' +
    '<td>' + esc(p.src) + (p.srcPort ? ':' + p.srcPort : '') + '</td>' +
    '<td>' + esc(p.dst) + (p.dstPort ? ':' + p.dstPort : '') + '</td>' +
    '<td><span class="pill pill-blue">' + esc(p.protocol) + '</span></td>' +
    '<td>' + p.length + ' B</td>' +
    '<td>' + esc(p.info) + '</td>' +
    '</tr>'
  ).join('');

  tbody.querySelectorAll('.pkt-row').forEach((row) => {
    row.addEventListener('click', () => {
      tbody.querySelectorAll('.pkt-row.selected').forEach((r) => r.classList.remove('selected'));
      row.classList.add('selected');
      const frame = Number(row.dataset.frame);
      const pkt = state.analysis.packets.find((x) => x.frame === frame);
      if (!pkt) return;
      $('pkt-detail').textContent =
        'Frame #' + pkt.frame + ' | T+' + Number(pkt.time).toFixed(4) + 's | ' + pkt.protocol + ' | ' + pkt.length + ' bytes\n' +
        'Origem -> Destino: ' + pkt.src + (pkt.srcPort ? ':' + pkt.srcPort : '') + ' -> ' + pkt.dst + (pkt.dstPort ? ':' + pkt.dstPort : '') + '\n' +
        'Info: ' + pkt.info + '\n' +
        '------------------------------------------------------------\n' +
        (pkt.payload || '(Frame sem payload textual de aplicação)');
    });
  });
}

function drawRadarFrame() {
  const canvas = $('radar-canvas');
  if (canvas && state.radarView === 'radar') {
    const ctx = canvas.getContext('2d');
    const w = canvas.width, h = canvas.height;
    const cx = w / 2, cy = h / 2, maxR = Math.min(w, h) / 2 - 22;
    ctx.clearRect(0, 0, w, h);

    [0.35, 0.68, 1.0].forEach((ratio) => {
      ctx.beginPath();
      ctx.arc(cx, cy, maxR * ratio, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.22)';
      ctx.lineWidth = 1;
      ctx.stroke();
    });

    ctx.beginPath();
    ctx.moveTo(cx - maxR, cy);
    ctx.lineTo(cx + maxR, cy);
    ctx.moveTo(cx, cy - maxR);
    ctx.lineTo(cx, cy + maxR);
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.12)';
    ctx.stroke();

    const grad = ctx.createConicGradient(state.radarAngle, cx, cy);
    grad.addColorStop(0, 'rgba(56, 189, 248, 0.32)');
    grad.addColorStop(0.16, 'rgba(56, 189, 248, 0.0)');
    grad.addColorStop(1, 'rgba(56, 189, 248, 0.0)');
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, maxR, state.radarAngle, state.radarAngle + 0.85);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(cx + Math.cos(state.radarAngle) * maxR, cy + Math.sin(state.radarAngle) * maxR);
    ctx.strokeStyle = '#38bdf8';
    ctx.lineWidth = 1.6;
    ctx.stroke();

    const hosts = state.hosts;
    hosts.forEach((host, idx) => {
      const ang = (2 * Math.PI * idx) / Math.max(1, hosts.length) - Math.PI / 2;
      let r = maxR * 0.68;
      let color = '#38bdf8';
      if (host.role && host.role.indexOf('Gateway') >= 0) {
        r = maxR * 0.35;
        color = '#4ade80';
      } else if (host.randomizedMac) {
        r = maxR * 0.94;
        color = '#fb923c';
      }
      const x = cx + Math.cos(ang) * r;
      const y = cy + Math.sin(ang) * r;
      ctx.beginPath();
      ctx.arc(x, y, 5.5, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.fillStyle = '#e2e8f0';
      ctx.font = '10px Consolas, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(host.ip, x, y + 15);
    });

    state.radarAngle = (state.radarAngle + 0.025) % (Math.PI * 2);
  }
  requestAnimationFrame(drawRadarFrame);
}

async function openLiveModal() {
  $('live-modal').classList.add('open');
  try {
    const resp = await fetch('/api/interfaces', { cache: 'no-store' });
    const data = await resp.json();
    const list = data.interfaces || [];
    $('live-iface').innerHTML = list.length
      ? list.map((i) => '<option value="' + esc(i.name) + '">' + esc(i.displayName) + ' (' + esc(i.ipv4) + ')</option>').join('')
      : '<option value="">Nenhuma interface</option>';
  } catch (e) {
    $('live-iface').innerHTML = '<option value="">Erro ao listar interfaces</option>';
  }
}

async function startLiveCapture() {
  if (!$('live-consent').checked) {
    showAlert('warn', 'Confirme a autorização dentro do modal antes de iniciar.');
    return;
  }
  const iface = $('live-iface').value;
  const dur = $('live-duration').value;
  const filter = $('live-filter').value;
  $('live-modal').classList.remove('open');
  showAlert('ok', 'Iniciando captura ao vivo via Wireshark MCP (' + dur + 's)...');
  const qs = '?consent=true&interface=' + encodeURIComponent(iface) + '&duration=' + encodeURIComponent(dur) + '&filter=' + encodeURIComponent(filter);
  const resp = await fetch('/api/live-capture' + qs, { method: 'POST' });
  const data = await resp.json();
  if (!resp.ok || !data.ok) {
    showAlert('err', data.error || 'Captura ao vivo indisponível.');
    return;
  }
  if (data.summary) applyAnalysis(data);
  showAlert('ok', 'Captura ao vivo concluída: ' + data.fileName);
}

$('btn-radar-arp').addEventListener('click', () => runRadarScan(false));
$('btn-radar-active').addEventListener('click', () => runRadarScan(true));
$('upload-input').addEventListener('change', (e) => {
  handleUpload(e.target.files[0]);
  e.target.value = '';
});
$('btn-download').addEventListener('click', () => {
  if (!state.analysis || !state.analysis.fileName) return;
  window.location.href = '/api/captures/download?file=' + encodeURIComponent(state.analysis.fileName);
});
$('btn-verify-host').addEventListener('click', verifyHost);
$('pkt-filter').addEventListener('input', renderPacketTable);
$('btn-live-open').addEventListener('click', openLiveModal);
$('btn-live-cancel').addEventListener('click', () => $('live-modal').classList.remove('open'));
$('btn-live-start').addEventListener('click', startLiveCapture);
$('btn-drawer-close').addEventListener('click', closeDrawer);
$('drawer-backdrop').addEventListener('click', closeDrawer);

$('view-radar-btn').addEventListener('click', () => {
  state.radarView = 'radar';
  $('view-radar-btn').classList.add('active');
  $('view-topo-btn').classList.remove('active');
  $('radar-canvas').classList.remove('hidden');
  $('topology-stage').classList.add('hidden');
});
$('view-topo-btn').addEventListener('click', () => {
  state.radarView = 'topo';
  $('view-topo-btn').classList.add('active');
  $('view-radar-btn').classList.remove('active');
  $('radar-canvas').classList.add('hidden');
  $('topology-stage').classList.remove('hidden');
});

document.querySelectorAll('[data-copy]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const txt = $(btn.dataset.copy).textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(txt);
    showAlert('ok', 'Copiado: ' + txt);
  });
});

loadHealth();
requestAnimationFrame(drawRadarFrame);
