/* ===== Cisco AI Firewall Auditor — Dashboard Simplificado v5.0 ===== */
'use strict';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const SEV = {
  CRITICA: { color: 'hsl(354,78%,56%)', label: 'Crítica' },
  ALTA: { color: 'hsl(27,96%,56%)', label: 'Alta' },
  MEDIA: { color: 'hsl(43,96%,58%)', label: 'Media' },
  BAJA: { color: 'hsl(165,66%,42%)', label: 'Baja' },
};
const CAT_COLORS = ['hsl(354,78%,56%)', 'hsl(27,96%,56%)', 'hsl(43,96%,58%)', 'hsl(165,66%,42%)', 'hsl(207,44%,49%)', 'hsl(266,80%,62%)', 'hsl(190,100%,42%)', 'hsl(330,70%,58%)'];
const REP_SEV_META = {
  CRITICA: ['P1 · 24 - 48 h', 'Exposición directa o bypass de controles con riesgo inminente de compromiso.'],
  ALTA: ['P2 · 7 - 14 días', 'Debilidad severa en perímetro o gestión explotable sin autenticación fuerte.'],
  MEDIA: ['P3 · 30 días', 'Brecha de defensa en profundidad, trazabilidad o reglas enmascaradas.'],
  BAJA: ['P4 · 60 días', 'Higiene de configuración, reglas obsoletas o endurecimiento preventivo.'],
};

const FINDINGS_PAGE_SIZE = 25;
const PREVIEW_PAGE_SIZE = 400;

let S = null;
let filter = { type: 'ALL', value: 'ALL' };
let searchText = '';
let domainFilter = 'ALL';
let aclFilter = 'ALL';
let currentPage = 1;
let previewState = null;

// ------------------------------------------------------------------ utilidades HTTP / UI
async function api(path, opts = {}) {
  const res = await fetch(path, opts);
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try { const j = await res.json(); if (j.detail) detail = j.detail; } catch (_) {}
    const err = new Error(detail); err.status = res.status; throw err;
  }
  return res.json();
}

function toast(msg, kind = 'err') {
  const el = $('uploadMsg');
  if (!el) return;
  el.innerHTML = `<div class="notice ${kind}">${esc(msg)}</div>`;
}

async function download(path, fallbackName) {
  try {
    const res = await fetch(path);
    if (!res.ok) {
      let d = res.statusText;
      try { d = (await res.json()).detail || d; } catch (_) {}
      throw new Error(d);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = fallbackName; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) { alert(`No se pudo descargar: ${e.message}`); }
}

function sanitizeOn() { return $('optSanitize').checked; }
function aiOn() { return $('optAI').checked; }

function updateSanBadge() {
  const b = $('sanBadge');
  const on = sanitizeOn();
  b.className = 'badge-zero' + (on ? '' : ' off');
  b.textContent = on
    ? '● Protección Zero-Leak Total activa (públicas + privadas + secretos)'
    : '● Protección desactivada (no recomendado)';
}

async function refreshStatus() {
  try {
    const st = await api('/api/status');
    $('dotBatfish').className = 'dot ' + (st.batfish.ok ? 'ok' : 'err');
    $('txtBatfish').textContent = st.batfish.ok ? 'Batfish conectado' : 'Batfish apagado';
    $('txtBatfish').title = st.batfish.detalle;
    $('dotGemini').className = 'dot ' + (st.gemini.ok ? 'ok' : 'warn');
    $('txtGemini').textContent = st.gemini.ok ? `Gemini listo · ${st.gemini.modelo}` : 'Gemini sin API key';
  } catch (e) {
    $('dotBatfish').className = 'dot err';
    $('txtBatfish').textContent = 'Backend sin respuesta';
  }
}

// ------------------------------------------------------------------ modales
function openModal(title, html) {
  $('modalTitle').textContent = title;
  $('modalBody').innerHTML = html;
  $('modalBg').classList.add('open');
}
const closeModal = () => $('modalBg').classList.remove('open');

// ------------------------------------------------------------------ auditoría
let auditInFlight = false;

async function runAudit(promiseFactory, label = 'firewall') {
  if (auditInFlight) return;
  auditInFlight = true;
  $('pickerView').hidden = true;
  $('previewView').hidden = false;
  $('previewView').innerHTML = `<div class="audit-loading" role="status" aria-live="polite">
    <span class="spinner"></span>
    <h3>Analizando ${esc(label)}…</h3>
    <p>Ejecutando sanitización Zero-Leak, verificación formal con Batfish${aiOn() ? ' y Plan de Remediación IA (Gemini)' : ''}. Esto puede demorar unos segundos.</p>
  </div>`;
  $('uploadMsg').innerHTML = '';
  const st = [...$('stages').children];
  $('stages').classList.add('active');
  let i = 0;
  st.forEach((s) => s.classList.remove('done'));
  const timer = setInterval(() => {
    st[i].classList.add('done');
    i = Math.min(i + 1, st.length - 1);
  }, 1100);
  try {
    S = await promiseFactory();
    st.forEach((s) => s.classList.add('done'));
    filter = { type: 'ALL', value: 'ALL' };
    searchText = '';
    domainFilter = 'ALL';
    aclFilter = 'ALL';
    currentPage = 1;
    showPicker(true);
    render();
    toast(
      `Auditoría completada: ${S.hostname} (${S.hallazgos.length} hallazgos`
      + (S.ia_generada ? ' · Plan IA incluido' : '')
      + ')',
      'ok'
    );
    $('results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (e) {
    showPicker(true);
    toast(e.message, 'err');
  } finally {
    auditInFlight = false;
    clearInterval(timer);
    $('stages').classList.remove('active');
  }
}

function auditFile(file) {
  if (!file) return;
  const fd = new FormData();
  fd.append('archivo', file);
  fd.append('sanitize', sanitizeOn());
  fd.append('use_ai', aiOn());
  runAudit(() => api('/api/audit', { method: 'POST', body: fd }), file.name || 'configuración');
}

function auditDemo(id) {
  runAudit(
    () => api(`/api/demo/${encodeURIComponent(id)}?sanitize=${sanitizeOn()}&use_ai=${aiOn()}`, { method: 'POST' }),
    `Laboratorio ${String(id).toUpperCase()}`
  );
}

// ------------------------------------------------------------------ vista previa pre-flight paginada
function showPicker(show) {
  $('pickerView').hidden = !show;
  $('previewView').hidden = show;
  if (show) { $('previewView').innerHTML = ''; previewState = null; }
}

async function runPreview(promiseFactory, target) {
  showPicker(false);
  $('uploadMsg').innerHTML = '';
  $('previewView').innerHTML = '<div class="empty"><span class="spinner"></span><p style="margin-top:12px">Preparando vista previa (radiografía, sanitización y sintaxis Batfish)…</p></div>';
  try {
    const data = await promiseFactory();
    previewState = { data, target, mode: 'orig', page: 1 };
    renderPreview();
  } catch (e) {
    showPicker(true);
    toast(e.message, 'err');
  }
}

function previewFile(file) {
  if (!file) return;
  const fd = new FormData();
  fd.append('archivo', file);
  fd.append('sanitize', sanitizeOn());
  runPreview(() => api('/api/preview', { method: 'POST', body: fd }), { kind: 'file', file });
}

function previewDemo(id) {
  runPreview(() => api(`/api/demo/${encodeURIComponent(id)}/preview?sanitize=${sanitizeOn()}`), { kind: 'demo', id });
}

function previewPastedText(rawText) {
  const cleaned = (rawText || '').trim();
  if (!cleaned) {
    toast('Pegá primero las líneas de Access-Lists o configuración de tu firewall.', 'warn');
    return;
  }
  const blob = new Blob([cleaned], { type: 'text/plain;charset=utf-8' });
  const file = new File([blob], 'pegado_cli.cfg', { type: 'text/plain' });
  $('cliPasteInput').value = cleaned;
  previewFile(file);
}

function cfgPageHtml(text, hl, synLines, page) {
  const allLines = text.split('\n');
  const totalLines = allLines.length;
  const totalPages = Math.max(1, Math.ceil(totalLines / PREVIEW_PAGE_SIZE));
  const safePage = Math.max(1, Math.min(page, totalPages));
  const startIdx = (safePage - 1) * PREVIEW_PAGE_SIZE;
  const endIdx = Math.min(totalLines, startIdx + PREVIEW_PAGE_SIZE);
  const rows = [];
  for (let i = startIdx; i < endIdx; i++) {
    const n = i + 1;
    const sev = hl[String(n)] || '';
    const syn = synLines.has(n) ? ' syn' : '';
    rows.push(`<div class="cl${sev ? ' hl-' + sev : ''}${syn}" data-ln="${n}"><span class="ln">${n}</span><span class="tx">${esc(allLines[i]) || ' '}</span></div>`);
  }
  return { html: rows.join(''), totalPages, safePage, startLine: startIdx + 1, endLine: endIdx, totalLines };
}

function syntaxBox(sin) {
  if (!sin.disponible) return `<div class="notice warn">ℹ️ Control de sintaxis Batfish no disponible: ${esc(sin.error)}</div>`;
  if (!sin.problemas.length) return `<div class="notice ok">✅ Batfish reconoció toda la configuración sin errores de sintaxis.</div>`;
  const items = sin.problemas.slice(0, 15).map((p) => (
    `<li><b>Línea ${esc((p.lineas || []).join(', ') || '?')}</b> · ${esc(p.tipo)}${p.linea_texto ? ` — <code>${esc(p.linea_texto)}</code>` : ''}</li>`
  )).join('');
  return `<div class="pv-syn"><b>⚠️ Batfish no reconoce ${sin.problemas.length} elemento(s) de sintaxis</b><ul>${items}</ul></div>`;
}

function guideHtml(g) {
  const cards = g.vulnerabilidades.map((v) => {
    const lns = v.lineas.join(',');
    const range = v.lineas.length > 1 ? `líneas ${v.lineas[0]}–${v.lineas[v.lineas.length - 1]}` : `línea ${v.lineas[0]}`;
    return `<div class="guide-card ${v.severidad}" role="button" tabindex="0" data-lines="${lns}">
      <div class="guide-top"><span class="badge ${v.severidad}">${v.severidad}</span><span class="guide-ln">${range}</span></div>
      <b>${esc(v.titulo)}</b>
      <p>${esc(v.explicacion)}</p>
      <div class="guide-risk">Riesgo: ${esc(v.riesgo)}</div>
    </div>`;
  }).join('');
  return `<div class="pv-guide">
    <h3>🧭 Qué vulnerabilidades inyectadas verás en este laboratorio</h3>
    <p class="meta">${esc(g.descripcion)} Haz clic en cualquier tarjeta para saltar a sus líneas.</p>
    <div class="guide-list">${cards}</div>
  </div>`;
}

function renderPreview() {
  if (!previewState) return;
  const p = previewState.data;
  const synLines = new Set((p.sintaxis.problemas || []).flatMap((i) => i.lineas || []));
  const hl = p.guia ? p.lineas_resaltadas : {};
  const text = previewState.mode === 'san' ? p.config_sanitizada : p.config_original;
  const paged = cfgPageHtml(text, hl, synLines, previewState.page);

  const ifRows = p.interfaces.map((i) => `<tr><td><code>${esc(i.nombre)}</code></td><td>${esc(i.ip || '—')}</td><td>${esc(i.descripcion || '—')}</td><td><code>${esc(i.acl_in || '—')}</code></td><td><code>${esc(i.acl_out || '—')}</code></td></tr>`).join('');
  const scopeBadge = p.es_config_completa
    ? '<span class="chip-info">Configuración completa · 4 dominios</span>'
    : '<span class="chip-info warn">Fragmento parcial · solo ACLs</span>';
  const zNote = (p.reglas_zombi && p.reglas_zombi.length)
    ? `<span class="badge MEDIA">${p.reglas_zombi.length} regla(s) zombi hitcnt=0</span>` : '';

  $('previewView').innerHTML = `<div class="pv">
    <div class="pv-head">
      <div>
        <h3>🔎 ${esc(p.hostname)} <span class="pv-file">${esc(p.archivo)} · ${esc(p.tamano_humano)} · ${p.total_lineas} líneas</span></h3>
        <div class="pv-stats">
          <span><b>${esc(p.dialecto)}</b></span>
          ${scopeBadge}
          <span><b>${p.interfaces.length}</b> interfaces</span>
          <span><b>${p.acls_activas.length}</b> ACLs activas</span>
          <span><b>${p.acls_huerfanas.length}</b> huérfanas</span>
          <span><b>${p.sanitizacion.ips_publicas}</b> IPs públicas · <b>${p.sanitizacion.ips_privadas}</b> IPs privadas · <b>${p.sanitizacion.secretos}</b> secretos a enmascarar</span>
          ${zNote}
        </div>
      </div>
      <div class="btn-row">
        <button class="btn" id="pvCancel">✕ Cancelar</button>
        <button class="btn primary" id="pvRun">▶ Iniciar auditoría completa</button>
      </div>
    </div>
    ${syntaxBox(p.sintaxis)}
    ${ifRows ? `<details class="pv-ifaces"><summary>Ver ${p.interfaces.length} interfaz(ces) detectada(s)</summary><div class="table-wrap"><table class="data"><thead><tr><th>Interfaz</th><th>IP</th><th>Descripción / nameif</th><th>ACL in</th><th>ACL out</th></tr></thead><tbody>${ifRows}</tbody></table></div></details>` : ''}
    <div class="pv-grid${p.guia ? '' : ' solo'}">
      <div class="pv-code">
        <div class="pv-bar">
          <div class="pv-seg" role="group">
            <button type="button" class="${previewState.mode === 'orig' ? 'on' : ''}" id="pvModeOrig">Original</button>
            <button type="button" class="${previewState.mode === 'san' ? 'on' : ''}" id="pvModeSan">Sanitizada (Zero-Leak)</button>
          </div>
          <span class="meta">Líneas ${paged.startLine}–${paged.endLine} de ${paged.totalLines}</span>
          <div class="pv-page-ctl">
            <button type="button" class="btn sm" id="pvPrev" ${paged.safePage <= 1 ? 'disabled' : ''}>◀</button>
            <span>Pág. ${paged.safePage}/${paged.totalPages}</span>
            <button type="button" class="btn sm" id="pvNext" ${paged.safePage >= paged.totalPages ? 'disabled' : ''}>▶</button>
          </div>
        </div>
        <div class="cfg-view" id="pvCfg">${paged.html}</div>
      </div>
      ${p.guia ? guideHtml(p.guia) : ''}
    </div>
  </div>`;

  $('pvCancel').onclick = () => showPicker(true);
  $('pvRun').onclick = () => {
    if (!previewState) return;
    const t = previewState.target;
    previewState = null;
    if (t.kind === 'demo') auditDemo(t.id); else auditFile(t.file);
  };
  $('pvModeOrig').onclick = () => { previewState.mode = 'orig'; renderPreview(); };
  $('pvModeSan').onclick = () => { previewState.mode = 'san'; renderPreview(); };
  $('pvPrev').onclick = () => { previewState.page = Math.max(1, previewState.page - 1); renderPreview(); };
  $('pvNext').onclick = () => { previewState.page += 1; renderPreview(); };

  $('previewView').querySelectorAll('.guide-card').forEach((card) => {
    const jump = () => {
      const lines = card.dataset.lines.split(',').map(Number);
      previewState.page = Math.ceil(lines[0] / PREVIEW_PAGE_SIZE);
      renderPreview();
      const box = $('pvCfg');
      lines.forEach((n) => {
        const row = box.querySelector(`[data-ln="${n}"]`);
        if (row) { row.classList.add('focus'); setTimeout(() => row.classList.remove('focus'), 1900); }
      });
      const first = box.querySelector(`[data-ln="${lines[0]}"]`);
      if (first) box.scrollTo({ top: Math.max(0, first.offsetTop - 90), behavior: 'smooth' });
    };
    card.onclick = jump;
    card.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); jump(); } };
  });
}

function setupUpload() {
  const dz = $('dropzone'), input = $('fileInput');
  dz.onclick = () => input.click();
  dz.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') input.click(); };
  input.onchange = () => { previewFile(input.files[0]); input.value = ''; };
  ['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
  dz.addEventListener('drop', (e) => previewFile(e.dataTransfer.files[0]));
  $('optSanitize').onchange = updateSanBadge;
  updateSanBadge();

  $('btnPastePreview').onclick = () => previewPastedText($('cliPasteInput').value);
  $('btnPasteClear').onclick = () => { $('cliPasteInput').value = ''; $('uploadMsg').innerHTML = ''; };
  $('cliPasteInput').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); previewPastedText($('cliPasteInput').value); }
  });

  document.addEventListener('paste', (e) => {
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if (e.clipboardData) {
      const txt = e.clipboardData.getData('text/plain');
      if (txt && txt.trim()) { e.preventDefault(); previewPastedText(txt); }
    }
  });

  api('/api/demos').then((demos) => {
    const box = $('demoButtons');
    box.innerHTML = '<span class="meta" style="align-self:center">Probar con laboratorio demo:</span>';
    demos.forEach((d) => {
      const b = document.createElement('button');
      b.className = 'btn sm';
      b.textContent = `👁️ ${d.etiqueta}`;
      b.onclick = () => previewDemo(d.id);
      box.appendChild(b);
    });
  }).catch(() => {});
}

// ------------------------------------------------------------------ render principal
function render() {
  $('results').classList.add('visible');
  const r = S.resumen;
  $('hostName').textContent = `${S.hostname} · ${S.dialecto}`;
  const scopeTxt = S.es_config_completa ? 'Configuración completa (4 dominios)' : 'Fragmento parcial de ACLs';
  $('hostMeta').textContent = `${S.archivo} · ${scopeTxt} · ${S.sanitizacion.ips_publicas} IPs públicas, ${S.sanitizacion.ips_privadas} IPs privadas y ${S.sanitizacion.secretos} secretos enmascarados`;
  $('execSummary').textContent = r.resumen_gerencial;

  gauge('gaugeNow', 'Postura actual', r.score_seguridad_actual, r.score_seguridad_actual < 40 ? 'var(--crit)' : r.score_seguridad_actual < 70 ? 'var(--med)' : 'var(--ok)');
  const gain = r.score_seguridad_proyectado - r.score_seguridad_actual;
  gauge('gaugeProj', 'Postura proyectada', r.score_seguridad_proyectado, 'var(--ok)', gain > 0 ? `+${gain} pts` : '');

  renderKpiAlerts();
  renderAiAdvisory();
  renderDonuts();
  populateFilterSelects();
  renderFindings();
  updateNavCounts();
  renderReport();
  Tabs.show('hallazgos', false);
}

function gauge(id, label, score, color, gain = '') {
  const rad = 52, circ = 2 * Math.PI * rad, off = circ * (1 - score / 100);
  $(id).innerHTML = `
    <div class="gauge-wrap">
      <svg viewBox="0 0 130 130" aria-label="${esc(label)}: ${score} de 100">
        <circle cx="65" cy="65" r="${rad}" fill="none" class="gauge-track" stroke-width="10"/>
        <circle cx="65" cy="65" r="${rad}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"
          stroke-dasharray="${circ}" stroke-dashoffset="${off}" transform="rotate(-90 65 65)"/>
        <text x="65" y="64" text-anchor="middle" fill="${color}" class="gauge-num">${score}</text>
        <text x="65" y="83" text-anchor="middle" class="gauge-max">/100</text>
      </svg>
    </div>
    <div class="gauge-caption">
      <div class="lbl">${esc(label)}</div>
      ${gain ? `<div class="gain">${esc(gain)}</div>` : ''}
    </div>`;
}

function renderKpiAlerts() {
  const shadowCount = (S.matematicos || []).length;
  const critShadowCount = (S.matematicos || []).filter((m) => m.tipo === 'CRITICAL_SHADOWING').length;
  const zombieCount = (S.zombis || []).length;
  const portCount = (S.exposiciones_puertos || []).length;

  $('kpiAlerts').innerHTML = `
    <button type="button" class="kpi-card ${shadowCount ? 'crit' : 'ok'}" id="kpiShadow">
      <div class="kpi-icon">🔀</div>
      <div>
        <div class="kpi-val">${shadowCount}</div>
        <div class="kpi-lbl">Reglas Shadowing / Redundantes</div>
        <div class="kpi-sub">${critShadowCount ? `${critShadowCount} crítica(s) Permit sobre Deny` : 'Batfish filterLineReachability'}</div>
      </div>
    </button>
    <button type="button" class="kpi-card ${zombieCount ? 'warn' : 'ok'}" id="kpiZombies">
      <div class="kpi-icon">🧟</div>
      <div>
        <div class="kpi-val">${zombieCount}</div>
        <div class="kpi-lbl">Reglas Zombis (hitcnt=0)</div>
        <div class="kpi-sub">Candidatas seguras a depuración TCAM</div>
      </div>
    </button>
    <button type="button" class="kpi-card ${portCount ? 'crit' : 'ok'}" id="kpiPorts">
      <div class="kpi-icon">🚪</div>
      <div>
        <div class="kpi-val">${portCount}</div>
        <div class="kpi-lbl">Puertos Críticos Abiertos (WAN)</div>
        <div class="kpi-sub">${portCount ? 'Confirmados formalmente por Batfish' : 'Sin exposiciones críticas detectadas'}</div>
      </div>
    </button>
  `;

  $('kpiShadow').onclick = () => { setSearchFilter('shadow'); };
  $('kpiZombies').onclick = () => { setSearchFilter('zombi'); };
  $('kpiPorts').onclick = () => { setSearchFilter('puertos críticos abiertos'); };
}

function setSearchFilter(term) {
  filter = { type: 'ALL', value: 'ALL' };
  domainFilter = 'ALL';
  aclFilter = 'ALL';
  searchText = term;
  currentPage = 1;
  $('searchFindings').value = term;
  $('filterDomain').value = 'ALL';
  $('filterAcl').value = 'ALL';
  renderFindings();
  $('findings').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderAiAdvisory() {
  const box = $('aiAdvisoryBox');
  const ai = S.analisis_ia;
  if (!ai) {
    box.hidden = true;
    box.innerHTML = '';
    return;
  }
  box.hidden = false;
  const prios = (ai.que_atacar_primero || []).slice(0, 6).map((p) => `
    <tr>
      <td><b>#${p.orden}</b></td>
      <td><code>${esc(p.id_hallazgo)}</code></td>
      <td><span class="sla-pill">${esc(p.prioridad_sla)}</span>${p.es_quick_win ? ' <span class="qw-pill">⚡ Quick Win</span>' : ''}</td>
      <td><b>${esc(p.titulo)}</b></td>
      <td>${esc(p.accion_consola)}</td>
    </tr>
  `).join('');

  const fases = (ai.plan_remediacion_fases || []).map((f) => `
    <div class="ai-phase">
      <div class="ai-phase-head"><b>${esc(f.fase)}</b><span class="sla-pill">${esc(f.sla)}</span></div>
      <p>${esc(f.objetivo)}</p>
      <small>${(f.hallazgos_ids || []).length ? `Hallazgos: ${f.hallazgos_ids.map((id) => esc(id)).join(', ')}` : 'Según inventario'}</small>
    </div>
  `).join('');

  box.innerHTML = `<article class="card ai-panel">
    <div class="ai-head">
      <div>
        <h2>🧠 Conclusión Ejecutiva y Plan de Remediación IA</h2>
        <span class="meta">${(ai.marcos_aplicados || []).map(esc).join(' · ')}</span>
      </div>
      <button type="button" class="btn sm primary" id="btnGotoReport">Ver plan completo en Reporte →</button>
    </div>
    <p class="ai-conclusion">${esc(ai.conclusion_ejecutiva)}</p>
    ${prios ? `<h3 class="ai-sub">🎯 Qué vulnerabilidades atacar primero</h3>
      <div class="table-wrap"><table class="data"><thead><tr><th>#</th><th>ID</th><th>SLA</th><th>Vulnerabilidad</th><th>Acción en consola</th></tr></thead><tbody>${prios}</tbody></table></div>` : ''}
    ${fases ? `<h3 class="ai-sub">🗓️ Plan de remediación en 4 fases</h3><div class="ai-phases">${fases}</div>` : ''}
  </article>`;
  $('btnGotoReport').onclick = () => Tabs.show('reporte');
}

function renderDonuts() {
  const sev = S.distribucion.severidad || {};
  const sevData = Object.keys(SEV).filter((k) => sev[k]).map((k) => ({ label: SEV[k].label, value: sev[k], color: SEV[k].color, key: k }));
  donut('donutSev', sevData, 'SEV');

  const vecSource = S.distribucion.vector || S.distribucion.categoria || {};
  const vecEntries = Object.entries(vecSource).sort((a, b) => b[1] - a[1]);
  const vecData = vecEntries.map(([k, v], i) => ({ label: k, value: v, color: CAT_COLORS[i % CAT_COLORS.length], key: k }));
  donut('donutCat', vecData, S.distribucion.vector ? 'VEC' : 'CAT');
}

function donut(containerId, data, kind) {
  const total = data.reduce((a, b) => a + b.value, 0);
  if (!total) { $(containerId).innerHTML = '<div class="empty">Sin hallazgos para graficar.</div>'; return; }
  const r = 64, circ = 2 * Math.PI * r;
  let acc = 0;
  const arcs = data.map((d) => {
    const len = (d.value / total) * circ;
    const el = `<circle class="arc" cx="85" cy="85" r="${r}" fill="none" stroke="${d.color}" stroke-width="26"
      stroke-dasharray="${len} ${circ - len}" stroke-dashoffset="${-acc}" data-key="${esc(d.key)}"/>`;
    acc += len; return el;
  }).join('');
  const legend = data.map((d) => {
    const pct = ((d.value / total) * 100).toFixed(1);
    return `<div class="legend-item" role="button" tabindex="0" data-key="${esc(d.key)}">
      <i style="background:${d.color}"></i>
      <span class="leg-name" title="${esc(d.label)}">${esc(d.label)}</span> <em class="leg-cnt">${d.value}</em> <em class="leg-sep">·</em> <em class="leg-pct">${pct}%</em>
    </div>`;
  }).join('');
  $(containerId).innerHTML = `
    <div class="donut-wrap">
      <svg viewBox="0 0 170 170">${arcs}</svg>
      <div class="donut-center"><b>${total}</b><span>HALLAZGOS</span></div>
    </div>
    <div class="legend">${legend}</div>`;
  const root = $(containerId);
  const wrap = root.querySelector('.donut-wrap');
  const setHi = (key) => {
    wrap.classList.toggle('dim', Boolean(key));
    root.querySelectorAll('.arc, .legend-item').forEach((el) => {
      el.classList.toggle('hi', Boolean(key) && el.dataset.key === key);
    });
  };
  const activate = (key) => {
    filter = (filter.type === kind && filter.value === key) ? { type: 'ALL', value: 'ALL' } : { type: kind, value: key };
    currentPage = 1;
    renderFindings();
    $('findings').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };
  root.querySelectorAll('.arc, .legend-item').forEach((el) => {
    el.onmouseenter = () => setHi(el.dataset.key);
    el.onmouseleave = () => setHi('');
    el.onclick = () => activate(el.dataset.key);
    el.onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); activate(el.dataset.key); } };
  });
}

function populateFilterSelects() {
  const aclSel = $('filterAcl');
  const acls = [...new Set(S.hallazgos.map((h) => h.acl_o_componente))].sort();
  aclSel.innerHTML = '<option value="ALL">Todas las ACLs / componentes</option>' + acls.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join('');
  aclSel.value = aclFilter;
  $('filterDomain').value = domainFilter;
  $('searchFindings').value = searchText;
}

function filteredFindings() {
  const q = searchText.trim().toLowerCase();
  return S.hallazgos.filter((h) => {
    if (filter.type === 'SEV' && h.severidad !== filter.value) return false;
    if (filter.type === 'VEC' && h.vector !== filter.value) return false;
    if (filter.type === 'CAT' && h.categoria_problema !== filter.value) return false;
    if (domainFilter !== 'ALL' && h.dominio !== domainFilter) return false;
    if (aclFilter !== 'ALL' && h.acl_o_componente !== aclFilter) return false;
    if (q) {
      const hay = `${h.id_hallazgo} ${h.acl_o_componente} ${h.categoria_problema} ${h.linea_o_regla_afectada} ${h.punto_critico_error}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function collisionRows(h) {
  if (!h.desglose_visual || !h.desglose_visual.length) return '';
  const rows = h.desglose_visual.map((d) => `<tr>
    <td><b>${esc(d.rol)}</b></td><td><code>${esc(d.secuencia)}</code></td>
    <td class="act-${/permit/i.test(d.accion) ? 'permit' : 'deny'}">${esc(d.accion.toUpperCase())}</td>
    <td>${esc(d.protocolo)}</td><td><code>${esc(d.origen)}</code></td><td><code>${esc(d.destino)}</code></td>
    <td><code>${esc(d.puerto)}</code></td><td>${esc(d.estado_flujo)}</td></tr>`).join('');
  return `<div class="table-wrap"><table class="data"><thead><tr><th>Rol</th><th>Línea</th><th>Acción</th><th>Proto</th><th>Origen</th><th>Destino</th><th>Puerto</th><th>Estado</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function shortImpact(val) {
  const m = String(val || '').match(/^(NULO|BAJO|MEDIO|ALTO)/i);
  return m ? m[1].toUpperCase() : String(val || 'N/D');
}

function findingCard(h) {
  const ctrls = (h.controles_normativos || []).map((c) => `<li>${esc(c)}</li>`).join('');
  const hasMultiRows = (h.desglose_visual || []).length > 1;
  const tableHtml = collisionRows(h);
  const imp = shortImpact(h.nivel_impacto_operativo);
  const extraCount = (h.controles_normativos || []).length;
  return `<article class="card finding ${h.severidad}">
    <div class="finding-top">
      <div class="finding-top-left">
        <span class="sev ${h.severidad}">${h.severidad}</span>
        <span class="chip-info">${esc(h.dominio)}</span>
        <h3 class="finding-title">${esc(h.categoria_problema)}</h3>
      </div>
      <div class="finding-top-right">
        ${h.confirmado_por_batfish ? '<span class="badge-bf">✓ Batfish</span>' : ''}
        <span class="imp-pill imp-${imp}">Impacto: ${imp}</span>
        <span class="finding-meta">${esc(h.acl_o_componente)} · ${esc(h.id_hallazgo)}</span>
      </div>
    </div>
    <div class="finding-content">
      <div class="evidence-strip">
        <span class="ev-lbl">Evidencia</span>
        <code>${esc(h.linea_o_regla_afectada)}</code>
      </div>
      ${hasMultiRows ? tableHtml : ''}
      ${h.punto_critico_error ? `<div class="critical-point">⚠️ <b>Punto crítico:</b> ${esc(h.punto_critico_error)}</div>` : ''}
      ${h.accion_recomendada_consola ? `<div class="console-action-box"><b>🛠️ Acción recomendada en consola</b><p>${esc(h.accion_recomendada_consola)}</p></div>` : ''}
      <details class="finding-more">
        <summary>Ver detalle técnico, Blast Radius y controles normativos (${extraCount})</summary>
        <div class="finding-more-body">
          ${!hasMultiRows && tableHtml ? tableHtml : ''}
          <div class="grid-2">
            <div class="fm-box"><div class="block-label">Diagnóstico técnico</div><p>${esc(h.diagnostico_tecnico)}</p></div>
            <div class="fm-box"><div class="block-label">Blast Radius · ${esc(h.nivel_impacto_operativo)}</div><p>${esc(h.analisis_blast_radius)}</p></div>
          </div>
          ${h.criterio_arquitectonico_ia ? `<div class="arch-box"><div class="arch-head"><span class="arch-dir">🧭 ${esc(h.sentido_flujo_zonas || 'Contexto de zonas')}</span></div><p class="arch-body">${esc(h.criterio_arquitectonico_ia)}</p></div>` : ''}
          ${ctrls ? `<div><div class="block-label">Controles normativos incumplidos</div><ul class="ctrl-list">${ctrls}</ul></div>` : ''}
        </div>
      </details>
    </div>
  </article>`;
}

function renderPager(elId, total, page, totalPages) {
  const el = $(elId);
  if (total <= FINDINGS_PAGE_SIZE) { el.innerHTML = total ? `<span class="meta">Mostrando ${total} hallazgo(s)</span>` : ''; return; }
  const start = (page - 1) * FINDINGS_PAGE_SIZE + 1;
  const end = Math.min(total, page * FINDINGS_PAGE_SIZE);
  el.innerHTML = `
    <span class="meta">Mostrando <b>${start}–${end}</b> de <b>${total}</b> hallazgos</span>
    <div class="btn-row">
      <button type="button" class="btn sm" data-pg="${page - 1}" ${page <= 1 ? 'disabled' : ''}>◀ Anterior</button>
      <span class="meta" style="align-self:center">Página ${page} / ${totalPages}</span>
      <button type="button" class="btn sm" data-pg="${page + 1}" ${page >= totalPages ? 'disabled' : ''}>Siguiente ▶</button>
    </div>`;
  el.querySelectorAll('button[data-pg]').forEach((b) => {
    b.onclick = () => {
      currentPage = Number(b.dataset.pg);
      renderFindings();
      $('findings').scrollIntoView({ behavior: 'smooth', block: 'start' });
    };
  });
}

function renderFindings() {
  const notice = $('aiNotice');
  if (S.error_ia) {
    notice.innerHTML = `<div class="notice warn">ℹ️ ${esc(S.error_ia)}</div>`;
  } else if (S.ia_generada) {
    notice.innerHTML = `<div class="notice ok">✨ Análisis completo: vulnerabilidades verificadas por Batfish + motor 4 dominios, con Conclusión y Plan de Remediación de IA incluidos.</div>`;
  } else {
    notice.innerHTML = '';
  }

  const chips = [`<button class="chip ${filter.type === 'ALL' ? 'on' : ''}" data-t="ALL" data-v="ALL">Todos (${S.hallazgos.length})</button>`];
  Object.keys(SEV).forEach((k) => {
    const n = S.distribucion.severidad[k] || 0;
    if (n) chips.push(`<button class="chip ${filter.type === 'SEV' && filter.value === k ? 'on' : ''}" data-t="SEV" data-v="${k}">${SEV[k].label} (${n})</button>`);
  });
  if (filter.type === 'CAT' || filter.type === 'VEC') {
    chips.push(`<button class="chip on" data-t="ALL" data-v="ALL">✕ ${esc(filter.value)}</button>`);
  }
  $('filters').innerHTML = chips.join('');
  $('filters').querySelectorAll('.chip').forEach((c) => {
    c.onclick = () => { filter = { type: c.dataset.t, value: c.dataset.v }; currentPage = 1; renderFindings(); };
  });

  const list = filteredFindings();
  const totalPages = Math.max(1, Math.ceil(list.length / FINDINGS_PAGE_SIZE));
  currentPage = Math.max(1, Math.min(currentPage, totalPages));
  const slice = list.slice((currentPage - 1) * FINDINGS_PAGE_SIZE, currentPage * FINDINGS_PAGE_SIZE);

  renderPager('findingsPagerTop', list.length, currentPage, totalPages);
  renderPager('findingsPagerBottom', list.length, currentPage, totalPages);
  $('findings').innerHTML = slice.length
    ? slice.map(findingCard).join('')
    : '<div class="empty">Ningún hallazgo coincide con los filtros actuales.</div>';
}

// ------------------------------------------------------------------ modal sanitización
async function showSanitization() {
  openModal('Reemplazos de sanitización Zero-Leak Total', '<div class="empty"><span class="spinner"></span></div>');
  try {
    const d = await api(`/api/session/${S.id}/sanitization`);
    const rows = d.reemplazos.slice(0, 300).map((r) => `<tr><td>${esc(r.tipo)}</td><td><code>${esc(r.original)}</code></td><td><code>${esc(r.reemplazo)}</code></td><td>${r.ocurrencias}</td></tr>`).join('');
    const diffRows = d.diff.map((l) => `<tr><td><code>${l.linea}</code></td><td><code>${esc(l.original)}</code></td><td><code>${esc(l.sanitizado)}</code></td></tr>`).join('');
    openModal(
      'Reemplazos de sanitización Zero-Leak Total',
      `${d.activa ? '<div class="notice ok">Sanitización activa: ninguna IP real (pública ni privada) ni secreto sale hacia Gemini.</div>' : '<div class="notice warn">La sanitización estuvo desactivada en esta auditoría.</div>'}
      <div class="stat-row">
        <div class="stat"><b>${d.total_ips_publicas}</b><span>IPs públicas (RFC 5737/2544)</span></div>
        <div class="stat"><b>${d.total_ips_privadas}</b><span>IPs privadas (RFC 6598)</span></div>
        <div class="stat"><b>${d.total_secretos}</b><span>Secretos redaccionados</span></div>
        <div class="stat"><b>${d.lineas_modificadas}</b><span>Líneas modificadas</span></div>
      </div>
      <div class="block-label" style="margin-top:12px">Tabla de mapeo local${d.reemplazos.length > 300 ? ` (mostrando 300 de ${d.reemplazos.length})` : ''}</div>
      <div class="table-wrap"><table class="data"><thead><tr><th>Tipo</th><th>Original (enmascarado si es secreto)</th><th>Sintético / Token</th><th>Apariciones</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="empty">Sin reemplazos</td></tr>'}</tbody></table></div>
      <div class="block-label" style="margin-top:16px">Comparativa línea a línea${d.diff_truncado ? ` (primeras 500 de ${d.lineas_modificadas} líneas modificadas)` : ''}</div>
      <div class="table-wrap"><table class="data"><thead><tr><th>#</th><th>Original</th><th>Sanitizado</th></tr></thead><tbody>${diffRows || '<tr><td colspan="3" class="empty">Sin cambios</td></tr>'}</tbody></table></div>`
    );
  } catch (e) { openModal('Error', `<div class="notice err">${esc(e.message)}</div>`); }
}

// ------------------------------------------------------------------ pestañas (2 pestañas)
const TAB_IDS = ['hallazgos', 'reporte'];
const Tabs = {
  current: 'hallazgos',
  show(id, scroll = true) {
    if (!TAB_IDS.includes(id)) return;
    this.current = id;
    document.querySelectorAll('.mainnav-btn').forEach((b) => {
      const on = b.dataset.tab === id;
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', on);
      b.tabIndex = on ? 0 : -1;
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.dataset.tab === id));
    if (scroll) $('mainNav').scrollIntoView({ behavior: 'smooth', block: 'start' });
  },
  init() {
    $('mainNav').addEventListener('click', (e) => {
      const b = e.target.closest('.mainnav-btn');
      if (b) this.show(b.dataset.tab);
    });
  },
};

function updateNavCounts() {
  $('cntFindings').textContent = S.hallazgos.length ? S.hallazgos.length : '';
}

// ------------------------------------------------------------------ visor de reporte ejecutivo
function maturityLabel(score) {
  if (score < 40) return { text: 'CRÍTICA / VULNERABLE', cls: 'CRITICA' };
  if (score < 70) return { text: 'MODERADA / CON BRECHAS', cls: 'MEDIA' };
  if (score < 90) return { text: 'ROBUSTA / CONTROLADA', cls: 'BAJA' };
  return { text: 'ÓPTIMA / HARDENED', cls: 'BAJA' };
}

function repDonutSvg(items) {
  const total = items.reduce((a, x) => a + x.v, 0) || 1;
  const r = 46, c = 2 * Math.PI * r;
  let off = 0;
  const segs = items.map((x) => {
    const len = (x.v / total) * c;
    const s = `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${x.color}" stroke-width="20" stroke-dasharray="${len} ${c}" stroke-dashoffset="${-off}" transform="rotate(-90 60 60)"/>`;
    off += len; return s;
  }).join('');
  return `<svg class="rep-donut-svg" viewBox="0 0 120 120" width="128" height="128">${segs}<text x="60" y="58" text-anchor="middle" font-size="22" font-weight="700" fill="currentColor">${total}</text><text x="60" y="73" text-anchor="middle" font-size="8.5" fill="currentColor" opacity=".6">HALLAZGOS</text></svg>`;
}

function printReport() {
  Tabs.show('reporte', false);
  document.body.classList.add('print-report');
  window.addEventListener('afterprint', () => document.body.classList.remove('print-report'), { once: true });
  window.print();
}

function renderReport() {
  const host = $('reportView');
  const r = S.resumen;
  const t = S.topologia || {};
  const today = new Date().toISOString().slice(0, 10);
  const gain = r.score_seguridad_proyectado - r.score_seguridad_actual;
  const mNow = maturityLabel(r.score_seguridad_actual);
  const mProj = maturityLabel(r.score_seguridad_proyectado);
  const byId = Object.fromEntries(S.hallazgos.map((h) => [h.id_hallazgo, h]));
  const ordered = (S.prioridades || []).map((p) => ({ p, h: byId[p.id] })).filter((x) => x.h);
  const total = S.hallazgos.length || 1;
  const sevCounts = S.distribucion.severidad || {};

  const sevRows = ['CRITICA', 'ALTA', 'MEDIA', 'BAJA'].map((k) => {
    const n = sevCounts[k] || 0;
    const [sla, desc] = REP_SEV_META[k];
    return `<tr><td><span class="badge ${k}">${k}</span></td><td><b>${n}</b></td><td>${((n * 100) / total).toFixed(1)}%</td><td>${sla}</td><td>${esc(desc)}</td></tr>`;
  }).join('');

  const sevData = ['CRITICA', 'ALTA', 'MEDIA', 'BAJA'].filter((k) => sevCounts[k]).map((k) => ({ label: SEV[k].label, v: sevCounts[k], color: SEV[k].color }));
  const vecMap = S.distribucion.vector || S.distribucion.categoria || {};
  const catData = Object.entries(vecMap).sort((a, b) => b[1] - a[1]).map(([k, v], i) => ({ label: k, v, color: CAT_COLORS[i % CAT_COLORS.length] }));
  const leg = (items) => `<div class="rep-donut-leg">${items.map((x) => `<div class="rep-leg-row"><i style="background:${x.color}"></i><span class="leg-name" title="${esc(x.label)}">${esc(x.label)}</span> <em class="leg-cnt">${x.v}</em> <em class="leg-sep">·</em> <em class="leg-pct">${((x.v * 100) / total).toFixed(1)}%</em></div>`).join('')}</div>`;

  const ifRows = Object.entries(t.interfaces || {}).map(([n, i]) => (
    `<tr><td><code>${esc(n)}</code></td><td>${esc(i.descripcion || 'N/D')}</td><td><code>${esc(i.ip_address || 'N/D')}</code></td><td><code>${esc(i.mascara || 'N/D')}</code></td><td><code>${esc(i.acl_in || '-')}</code></td><td><code>${esc(i.acl_out || '-')}</code></td></tr>`
  )).join('');

  const ai = S.analisis_ia;
  const aiSec = ai ? `<section class="card rep-sec" id="rep-ai">
    <h2 class="rep-h1">2. Conclusión Ejecutiva y Plan de Remediación IA</h2>
    <p class="meta">Marcos aplicados: ${(ai.marcos_aplicados || []).map(esc).join(' · ')}</p>
    <div class="rep-nbox"><div class="block-label">Conclusión ejecutiva de riesgo real</div>${esc(ai.conclusion_ejecutiva)}</div>
    ${(ai.vectores_ataque_principales || []).length ? `<h3 class="rep-h2">2.1 Vectores de compromiso principales</h3><ul class="ctrl-list">${ai.vectores_ataque_principales.map((v) => `<li>${esc(v)}</li>`).join('')}</ul>` : ''}
    ${(ai.que_atacar_primero || []).length ? `<h3 class="rep-h2">2.2 Qué vulnerabilidades atacar primero</h3>
      <div class="table-wrap"><table class="data rep-table"><thead><tr><th>#</th><th>ID</th><th>SLA</th><th>Vulnerabilidad</th><th>Justificación de riesgo</th><th>Acción en consola</th></tr></thead><tbody>
      ${ai.que_atacar_primero.map((p) => `<tr><td><b>${p.orden}</b></td><td><code>${esc(p.id_hallazgo)}</code></td><td><b>${esc(p.prioridad_sla)}</b>${p.es_quick_win ? ' · ⚡ QW' : ''}</td><td>${esc(p.titulo)}</td><td>${esc(p.justificacion_riesgo)}</td><td>${esc(p.accion_consola)}</td></tr>`).join('')}
      </tbody></table></div>` : ''}
    ${(ai.plan_remediacion_fases || []).length ? `<h3 class="rep-h2">2.3 Plan de remediación en 4 fases (SLAs)</h3>
      ${ai.plan_remediacion_fases.map((f) => `<div class="rep-nbox" style="margin-bottom:10px">
        <div class="ai-phase-head"><b>${esc(f.fase)}</b><span class="sla-pill">${esc(f.sla)}</span></div>
        <p>${esc(f.objetivo)}</p>
        <p class="meta"><b>Hallazgos:</b> ${(f.hallazgos_ids || []).join(', ') || 'Según inventario'}</p>
        ${(f.acciones_clave || []).length ? `<p><b>Acciones clave:</b> ${f.acciones_clave.map(esc).join(' · ')}</p>` : ''}
        ${(f.controles_compensatorios || []).length ? `<p><b>Controles compensatorios:</b> ${f.controles_compensatorios.map(esc).join(' · ')}</p>` : ''}
        ${(f.verificacion_post_cambio || []).length ? `<p><b>Verificación post-cambio:</b> ${f.verificacion_post_cambio.map(esc).join(' · ')}</p>` : ''}
      </div>`).join('')}` : ''}
  </section>` : '';

  const secOff = ai ? 3 : 2;
  const prioRows = ordered.map(({ p }) => `<tr><td><b>${p.posicion}</b></td><td><code>${esc(p.id)}</code></td><td>${esc(p.dominio)}</td><td><span class="badge ${p.severidad}">${p.severidad}</span></td><td><code>${esc(p.acl)}</code></td><td>${esc(p.categoria)}</td><td>${esc(p.impacto)}${p.quick_win ? ' · QW' : ''}</td></tr>`).join('');

  const cards = ordered.slice(0, 60).map(({ p, h }) => `<article class="card rep-finding">
    <div class="rep-fbanner ${h.severidad}"><span class="rep-fnum">#${p.posicion}</span><span class="rep-fid">${esc(h.id_hallazgo)}</span><h3 class="rep-ftitle">${esc(h.categoria_problema)}</h3><span class="rep-fsev">${h.severidad}</span></div>
    <div class="rep-fbody">
      <div class="rep-fmeta">
        <div><span>Componente</span><b>${esc(h.acl_o_componente)}</b></div>
        <div><span>Dominio</span><b>${esc(h.dominio)}</b></div>
        <div><span>Verificación</span><b>${h.confirmado_por_batfish ? 'Batfish Formal' : 'Determinístico'}</b></div>
        <div><span>Riesgo operativo</span><b>${esc(p.impacto)}</b></div>
      </div>
      <div class="evidence-strip" style="margin-bottom:12px">
        <span class="ev-lbl">Evidencia</span>
        <code>${esc(h.linea_o_regla_afectada)}</code>
      </div>
      ${collisionRows(h)}
      ${h.punto_critico_error ? `<div class="critical-point">⚠️ <b>Punto crítico:</b> ${esc(h.punto_critico_error)}</div>` : ''}
      <div class="rep-narrative-grid">
        <div class="rep-nbox"><div class="block-label">Diagnóstico técnico</div>${esc(h.diagnostico_tecnico)}</div>
        <div class="rep-nbox"><div class="block-label">Blast Radius</div>${esc(h.analisis_blast_radius)}</div>
        ${h.accion_recomendada_consola ? `<div class="console-action-box"><b>🛠️ Acción recomendada en consola (sin CLI)</b><p>${esc(h.accion_recomendada_consola)}</p></div>` : ''}
      </div>
    </div>
  </article>`).join('');

  host.innerHTML = `<div class="report-doc" id="reportDoc">
    <div class="rep-actions">
      <span class="meta">Informe ejecutivo · ${esc(S.hostname)}</span>
      <span style="flex:1"></span>
      <label class="switch-inline"><input type="checkbox" id="repPaper"> Vista papel (A4)</label>
      <button class="btn sm" id="repPrint">🖨️ Imprimir</button>
      <button class="btn sm" id="repMd">📝 Markdown</button>
      <button class="btn sm primary" id="repPdf">📄 Descargar PDF</button>
    </div>
    <article class="card rep-cover">
      <div class="rep-cover-banner">
        <div class="rep-cover-top"><span class="rep-conf">CONFIDENCIAL · INFORME EJECUTIVO</span><span class="rep-ref">REF: AUDIT-${today.replace(/-/g, '')}-${esc(S.hostname)}</span></div>
        <div class="rep-kicker">Auditoría de vulnerabilidades · Batfish formal</div>
        <h1>Informe Ejecutivo de Postura de Seguridad<br>y Plan de Remediación</h1>
      </div>
      <div class="rep-cover-body">
        <table class="rep-meta-table"><tbody>
          <tr><th>Activo auditado</th><td><b>${esc(S.hostname)}</b></td><th>Dialecto</th><td>${esc(S.dialecto)}</td></tr>
          <tr><th>Fecha</th><td>${today}</td><th>Total hallazgos</th><td>${r.total_hallazgos}</td></tr>
          <tr><th>Shadowing / Zombis / Puertos</th><td>${(S.matematicos || []).length} / ${(S.zombis || []).length} / ${(S.exposiciones_puertos || []).length}</td><th>Plan IA</th><td>${ai ? 'Incluido (4 fases)' : 'No incluido'}</td></tr>
        </tbody></table>
        <div class="rep-pbars">
          <div class="rep-pbar-row"><div class="rep-pbar-lbl"><b>Postura actual: ${r.score_seguridad_actual}/100</b><span class="badge ${mNow.cls}">${mNow.text}</span></div><div class="rep-pbar"><i class="now" style="width:${r.score_seguridad_actual}%"></i></div></div>
          <div class="rep-pbar-row"><div class="rep-pbar-lbl"><b>Postura proyectada: ${r.score_seguridad_proyectado}/100</b><span class="badge baja">${mProj.text} (+${gain} pts)</span></div><div class="rep-pbar"><i class="proj" style="width:${r.score_seguridad_proyectado}%"></i></div></div>
        </div>
      </div>
    </article>

    <section class="card rep-sec">
      <h2 class="rep-h1">1. Resumen ejecutivo y distribución</h2>
      <p class="rep-summary">${esc(r.resumen_gerencial)}</p>
      <div class="table-wrap"><table class="data rep-table"><thead><tr><th>Severidad</th><th>Cant.</th><th>%</th><th>SLA</th><th>Impacto</th></tr></thead><tbody>${sevRows}</tbody></table></div>
      ${sevData.length ? `<div class="grid-2" style="margin-top:16px"><div><h3 class="rep-h2">Severidad</h3><div class="rep-donut-box"><div class="rep-donut-svg">${repDonutSvg(sevData)}</div>${leg(sevData)}</div></div><div><h3 class="rep-h2">Taxonomía</h3><div class="rep-donut-box"><div class="rep-donut-svg">${repDonutSvg(catData)}</div>${leg(catData)}</div></div></div>` : ''}
    </section>

    ${aiSec}

    <section class="card rep-sec">
      <h2 class="rep-h1">${secOff}. Alcance técnico y topología</h2>
      <p class="meta">ACLs activas: ${(t.acls_activas || []).join(', ') || 'Ninguna'} · Huérfanas: ${(t.acls_huerfanas || []).join(', ') || 'Ninguna'} · Reglas zombi: ${(S.zombis || []).length}</p>
      ${ifRows ? `<div class="table-wrap"><table class="data rep-table"><thead><tr><th>Interfaz</th><th>Descripción</th><th>IP</th><th>Máscara</th><th>ACL in</th><th>ACL out</th></tr></thead><tbody>${ifRows}</tbody></table></div>` : ''}
    </section>

    <section class="card rep-sec">
      <h2 class="rep-h1">${secOff + 1}. Matriz de priorización top-down</h2>
      <div class="table-wrap"><table class="data rep-table"><thead><tr><th>#</th><th>ID</th><th>Dominio</th><th>Sev.</th><th>Componente</th><th>Categoría</th><th>Impacto</th></tr></thead><tbody>${prioRows}</tbody></table></div>
    </section>

    <section class="rep-sec">
      <div class="card rep-sec-head"><h2 class="rep-h1" style="margin:0">${secOff + 2}. Fichas técnicas detalladas${ordered.length > 60 ? ` (top 60 de ${ordered.length})` : ''}</h2></div>
      ${cards}
    </section>
  </div>`;

  $('repPaper').onchange = () => $('reportDoc').classList.toggle('paper-mode', $('repPaper').checked);
  $('repPrint').onclick = printReport;
  $('repMd').onclick = () => download(`/api/session/${S.id}/markdown`, `auditoria_${S.hostname}.md`);
  $('repPdf').onclick = () => download(`/api/session/${S.id}/pdf`, `auditoria_${S.hostname}.pdf`);
}

// ------------------------------------------------------------------ eventos
function bindActions() {
  $('btnSanView').onclick = showSanitization;
  $('btnPdf').onclick = () => download(`/api/session/${S.id}/pdf`, `auditoria_${S.hostname}.pdf`);
  $('btnMd').onclick = () => download(`/api/session/${S.id}/markdown`, `auditoria_${S.hostname}.md`);
  $('btnJson').onclick = () => download(`/api/session/${S.id}/json`, `auditoria_${S.hostname}.json`);

  $('searchFindings').addEventListener('input', (e) => { searchText = e.target.value; currentPage = 1; renderFindings(); });
  $('filterDomain').onchange = (e) => { domainFilter = e.target.value; currentPage = 1; renderFindings(); };
  $('filterAcl').onchange = (e) => { aclFilter = e.target.value; currentPage = 1; renderFindings(); };

  $('modalClose').onclick = closeModal;
  $('modalBg').onclick = (e) => { if (e.target === $('modalBg')) closeModal(); };
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });
}

document.addEventListener('DOMContentLoaded', () => {
  setupUpload();
  bindActions();
  Tabs.init();
  refreshStatus();
});
