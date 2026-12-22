'use strict';

const byId = (id) => document.getElementById(id);
const element = (tag, text, className) => {
  const node = document.createElement(tag);
  node.textContent = text ?? '';
  if (className) node.className = className;
  return node;
};

const VIEWS = ['overview', 'network', 'ingestion', 'soc', 'fraud', 'intelligence', 'incident'];
let socPendingId = null;
let socCurrentId = null;
let socOffset = 0;
const SOC_PAGE_SIZE = 25;

function showView() {
  const requested = decodeURIComponent(location.hash.replace(/^#/, ''));
  const current = VIEWS.includes(requested) ? requested : 'overview';
  document.querySelectorAll('[data-panel]').forEach((panel) => {
    panel.hidden = panel.dataset.panel !== current;
  });
  document.querySelectorAll('[data-view]').forEach((link) => {
    const active = link.dataset.view === current;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  const labels = {
    overview: 'Overview', network: 'Network analysis', ingestion: 'Offline capture lab', soc: 'Security operations', fraud: 'Transaction assessment',
    intelligence: 'Threat intelligence', incident: 'Incident reports'
  };
  document.title = labels[current] + ' · THE GUARD';
  if (current === 'soc') {
    if (!byId('soc-key').value && byId('network-key').value) byId('soc-key').value = byId('network-key').value;
    if (byId('soc-key').value) refreshSoc().catch(() => {});
  }
  if (requested === 'tool-index') {
    document.getElementById('tool-index')?.scrollIntoView({behavior: 'instant', block: 'start'});
  } else {
    window.scrollTo({top: 0, behavior: 'instant'});
  }
}

async function post(path, payload) {
  const response = await fetch(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  let body;
  try { body = await response.json(); }
  catch { throw new Error('The service returned an invalid response.'); }
  if (!response.ok) {
    const detail = body.detail;
    throw new Error(
      typeof detail === 'string' ? detail :
      Array.isArray(detail) ? detail[0]?.msg || 'Request rejected.' :
      'Request failed.'
    );
  }
  return body;
}

async function checkHealth() {
  const status = byId('api-status');
  const healthText = byId('health-metric');
  const dot = byId('api-indicator');
  try {
    const responses = await Promise.all([fetch('/health'), fetch('/readiness')]);
    if (responses.some((response) => !response.ok)) throw new Error('Service unavailable');
    const [health, readiness] = await Promise.all(responses.map((response) => response.json()));
    const connected = health.status === 'ok';
    status.textContent = connected ? 'Connected' : 'Unavailable';
    status.className = connected ? 'live-status ok' : 'live-status error';
    healthText.textContent = connected ? 'Online' : 'Unavailable';
    dot.style.background = connected ? '#d2ff00' : '#ff7e63';
    byId('ml-metric').textContent = readiness.network_ml === 'configured_research_only' ? 'Configured (local)' : 'Not configured';
  } catch {
    status.textContent = 'Disconnected';
    status.className = 'live-status error';
    healthText.textContent = 'Offline';
    dot.style.background = '#ff7e63';
  }
}

// All network-model credentials live only in the password input until this tab closes.
// No sessionStorage, localStorage, analytics, or access-key query parameters.
let currentNetworkSchema = null;

async function networkRequest(url, method = 'GET', payload = null) {
  const secret = byId('network-key').value.trim();
  if (secret.length < 16) throw new Error('Enter your local demo key (minimum 16 characters).');
  const options = {method, headers: {'X-Guard-Demo-Key': secret}};
  if (payload !== null) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  let response;
  try { response = await fetch(url, options); }
  catch { throw new Error('Cannot connect to the local API. Start THE GUARD on 127.0.0.1 first.'); }
  let result;
  try { result = await response.json(); }
  catch { throw new Error('API returned an unreadable response.'); }
  if (!response.ok) {
    const detail = result.detail;
    throw new Error(typeof detail === 'string' ? detail : 'Request rejected (HTTP ' + response.status + ').');
  }
  return result;
}

async function loadNetworkSchema() {
  const text = byId('network-schema-status');
  text.textContent = 'Checking frozen network model…';
  currentNetworkSchema = null;
  byId('network-template-button').disabled = true;
  try {
    const schema = await networkRequest('/api/v1/network/schema');
    if (schema.feature_count !== 70 || schema.ordered_features.length !== 70 ||
        schema.model_status !== 'frozen_offline_research') {
      throw new Error('Unsupported network schema returned by the service.');
    }
    currentNetworkSchema = schema;
    byId('network-template-button').disabled = false;
    text.textContent = 'Ready · 70 ordered features · frozen Phase 2G research model. No live monitoring.';
    return schema;
  } catch (error) {
    text.textContent = 'Unavailable: ' + error.message;
    throw error;
  }
}

byId('network-schema-button').addEventListener('click', async () => {
  try { await loadNetworkSchema(); }
  catch { /* already displayed next to control */ }
});
byId('network-key').addEventListener('input', () => {
  currentNetworkSchema = null;
  byId('network-template-button').disabled = true;
  byId('network-schema-status').textContent = 'Key changed. Check the model schema again.';
});
byId('network-template-button').addEventListener('click', () => {
  if (!currentNetworkSchema) return;
  const blank = Object.fromEntries(currentNetworkSchema.ordered_features.map((name) => [name, 0]));
  const blob = new Blob([JSON.stringify({flows: [blank]}, null, 2)], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'guard-flow-template.json';
  link.click();
  URL.revokeObjectURL(url);
  byId('network-schema-status').textContent =
    'Blank template downloaded. Zero values are placeholders, NOT meaningful traffic observations.';
});
byId('network-file').addEventListener('change', async (event) => {
  const file = event.currentTarget.files?.[0];
  if (!file) return;
  const status = byId('network-result');
  if (file.size > 256 * 1024) {
    status.textContent = 'JSON file too large. Maximum 256 KB and 10 flows.';
    return;
  }
  try {
    byId('network-json').value = await file.text();
    status.textContent = 'Loaded ' + file.name + '. Review the values and select Analyze flows.';
  } catch {
    status.textContent = 'Unable to read this JSON file.';
  }
});

byId('network-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const output = byId('network-result');
  output.textContent = 'Validating model features…';
  try {
    const schema = currentNetworkSchema || await loadNetworkSchema();
    let parsed;
    try { parsed = JSON.parse(byId('network-json').value); }
    catch { throw new Error('Invalid JSON file. Supply a JSON object, array, or {"flows": [...]} payload.'); }
    const flows = Array.isArray(parsed) ? parsed : (
      parsed !== null && typeof parsed === 'object' && Array.isArray(parsed.flows) ? parsed.flows : [parsed]
    );
    if (flows.length < 1 || flows.length > 10) throw new Error('Supply between 1 and 10 flows.');
    const expected = schema.ordered_features;
    for (const [idx, row] of flows.entries()) {
      if (row === null || typeof row !== 'object' || Array.isArray(row)) {
        throw new Error('Flow ' + (idx + 1) + ' must be a JSON object.');
      }
      const names = Object.keys(row);
      if (names.length !== expected.length || expected.some((name) =>
        !Object.hasOwn(row, name) || typeof row[name] !== 'number' || !Number.isFinite(row[name])
      )) throw new Error('Flow ' + (idx + 1) + ' must contain all 70 numeric feature names exactly.');
    }
    output.textContent = 'Running frozen XGBoost + anomaly models…';
    const response = await networkRequest('/api/v1/network/analyze', 'POST', {flows});
    const list = element('div', '', 'network-detections');
    for (const [i, result] of response.detections.entries()) {
      const card = element('article', '', 'network-detection');
      const heading = element('strong', 'Flow ' + (i + 1) + ' · ' +
        (result.alert ? 'ALERT' : 'NO ALERT') + ' · ' + result.severity);
      const label = element('p', 'Reported label: ' + result.reported_label);
      const risk = element('p', 'Risk index: ' + result.risk_index.toFixed(2) + '/100' +
        ' · Frozen score: ' + result.risk_score.toFixed(6));
      const evidence = element('small', 'XGBoost attack score: ' + result.xgboost_attack_score.toFixed(6) +
        ' · Autoencoder percentile: ' + result.autoencoder_percentile.toFixed(6) +
        ' · Isolation Forest percentile: ' + result.isolation_percentile.toFixed(6));
      const detail = element('small', '95% XGBoost · 5% Autoencoder · 0% Isolation Forest');
      card.classList.toggle('alert', Boolean(result.alert));
      card.append(heading, label, risk, evidence, detail);
      const savedId = response.saved_alert_ids?.[i];
      if (savedId) {
        const link = element('a', 'Open saved SOC alert ↗', 'soc-open-link');
        link.href = '#soc';
        link.addEventListener('click', () => { socPendingId = savedId; });
        card.append(link);
      }
      list.append(card);
    }
    output.replaceChildren(list, element('p', response.notice, 'network-disclaimer'));
  } catch (error) {
    output.textContent = 'Network analysis unavailable: ' + error.message;
  }
});

// Phase 4: raw PCAP inspection is deliberately never routed to ML inference.
// Only full external 70-feature JSON uses the existing frozen Network + SOC path.
let captureActive = false;
function captureKey() {
  const key = byId('capture-key').value.trim() || byId('network-key').value.trim();
  if (key.length < 16) throw new Error('Enter the local demo key (at least 16 characters).');
  return key;
}
async function captureRequest(path, method = 'GET', payload = null, isPcap = false) {
  const headers = {'X-Guard-Demo-Key': captureKey()};
  if (payload !== null) headers['Content-Type'] = isPcap ? 'application/vnd.tcpdump.pcap' : 'application/json';
  let response;
  try {
    response = await fetch(path, {
      method, headers,
      ...(payload === null ? {} : {body: isPcap ? payload : JSON.stringify(payload)})
    });
  } catch {
    throw new Error('Local ingestion API is unavailable. Start THE GUARD on 127.0.0.1.');
  }
  let body;
  try { body = await response.json(); }
  catch { throw new Error('Unexpected ingestion API response.'); }
  if (!response.ok) {
    const detail = body.detail;
    throw new Error(typeof detail === 'string' ? detail :
      Array.isArray(detail) ? (detail[0]?.msg || 'Capture request rejected.') :
      'Capture request rejected (HTTP ' + response.status + ').');
  }
  return body;
}
function setCaptureProgress(status, pct = 0, details = '') {
  const safePct = Math.max(0, Math.min(100, Math.trunc(Number(pct) || 0)));
  byId('capture-stage').textContent = status;
  byId('capture-percent').textContent = safePct + '%';
  byId('capture-progress').value = safePct;
  byId('capture-stage-detail').textContent = details;
}
function renderCaptureSummary(job) {
  const area = byId('capture-results');
  const summary = job.result;
  if (!summary || summary.model_inference_permitted !== false) {
    area.textContent = 'No valid header-only inspection result was returned.';
    return;
  }
  const stats = element('div', '', 'capture-result-stats');
  for (const [label, count] of [
    ['Packets seen', summary.packets_seen], ['Supported', summary.packets_supported],
    ['Skipped', summary.packets_skipped], ['Observed flows', summary.distinct_observed_flows]
  ]) {
    const cell = element('div', '', 'capture-result-stat');
    cell.append(element('span', label), element('strong', String(count)));
    stats.append(cell);
  }
  const message = element('p', summary.notice, 'capture-locked-note');
  const flows = element('div', '', 'capture-flow-list');
  for (const flow of summary.flow_summaries) {
    const item = element('div', '', 'capture-flow-row');
    item.append(
      element('strong', flow.flow_id + ' / ' + flow.protocol + ' / destination port ' + flow.destination_port),
      element('span', flow.packets_observed + ' observed packets · ' +
        flow.forward_packets_observed + ' forward · ' + flow.backward_packets_observed + ' backward'),
      element('small', 'Duration proxy: ' + flow.duration_ms_observed +
        ' ms · IPv4 length sum: ' + flow.ipv4_total_bytes_observed + ' bytes'));
    flows.append(item);
  }
  if (!summary.flow_summaries.length) flows.append(
    element('p', 'No supported IPv4 TCP/UDP header flows. No model inference took place.', 'soc-empty'));
  if (summary.flow_summaries_truncated) flows.append(
    element('p', 'Showing the first 100 observed flows only.', 'capture-locked-note'));
  area.replaceChildren(stats, message, flows);
}
byId('capture-use-network-key').addEventListener('click', () => {
  byId('capture-key').value = byId('network-key').value;
  setCaptureProgress(byId('capture-key').value ? 'Using local network key.' :
    'No network key entered. Paste your local key above.');
});
byId('capture-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (captureActive) return;
  const file = byId('capture-file').files?.[0];
  if (!file) return;
  const output = byId('capture-results');
  if (!file.name.toLowerCase().endsWith('.pcap')) {
    output.textContent = 'Classic .pcap files only. PCAPNG is not supported.';
    return;
  }
  if (file.size < 24 || file.size > 8 * 1024 * 1024) {
    output.textContent = 'PCAP must be between 24 bytes and 8 MiB.';
    return;
  }
  captureActive = true;
  byId('capture-start').disabled = true;
  output.textContent = 'Inspecting file headers; no model scoring will be performed.';
  setCaptureProgress('Uploading bounded capture…', 0, 'The file is handled locally by your development server.');
  try {
    const started = await captureRequest('/api/v1/ingestion/pcap', 'POST', file, true);
    if (started.model_inference_permitted !== false) throw new Error('Unsafe capture-processing contract.');
    for (let attempt = 0; attempt < 240; attempt += 1) {
      const job = await captureRequest(started.poll_url);
      setCaptureProgress(job.status.toUpperCase(), job.progress_percent,
        job.packets_seen + ' parsed records · ' + job.flows_seen + ' observed flows · ' +
        job.bytes_processed + '/' + job.bytes_total + ' bytes');
      if (job.status === 'completed') {
        renderCaptureSummary(job);
        return;
      }
      if (job.status === 'failed') throw new Error(job.error || 'Inspection failed');
      await new Promise((resolve) => setTimeout(resolve, 400));
    }
    throw new Error('Polling limit reached. Job remains local; reload its status via API if needed.');
  } catch (error) {
    output.textContent = 'Capture inspection unavailable: ' + error.message;
    setCaptureProgress('INSPECTION STOPPED', 0, error.message);
  } finally {
    captureActive = false;
    byId('capture-start').disabled = false;
  }
});
byId('capture-features-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const output = byId('capture-feature-results');
  output.textContent = 'Checking external feature contract…';
  try {
    const file = byId('capture-features-file').files?.[0];
    if (!file || file.size < 2 || file.size > 256 * 1024 ||
        !file.name.toLowerCase().endsWith('.json')) {
      throw new Error('Select a .json feature file under 256 KiB.');
    }
    if (!byId('capture-features-ack').checked)
      throw new Error('Acknowledge that feature-extraction compatibility remains unverified.');
    const schema = await captureRequest('/api/v1/ingestion/schema');
    if (schema.required_feature_count !== 70 || schema.raw_pcap_compatible !== false)
      throw new Error('Frozen 70-feature schema contract was not available.');
    const fileValue = JSON.parse(await file.text());
    const flows = Array.isArray(fileValue) ? fileValue :
      fileValue && Array.isArray(fileValue.flows) ? fileValue.flows : [fileValue];
    if (flows.length < 1 || flows.length > 10) throw new Error('Provide 1–10 feature vectors.');
    for (const row of flows) {
      if (!row || typeof row !== 'object' || Array.isArray(row) ||
          Object.keys(row).length !== 70 || schema.ordered_features.some((field) =>
            !Object.hasOwn(row, field) || typeof row[field] !== 'number' || !Number.isFinite(row[field])))
        throw new Error('Each external flow must have exactly the 70 finite numeric named features.');
    }
    output.textContent = 'Analyzing external feature records using frozen Phase 2G configuration…';
    const result = await captureRequest('/api/v1/ingestion/features', 'POST', {
      flows, acknowledged_external_feature_provenance: true
    });
    const fragment = document.createDocumentFragment();
    fragment.append(element('strong', result.saved_alert_count +
      ' model-positive alert(s) persisted in local SQLite.'),
      element('p', result.warning, 'capture-locked-note'));
    for (let index = 0; index < result.detections.length; index += 1) {
      const item = result.detections[index];
      const row = element('div', '', 'capture-flow-row');
      row.append(element('strong', 'Flow ' + (index + 1) + ': ' +
        (item.alert ? 'ALERT' : 'NO ALERT') + ' / ' + item.reported_label),
        element('span', 'Frozen score: ' + item.risk_score.toFixed(6) +
          ' · Risk index: ' + item.risk_index.toFixed(2) + '/100'));
      const saved = result.saved_alert_ids?.[index];
      if (saved) {
        const link = element('a', 'Open recorded SOC alert ↗', 'soc-open-link');
        link.href = '#soc';
        link.addEventListener('click', () => { socPendingId = saved; });
        row.append(link);
      }
      fragment.append(row);
    }
    output.replaceChildren(fragment);
  } catch (error) {
    output.textContent = 'External feature ingestion failed: ' + error.message;
  }
});

byId('capture-compatibility-check').addEventListener('click', async () => {
  const output = byId('capture-compatibility-result');
  output.textContent = 'Checking the pinned research compatibility gate…';
  try {
    const result = await captureRequest('/api/v1/ingestion/compatibility');
    if (result.raw_pcap_inference_authorized !== false ||
        result.status !== 'BLOCKED_UNVERIFIED_EXTRACTOR_PARITY' ||
        result.required_feature_count !== 70 ||
        result.features_semantically_verified !== 0 ||
        result.feature_inventory.length !== 70) {
      throw new Error('Inconsistent compatibility contract; refusing to display approval.');
    }
    output.replaceChildren(
      element('strong', 'BLOCKED / RAW PCAP ML'),
      element('span', result.features_inventoried +
        ' frozen features documented · ' +
        result.features_semantically_verified + ' independently verified · ' +
        result.independent_reference_cases_verified + ' trusted reference cases'),
      element('p', result.note, 'capture-locked-note')
    );
  } catch (error) {
    output.textContent = 'Cannot verify compatibility gate: ' + error.message;
  }
});

// Phase 3B: intentionally manual-refresh local SQLite SOC, not fabricated live telemetry.
function socKey() {
  const secret = byId('soc-key').value.trim() || byId('network-key').value.trim();
  if (secret.length < 16) throw new Error('Enter the local development key before opening alert history.');
  return secret;
}
async function socRequest(path, method = 'GET', payload = null) {
  const options = {method, headers: {'X-Guard-Demo-Key': socKey()}};
  if (payload !== null) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  let response;
  try { response = await fetch(path, options); }
  catch { throw new Error('Cannot reach the local SOC API. Restart THE GUARD on localhost.'); }
  let body;
  try { body = await response.json(); }
  catch { throw new Error('SOC API returned an invalid response.'); }
  if (!response.ok) {
    const detail = body.detail;
    throw new Error(typeof detail === 'string' ? detail :
      Array.isArray(detail) ? detail[0]?.msg || 'Invalid SOC request.' :
      'SOC request failed (HTTP ' + response.status + ').');
  }
  return body;
}
function shortTime(iso) {
  const date = new Date(iso);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : 'Unknown time';
}
function setSocMessage(message) {
  byId('soc-message').textContent = message;
}
function applySocStats(result) {
  byId('soc-total').textContent = result.total.toLocaleString();
  byId('soc-new').textContent = result.by_status.NEW.toLocaleString();
  byId('soc-investigating').textContent = result.by_status.INVESTIGATING.toLocaleString();
  byId('soc-resolved').textContent = result.by_status.RESOLVED.toLocaleString();
  byId('soc-false-positive').textContent = result.by_status.FALSE_POSITIVE.toLocaleString();
}
function renderSocList(result) {
  const list = byId('soc-list');
  const entries = result.items || [];
  const fragment = document.createDocumentFragment();
  for (const alert of entries) {
    const button = element('button', '', 'soc-alert-row');
    button.type = 'button';
    if (alert.id === socCurrentId) button.classList.add('selected');
    const main = element('span', '', 'soc-alert-main');
    const severity = element('span', alert.severity, 'soc-severity ' + alert.severity.toLowerCase());
    const label = element('strong', alert.reported_label);
    const id = element('small', '#' + alert.id.slice(0, 8) + ' · Risk ' + alert.risk_index.toFixed(1) + '/100');
    main.append(severity, label, id);
    const aside = element('span', '', 'soc-alert-meta');
    aside.append(element('strong', alert.status.replaceAll('_', ' ')),
                 element('small', shortTime(alert.created_at)));
    button.append(main, aside);
    button.addEventListener('click', () => {
      openSocAlert(alert.id).catch((err) => setSocMessage('Could not load alert: ' + err.message));
    });
    fragment.append(button);
  }
  if (entries.length === 0) fragment.append(element('p', 'No saved alerts match these filters. Only model-positive results are stored.', 'soc-empty'));
  list.replaceChildren(fragment);
  const from = result.total ? result.offset + 1 : 0;
  const to = Math.min(result.total, result.offset + entries.length);
  byId('soc-range').textContent = from + '–' + to + ' of ' + result.total;
  byId('soc-prev').disabled = result.offset === 0;
  byId('soc-next').disabled = result.offset + result.limit >= result.total;
}
function socFilters() {
  const selection = {
    status: byId('soc-status-filter').value || null,
    severity: byId('soc-severity-filter').value || null,
    q: byId('soc-search').value.trim(),
    sort_by: byId('soc-sort').value,
    direction: byId('soc-direction').value
  };
  const from = byId('soc-from').value;
  const to = byId('soc-to').value;
  if (from) {
    const start = new Date(from);
    if (!Number.isFinite(start.getTime())) throw new Error('Invalid start date.');
    selection.created_after = start.toISOString();
  }
  if (to) {
    const end = new Date(to);
    if (!Number.isFinite(end.getTime())) throw new Error('Invalid end date.');
    selection.created_before = end.toISOString();
  }
  if (from && to && selection.created_after > selection.created_before) {
    throw new Error('End date must be later than start date.');
  }
  const min = byId('soc-risk-min').value.trim();
  const max = byId('soc-risk-max').value.trim();
  if (min) selection.min_risk = Number(min);
  if (max) selection.max_risk = Number(max);
  if ((min && (!Number.isFinite(selection.min_risk) || selection.min_risk < 0 || selection.min_risk > 100)) ||
      (max && (!Number.isFinite(selection.max_risk) || selection.max_risk < 0 || selection.max_risk > 100)) ||
      (min && max && selection.min_risk > selection.max_risk)) {
    throw new Error('Risk range must be between 0 and 100, minimum ≤ maximum.');
  }
  return selection;
}
function socQuery(filters, offset) {
  const query = new URLSearchParams({limit: String(SOC_PAGE_SIZE), offset: String(offset)});
  for (const [key, value] of Object.entries(filters)) {
    if (value !== null && value !== undefined && value !== '') query.set(key, String(value));
  }
  return query;
}
async function refreshSoc() {
  setSocMessage('Loading local alert history…');
  try {
    const query = socQuery(socFilters(), socOffset);
    const [stats, alerts] = await Promise.all([
      socRequest('/api/v1/soc/stats'),
      socRequest('/api/v1/soc/alerts?' + query.toString())
    ]);
    applySocStats(stats);
    renderSocList(alerts);
    setSocMessage('Local history loaded · ' + stats.total + ' model-positive alerts recorded. No live monitoring.');
    if (socPendingId) {
      const id = socPendingId;
      socPendingId = null;
      await openSocAlert(id);
    }
  } catch (error) {
    setSocMessage('Cannot load SOC: ' + error.message);
    throw error;
  }
}
async function openSocAlert(id) {
  const record = await socRequest('/api/v1/soc/alerts/' + encodeURIComponent(id));
  socCurrentId = record.id;
  byId('soc-investigation-form').hidden = false;
  byId('soc-edit-status').value = record.status;
  byId('soc-edit-note').value = record.analyst_note || '';
  const detail = byId('soc-details');
  const heading = element('strong', record.reported_label + ' · ' + record.severity, 'soc-detail-title');
  const source = element('p', 'Saved ' + shortTime(record.created_at) + ' · ' + record.source);
  const score = element('p', 'Risk ' + record.risk_index.toFixed(2) +
    '/100 · Frozen score ' + record.risk_score.toFixed(6));
  const explanation = element('p', 'XGBoost: ' + record.predicted_class +
    ' · XGBoost attack score ' + record.xgboost_attack_score.toFixed(6));
  const anomaly = element('p', 'AE percentile ' + record.autoencoder_percentile.toFixed(6) +
    ' · IF percentile ' + record.isolation_percentile.toFixed(6));
  const identity = element('small', 'Alert ' + record.id +
    ' · Model fingerprint ' + record.configuration_sha256.slice(0, 16) + '…');
  const integrity = record.audit_integrity;
  const integrityInfo = element(
    'p',
    integrity.verified ? 'AUDIT VERIFIED · ' + integrity.event_count +
      ' locally chained entries' + (integrity.legacy_events ? ' · ' +
      integrity.legacy_events + ' historical entries imported without prior attestation' : '') :
      'Audit verification unavailable',
    'soc-integrity'
  );
  byId('soc-evidence-message').textContent = '';
  const timeline = element('ol', '', 'soc-event-list');
  for (const event of record.events) {
    const line = element('li');
    line.append(element('strong', event.action.replaceAll('_', ' ') +
      ' · ' + shortTime(event.occurred_at)), element('small',
      event.previous_status ? event.previous_status + ' → ' + event.new_status : event.new_status));
    if (event.note) line.append(element('p', event.note));
    timeline.append(line);
  }
  detail.replaceChildren(heading, source, score, explanation, anomaly, identity, integrityInfo,
    element('h4', 'Activity timeline'), timeline);
  byId('soc-report').replaceChildren();
  document.querySelectorAll('.soc-alert-row').forEach((button) => {
    button.classList.toggle('selected', button.textContent?.includes(record.id.slice(0, 8)));
  });
}
byId('soc-use-network-key').addEventListener('click', () => {
  byId('soc-key').value = byId('network-key').value;
  setSocMessage(byId('soc-key').value ? 'Using the same local demo key as Network Analysis.' :
    'No network key entered yet. Enter your local key here.');
});
byId('soc-refresh').addEventListener('click', () => refreshSoc().catch(() => {}));
byId('soc-filters').addEventListener('submit', (event) => {
  event.preventDefault();
  socOffset = 0;
  refreshSoc().catch(() => {});
});
byId('soc-reset-filters').addEventListener('click', () => {
  byId('soc-filters').reset();
  socOffset = 0;
  refreshSoc().catch(() => {});
});

function downloadSocFile(filename, content, type) {
  // Files are created locally in the browser; no external upload occurs.
  const url = URL.createObjectURL(new Blob([content], {type}));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
byId('soc-export-csv').addEventListener('click', async () => {
  const button = byId('soc-export-csv');
  button.disabled = true;
  setSocMessage('Preparing limited redacted alert CSV…');
  try {
    const filter = {...socFilters(), limit: 100};
    const result = await socRequest('/api/v1/soc/alerts/export/csv', 'POST', filter);
    downloadSocFile(result.filename, result.content, result.media_type);
    setSocMessage('Downloaded ' + result.exported_count + ' alert summaries · SHA-256 ' +
      result.sha256.slice(0, 16) + '…' +
      (result.truncated ? ' · more matches exist; refine filters to export them.' : '') +
      (result.audit_recorded ? ' · export recorded in local audit.' :
        ' · no matching alerts; no audit entries created.'));
    if (socCurrentId) await openSocAlert(socCurrentId);
  } catch (error) {
    setSocMessage('CSV export unavailable: ' + error.message);
  } finally {
    button.disabled = false;
  }
});

byId('soc-evidence-json').addEventListener('click', async () => {
  if (!socCurrentId) return;
  const button = byId('soc-evidence-json');
  button.disabled = true;
  const message = byId('soc-evidence-message');
  message.textContent = 'Preparing local case snapshot…';
  try {
    const include = byId('soc-export-notes').checked;
    const result = await socRequest(
      '/api/v1/soc/alerts/' + encodeURIComponent(socCurrentId) + '/evidence',
      'POST', {include_notes: include}
    );
    downloadSocFile(result.filename, JSON.stringify(result, null, 2) + '\n',
                    'application/json;charset=utf-8');
    await openSocAlert(socCurrentId);
    message.textContent = 'Export downloaded · SHA-256 ' +
      result.payload_sha256.slice(0, 20) + '… · ' +
      (result.notes_included ? 'analyst notes explicitly included' : 'notes redacted') +
      ' · local audit entry recorded. Not a legal chain of custody.';
  } catch (error) {
    message.textContent = 'Evidence export failed: ' + error.message;
  } finally {
    button.disabled = false;
  }
});

byId('soc-audit-verify').addEventListener('click', async () => {
  if (!socCurrentId) return;
  const message = byId('soc-evidence-message');
  message.textContent = 'Verifying local alert history…';
  try {
    const result = await socRequest(
      '/api/v1/soc/alerts/' + encodeURIComponent(socCurrentId) + '/audit'
    );
    message.textContent = result.integrity.verified
      ? 'LOCAL CHAIN VERIFIED · ' + result.integrity.event_count +
        ' entries · head ' + result.integrity.head_sha256.slice(0, 20) +
        '… · legacy imports ' + result.integrity.legacy_events +
        '. This is not an independent signature.'
      : 'Local history is not verified. Do not rely on this record.';
  } catch (error) {
    message.textContent = 'INTEGRITY CHECK FAILED · ' + error.message;
  }
});

byId('soc-prev').addEventListener('click', () => {
  socOffset = Math.max(0, socOffset - SOC_PAGE_SIZE);
  refreshSoc().catch(() => {});
});
byId('soc-next').addEventListener('click', () => {
  socOffset += SOC_PAGE_SIZE;
  refreshSoc().catch(() => {});
});
byId('soc-investigation-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!socCurrentId) return;
  setSocMessage('Saving investigation decision…');
  try {
    await socRequest('/api/v1/soc/alerts/' + encodeURIComponent(socCurrentId), 'PATCH', {
      status: byId('soc-edit-status').value, note: byId('soc-edit-note').value.trim()
    });
    await refreshSoc();
    await openSocAlert(socCurrentId);
    setSocMessage('Investigation saved with a timestamped activity event.');
  } catch (error) { setSocMessage('Could not save investigation: ' + error.message); }
});
byId('soc-draft').addEventListener('click', async () => {
  if (!socCurrentId) return;
  const output = byId('soc-report');
  output.textContent = 'Preparing an internal incident draft…';
  try {
    const result = await socRequest(
      '/api/v1/soc/alerts/' + encodeURIComponent(socCurrentId) + '/draft', 'POST'
    );
    const text = JSON.stringify(result.draft, null, 2);
    const copy = element('button', 'Copy incident draft', 'ghost-button');
    copy.type = 'button';
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(text); copy.textContent = 'Draft copied'; }
      catch { copy.textContent = 'Clipboard unavailable'; }
    });
    output.replaceChildren(element('h4', 'Unsubmitted incident draft'),
      element('p', result.warning), element('pre', text), copy);
  } catch (error) { output.textContent = 'Draft unavailable: ' + error.message; }
});

byId('fraud-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const values = new FormData(event.currentTarget);
  const result = byId('fraud-result');
  result.textContent = 'Assessing transaction…';
  const payload = {
    amount_inr: Number(values.get('amount_inr')),
    payer_id: String(values.get('payer_id')),
    payee_id: String(values.get('payee_id')),
    timestamp: new Date().toISOString(),
    transactions_last_10m: Number(values.get('transactions_last_10m')),
    account_age_days: Number(values.get('account_age_days')),
    is_new_payee: values.has('is_new_payee'),
    is_new_device: values.has('is_new_device'),
    device_location_changed: values.has('device_location_changed')
  };
  try {
    const output = await post('/api/v1/fraud/assess', payload);
    result.replaceChildren(
      element('strong', output.severity + ' · ' + output.risk_score + '/100 · ' + output.decision),
      element('p', output.reasons.length ? output.reasons.join(' · ') : 'No rules triggered for this synthetic transaction.'),
      element('small', output.warning)
    );
  } catch (error) { result.textContent = 'Could not assess transaction: ' + error.message; }
});

byId('intelligence-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const result = byId('intel-results');
  result.textContent = 'Searching reference catalog…';
  try {
    const response = await post('/api/v1/intelligence/search', {
      query: byId('intel-query').value, top_k: 4
    });
    if (!response.results.length) {
      result.textContent = 'No matching references in the current catalog.';
      return;
    }
    const list = element('ul');
    for (const item of response.results) {
      const row = element('li');
      const link = element('a', item.title);
      link.href = item.source_url;
      link.rel = 'noopener noreferrer';
      link.target = '_blank';
      row.append(link, element('div', item.publisher + ' · Reviewed ' + item.reviewed_on));
      list.append(row);
    }
    result.replaceChildren(list);
  } catch (error) { result.textContent = 'Could not search: ' + error.message; }
});

byId('incident-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const values = new FormData(event.currentTarget);
  const result = byId('incident-result');
  result.textContent = 'Preparing report…';
  try {
    const report = await post('/api/v1/incidents/draft', {
      title: String(values.get('title')),
      summary: String(values.get('summary')),
      observed_at: new Date().toISOString(),
      evidence: []
    });
    const copyButton = element('button', 'Copy report JSON', 'primary-button');
    copyButton.type = 'button';
    copyButton.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
        copyButton.textContent = 'Copied';
      } catch { copyButton.textContent = 'Copy unavailable'; }
    });
    result.replaceChildren(
      element('strong', report.status),
      element('p', report.notice),
      copyButton
    );
  } catch (error) { result.textContent = 'Could not prepare report: ' + error.message; }
});

byId('today-label').textContent = new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', year: 'numeric'
}).format(new Date());
window.addEventListener('hashchange', showView);
showView();
checkHealth();
