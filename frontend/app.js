'use strict';

const byId = (id) => document.getElementById(id);
const element = (tag, text, className) => {
  const node = document.createElement(tag);
  node.textContent = text ?? '';
  if (className) node.className = className;
  return node;
};

const VIEWS = ['overview', 'network', 'fraud', 'intelligence', 'incident'];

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
    overview: 'Overview', network: 'Network analysis', fraud: 'Transaction assessment',
    intelligence: 'Threat intelligence', incident: 'Incident reports'
  };
  document.title = labels[current] + ' · THE GUARD';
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
      list.append(card);
    }
    output.replaceChildren(list, element('p', response.notice, 'network-disclaimer'));
  } catch (error) {
    output.textContent = 'Network analysis unavailable: ' + error.message;
  }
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
