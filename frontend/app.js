'use strict';

const byId = (id) => document.getElementById(id);
const element = (tag, text, className) => {
  const node = document.createElement(tag);
  node.textContent = text ?? '';
  if (className) node.className = className;
  return node;
};

const VIEWS = ['overview', 'fraud', 'intelligence', 'incident'];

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
    overview: 'Overview', fraud: 'Transaction assessment',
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
    byId('ml-metric').textContent = readiness.network_ml === 'not_integrated' ? 'Not deployed' : 'Check readiness';
  } catch {
    status.textContent = 'Disconnected';
    status.className = 'live-status error';
    healthText.textContent = 'Offline';
    dot.style.background = '#ff7e63';
  }
}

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
