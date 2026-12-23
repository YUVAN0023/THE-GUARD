/* Chromium acceptance test for opt-in server-side localhost session.
 * No actual user key, data, model artifact, or network traffic is included.
 */
'use strict';
const assert = require('node:assert/strict');
const { chromium } = require('playwright');

const URL = 'http://127.0.0.1:18011/';

async function run() {
  const browser = await chromium.launch({headless: true, args:['--no-sandbox']});
  try {
    const page = await browser.newPage({
      viewport:{width:1440,height:900}, deviceScaleFactor:1
    });
    const errors = [];
    const privateRequests = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('request', req => {
      if (req.url().includes('/api/v1/soc/')) {
        privateRequests.push({
          csrf: req.headers()['x-guard-local-csrf'],
          sentDemoKey: Object.hasOwn(req.headers(), 'x-guard-demo-key')
        });
      }
    });
    await page.goto(URL + '#overview', {waitUntil:'domcontentloaded'});
    await page.locator('#local-auth-badge').waitFor({state:'visible', timeout:15000});
    assert.equal(await page.locator('#hub-key').isVisible(), false,
                 'Browser should not ask operator to paste a demo key');
    assert.equal(await page.locator('#hub-use-network-key').isVisible(), false);
    await page.waitForFunction(
      () => document.getElementById('hub-total').textContent === '4',
      null, {timeout:15000}
    );
    assert.equal(await page.locator('#hub-total').innerText(), '4');
    assert.equal(await page.locator('#hub-case-total').innerText(), '4');
    // Cookie is intentionally scoped to /api/v1, not the dashboard root.
    const cookies = await page.context().cookies(URL + 'api/v1/soc/stats');
    const token = cookies.find(c => c.name === 'guard_local_session');
    assert.ok(token, 'Server should issue session cookie');
    assert.equal(token.httpOnly, true, 'Session cookie must be HttpOnly');
    assert.equal(token.sameSite, 'Strict');
    assert.ok(privateRequests.some(r => r.csrf && /^[0-9a-f]{64}$/.test(r.csrf)));
    assert.ok(privateRequests.every(r => r.sentDemoKey === false),
              'Browser must not send server demo key at any point');

    await page.locator('#hub-sync').click();
    await page.waitForFunction(() => document.getElementById('hub-total').textContent === '4',
                               null,{timeout:15000});
    await page.goto(URL + '#soc', {waitUntil:'domcontentloaded'});
    await page.waitForFunction(() => document.body.classList.contains('local-auto-auth'), null,
                               {timeout:15000});
    await page.waitForFunction(
      () => document.getElementById('soc-total').textContent === '4',
      null,{timeout:15000}
    );
    assert.equal(await page.locator('#soc-key').isVisible(), false);
    assert.equal(await page.locator('#soc-total').innerText(), '4');
    const denied = await page.request.post(URL + 'api/v1/soc/alerts/export/csv', {
      headers:{
        'Origin':'https://attacker.invalid','Sec-Fetch-Site':'cross-site',
        'Sec-Fetch-Mode':'cors','Sec-Fetch-Dest':'empty',
        'X-Guard-Local-CSRF':privateRequests.find(r=>r.csrf).csrf
      },
      data:{limit:1}
    });
    assert.equal(denied.status(), 403, 'Cross-origin state-changing replay must fail');

    await page.setViewportSize({width:390,height:844});
    await page.goto(URL + '#overview', {waitUntil:'domcontentloaded'});
    await page.locator('#local-auth-badge').waitFor({state:'visible',timeout:15000});
    await page.waitForFunction(
      () => document.getElementById('hub-total').textContent === '4',
      null,{timeout:15000}
    );
    const dimensions = await page.evaluate(() => ({
      viewport:document.documentElement.clientWidth,
      width:document.documentElement.scrollWidth
    }));
    assert.ok(dimensions.width <= dimensions.viewport+4,
              'Local auto-auth must not cause mobile overflow');
    assert.deepEqual(errors, [], 'Unexpected browser JS errors');
    console.log('Verified Chromium: keyless localhost session, HttpOnly+Strict cookie, CSRF-only requests, denied cross-origin replay, SOC and mobile');
  } finally {
    await browser.close();
  }
}
run().catch(error => {console.error(error);process.exitCode=1;});
