/* Actual Chromium UI smoke for THE GUARD's offline research command hub.
 * The CI server has ONLY synthetic saved alert records and a disposable key.
 * Screenshots must never contain user private SQLite or model assets.
 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = require('playwright');

const URL = 'http://127.0.0.1:18011/';
const KEY = 'browser-smoke-research-key-local-2026';

async function run() {
  const browser = await chromium.launch({headless: true, args: ['--no-sandbox']});
  const screenshotDir = path.join(process.cwd(), 'browser-smoke-artifacts');
  await fs.mkdir(screenshotDir, {recursive: true});
  let pageErrors = [];
  try {
    const page = await browser.newPage({viewport:{width:1440,height:900},deviceScaleFactor:1});
    page.on('pageerror', (error) => pageErrors.push(String(error.message || error)));
    await page.goto(URL + '#overview', {waitUntil:'domcontentloaded', timeout:30000});
    assert.match(await page.locator('#overview-heading').innerText(), /SECURITY\s*OVERVIEW/i);
    const desktopStructure = await page.evaluate(() => {
      const rail = document.querySelector('.ops-sidebar').getBoundingClientRect();
      const content = document.querySelector('main').getBoundingClientRect();
      const nav = [...document.querySelectorAll('.site-header .global-nav .nav-link')].map(
        e=>e.getBoundingClientRect());
      return {railWidth:rail.width,railRight:rail.right,contentLeft:content.left,
        navCount:nav.length,navVertical:nav[1].top>nav[0].top};
    });
    assert.ok(desktopStructure.railWidth >= 205 && desktopStructure.railWidth <= 260,
      'Expected an actual desktop side rail, not a recolored horizontal navbar');
    assert.ok(desktopStructure.contentLeft >= desktopStructure.railRight - 2,
      'Dashboard must be offset to the right of the navigation rail');
    assert.equal(desktopStructure.navCount,7);
    assert.equal(desktopStructure.navVertical,true,
      'Desktop navigation must stack vertically');
    assert.equal(await page.locator('#hub-total').innerText(), '—',
      'Disconnected dashboard must not show fabricated detection counts');
    await page.locator('#hub-key').fill(KEY);
    await page.locator('#hub-sync').click();
    await page.waitForFunction(() => document.getElementById('hub-total').textContent === '4', null,
                               {timeout:15000});
    assert.equal(await page.locator('#hub-total').innerText(), '4');
    assert.equal(await page.locator('#hub-open').innerText(), '3');
    assert.equal(await page.locator('#hub-high').innerText(), '3');
    assert.equal(await page.locator('#hub-period').innerText(), '4');
    assert.equal(await page.locator('#hub-timeline-chart .hub-trend-line').count(), 1);
    assert.equal(await page.locator('#hub-severity-legend li').count(), 4);
    assert.equal(await page.locator('#hub-case-total').innerText(), '4');
    const severityPaint = await page.locator('#hub-severity-chart').evaluate((node) => node.style.background);
    const statusPaint = await page.locator('#hub-status-chart').evaluate((node) => node.style.background);
    assert.match(severityPaint, /conic-gradient/);
    assert.match(statusPaint, /conic-gradient/);
    assert.match(severityPaint, /rgb\(255, 66, 87\)/);
    assert.match(statusPaint, /rgb\(255, 66, 87\)/);
    const bg = await page.locator('.hub-panel').first().evaluate((node) => getComputedStyle(node).backgroundColor);
    assert.ok(bg.includes('rgba') || bg.includes('rgb'), 'Glass panel should have a computed background');
    assert.equal(await page.locator('#hub-recent .hub-recent-item').count(), 4);
    assert.equal(await page.locator('#hub-timeline-table tr').count(), 14);
    await page.locator('#hub-key').fill('');
    assert.equal(await page.locator('#hub-total').innerText(), '—',
      'Clearing the demo key must clear the previously visible chart');
    await page.locator('#hub-key').fill(KEY);
    await page.locator('#hub-sync').click();
    await page.waitForFunction(() => document.getElementById('hub-total').textContent === '4',
                               null,{timeout:15000});
    await page.screenshot({path:path.join(screenshotDir,'security-command-desktop-synthetic.png'),fullPage:true});

    await page.locator('#hub-range').selectOption('7');
    await page.waitForFunction(() => document.querySelectorAll('#hub-timeline-table tr').length === 7,
                               null,{timeout:15000});
    assert.match(await page.locator('#hub-period-caption').innerText(), /7 UTC days/);
    await page.locator('.hub-filter-action').first().click();
    await page.waitForURL(/#soc$/);
    assert.equal(await page.locator('#soc-severity-filter').inputValue(), 'CRITICAL',
      'Severity chart must open a filtered investigation queue');
    await page.goto(URL + '#overview', {waitUntil:'domcontentloaded'});
    await page.locator('#hub-key').fill(KEY);
    await page.locator('#hub-sync').click();
    await page.waitForFunction(() => document.getElementById('hub-total').textContent === '4',
                               null,{timeout:15000});
    await page.locator('.hub-recent-item').first().click();
    await page.waitForURL(/#soc$/);
    await page.waitForFunction(() => document.getElementById('soc-investigation-form').hidden === false,
                               null,{timeout:15000});

    await page.goto(URL+'#intelligence', {waitUntil:'domcontentloaded'});
    assert.equal(await page.locator('#intel-local-auth').isVisible(), false);
    await page.locator('#intel-mode').selectOption('local');
    assert.equal(await page.locator('#intel-local-auth').isVisible(), true);

    await page.setViewportSize({width:390,height:844});
    await page.goto(URL+'#overview', {waitUntil:'domcontentloaded'});
    await page.locator('#hub-key').fill(KEY);
    await page.locator('#hub-sync').click();
    await page.waitForFunction(() => document.getElementById('hub-total').textContent === '4',
                               null,{timeout:15000});
    const widths = await page.evaluate(() => ({
      viewport:document.documentElement.clientWidth,
      content:document.documentElement.scrollWidth,
      shell:document.querySelector('.hub-shell').getBoundingClientRect().width,
      mainLeft:document.querySelector('main').getBoundingClientRect().left,
      headerWidth:document.querySelector('.ops-sidebar').getBoundingClientRect().width,
      navHorizontal:(() => {
        const elements = document.querySelectorAll('.global-nav .nav-link');
        return elements[1].getBoundingClientRect().left >
          elements[0].getBoundingClientRect().left;
      })()
    }));
    assert.ok(Math.abs(widths.mainLeft)<=2, 'Mobile dashboard must use full screen');
    assert.ok(widths.headerWidth<=widths.viewport+2,
      'Mobile header must fit viewport');
    assert.equal(widths.navHorizontal,true, 'Mobile navigation must be horizontal');
    assert.ok(widths.content <= widths.viewport + 4,
      'Mobile document unexpectedly overflows: ' + JSON.stringify(widths));
    assert.equal(await page.locator('#hub-timeline-chart .hub-trend-line').count(),1);
    assert.equal(await page.locator('#hub-case-total').innerText(), '4');
    assert.equal(await page.locator('#hub-status-chart').getAttribute('role'), 'img');
    const opacity = await page.locator('.hub-panel').first().evaluate((node) =>
      getComputedStyle(node).backgroundColor);
    assert.ok(opacity, 'Responsive glass panel should remain visible');
    await page.screenshot({path:path.join(screenshotDir,'security-command-mobile-synthetic.png'),fullPage:true});
    assert.deepEqual(pageErrors, [], 'Browser JavaScript threw errors');
    console.log('Chromium verified: authenticated synthetic charts, SOC deep link, search mode, 1440px and 390px layout');
  } finally {
    await browser.close();
  }
}
run().catch(error=>{console.error(error);process.exitCode=1;});
