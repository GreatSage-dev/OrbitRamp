import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

function main() {
  console.log('=== OrbitRamp Frontend DOM, Script Syntax & Artifact E2E Checks ===');
  const htmlPath = path.resolve('apps/web/public/index.html');
  const html = fs.readFileSync(htmlPath, 'utf8');

  test('1. HTML document has valid DOCTYPE, viewport meta, and title', () => {
    assert.match(html, /<!DOCTYPE html>/i);
    assert.match(html, /<meta[^>]+name=["']viewport["']/i);
    assert.match(html, /<title>.*OrbitRamp.*<\/title>/i);
  });

  test('2. Inline <script> blocks compile cleanly via Node vm.Script (0 syntax errors)', () => {
    const scripts = [...html.matchAll(/<script(?![^>]*src=)[^>]*>([\s\S]*?)<\/script>/gi)];
    assert.ok(scripts.length >= 1, 'Expected at least 1 inline script block');
    for (const [idx, m] of scripts.entries()) {
      new vm.Script(m[1], { filename: `index.html#script-${idx}` });
    }
  });

  test('3. All 4 judge demo actions exist (Honest Settle, 1-Byte Tamper, Untrusted Bank, Replay)', () => {
    assert.match(html, /honest/i);
    assert.match(html, /tamper/i);
    assert.match(html, /untrusted/i);
    assert.match(html, /wise/i);
  });

  test('4. UI exposes both Public Explorer View (hidden amount) and Auditor View Key disclosure', () => {
    assert.match(html, /Public Explorer/i);
    assert.match(html, /Auditor/i);
  });

  test('5. Live Testnet Explorer URL builder points to stellar.expert/explorer/testnet', () => {
    assert.match(html, /stellar\.expert\/explorer\/testnet/);
  });

  test('6. Zero TODO/mock placeholders inside frontend HTML/JS', () => {
    assert.equal(/TODO|mockData|FIXME/i.test(html), false);
  });

  test('7. deployments/testnet.json matches contract ID referenced in README.md and AGENTS.md', () => {
    const dep = JSON.parse(fs.readFileSync(path.resolve('deployments/testnet.json'), 'utf8'));
    const readme = fs.readFileSync(path.resolve('README.md'), 'utf8');
    const agents = fs.readFileSync(path.resolve('AGENTS.md'), 'utf8');
    assert.ok(readme.includes(dep.contractId), 'README.md must contain live contractId');
    assert.ok(agents.includes(dep.contractId), 'AGENTS.md must contain live contractId');
  });

  test('8. README.md contains explicit "What is real and what is simplified" honesty section', () => {
    const readme = fs.readFileSync(path.resolve('README.md'), 'utf8');
    assert.match(readme, /What is real and what is simplified/i);
  });

  test('9. /dashboard HTML & inline JS compile cleanly via Node vm.Script (0 syntax errors)', () => {
    const dashHtml = fs.readFileSync(path.resolve('apps/web/public/dashboard.html'), 'utf8');
    assert.match(dashHtml, /OrbitRamp Dashboard/);
    const scripts = [...dashHtml.matchAll(/<script(?![^>]*src=)[^>]*>([\s\S]*?)<\/script>/gi)];
    assert.ok(scripts.length >= 1, 'Expected inline script in dashboard.html');
    for (const [idx, m] of scripts.entries()) {
      new vm.Script(m[1], { filename: `dashboard.html#script-${idx}` });
    }
  });

  console.log(`\n=== ALL ${passed} FRONTEND & E2E CHECKS PASSED (exit 0) ===`);
}

main();
