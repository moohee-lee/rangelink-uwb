'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../lib/rangelink_production/src/platform_wifi_setup_service.cpp'), 'utf8');
const declaration = source.slice(source.indexOf('const char kSetupPage[] ='), source.indexOf('void setSecurityHeaders'));
const page = [...declaration.matchAll(/"(?:[^"\\]|\\.)*"/g)].map(x => JSON.parse(x[0])).join('');
const script = page.match(/<script>([\s\S]*?)<\/script>/)[1];

async function setup({ssids = ['우리집 Wi-Fi', '<img src=x onerror=alert(1)>'], failed = false} = {}) {
  const calls = [];
  const elements = Object.fromEntries(['f','n','r','s','p','b','o'].map(id => [id, {value: '', disabled: false, textContent: ''}]));
  elements.n.options = [];
  elements.n.replaceChildren = (...values) => { elements.n.options = values; };
  elements.n.add = value => elements.n.options.push(value);
  const sandbox = {
    ...elements, TextEncoder, TextDecoder, Uint8Array,
    Option: function(text, value) { return {text, value}; },
    setTimeout: callback => { queueMicrotask(callback); },
    fetch: async (url, options) => {
      calls.push({url, options});
      let value;
      if (url === '/v1/session') value = {csrf: 'local-test-token'};
      else if (url.startsWith('/v1/networks')) value = {scanning: false, ssids: ssids.map(s => Buffer.from(s).toString('hex'))};
      else if (url === '/v1/wifi') value = {accepted: true};
      else if (url === '/v1/status') value = {status: failed ? 'FAILED' : 'CONNECTED', failure: failed ? 'AUTH_FAILED' : 'NONE'};
      else throw Error('unexpected endpoint');
      return {ok: true, json: async () => value};
    },
  };
  vm.runInNewContext(script, sandbox, {timeout: 1000});
  await new Promise(resolve => setImmediate(resolve));
  return {elements, calls};
}

test('embedded page stays small and renders scanned SSIDs only as text', async () => {
  assert.ok(Buffer.byteLength(page) < 4096);
  const {elements, calls} = await setup();
  assert.equal(elements.n.options.length, 3);
  assert.equal(elements.n.options[2].text, '<img src=x onerror=alert(1)>');
  assert.equal(elements.b.disabled, false);
  assert.equal(calls[1].options.headers['X-RangeLink-Setup-Token'], 'local-test-token');
  elements.n.value = elements.n.options[1].value;
  elements.n.onchange();
  assert.equal(elements.s.value, '우리집 Wi-Fi');
});

test('manual SSID and password are encoded exactly and cleared after apply', async () => {
  const {elements, calls} = await setup({ssids: []});
  elements.s.value = '숨김&네트워크'; elements.p.value = 'test&password';
  await elements.f.onsubmit({preventDefault() {}});
  const sent = calls.find(x => x.url === '/v1/wifi');
  assert.equal(sent.options.body, 'ssid=' + Buffer.from('숨김&네트워크').toString('hex') + '&psk=' + Buffer.from('test&password').toString('hex'));
  assert.equal(sent.options.headers['X-RangeLink-Setup-Token'], 'local-test-token');
  assert.equal(elements.p.value, '');
  assert.equal(elements.b.disabled, true);
  assert.ok(elements.o.textContent.includes('저장했습니다'));
  assert.ok(elements.o.textContent.includes('SmartThings → 기기 추가 → 주변 검색'));
  assert.ok(elements.o.textContent.includes('2분'));
  assert.ok(!elements.o.textContent.includes('코드'));
});

test('failed connection permits retry and UTF-8 byte limits reject oversize input', async () => {
  const {elements, calls} = await setup({failed: true});
  elements.s.value = '가'.repeat(11); elements.p.value = 'test-password';
  await elements.f.onsubmit({preventDefault() {}});
  assert.equal(calls.filter(x => x.url === '/v1/wifi').length, 0);
  elements.s.value = 'valid';
  await elements.f.onsubmit({preventDefault() {}});
  assert.equal(elements.b.disabled, false); assert.equal(elements.r.disabled, false);
  assert.ok(elements.o.textContent.includes('AUTH_FAILED'));
});
