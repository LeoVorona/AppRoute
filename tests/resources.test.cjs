const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const read = file => fs.readFileSync(require.resolve('../' + file), 'utf8');

function worker() {
  const state = {rules:[], learning:[]};
  const event = {addListener() {}};
  let allowed = true, timer, pac, writes = 0;
  const settings = {
    get: async () => pac
      ? {levelOfControl:'controlled_by_this_extension', value:{pacScript:{data:pac}}}
      : {levelOfControl:'controllable_by_this_extension', value:{mode:'system'}},
    set: async ({value}) => { pac = value.pacScript.data; writes++; },
    clear: async () => { pac = undefined; }
  };
  const chrome = {
    proxy:{settings},
    storage:{local:{get:async () => structuredClone(state),
      set:async data => Object.assign(state, structuredClone(data))}},
    runtime:{onMessage:event, onStartup:event, onInstalled:event},
    webRequest:{onBeforeRequest:event},
    alarms:{get:async () => true, clear:async () => {}, onAlarm:event},
    permissions:{contains:async () => allowed, onRemoved:event},
    tabs:{get:async id => ({url:'https://yandex.ru/internet', incognito:id === 2})}
  };
  const ctx = vm.createContext({chrome, URL, AbortSignal, importScripts() {},
    setTimeout:fn => { timer = fn; }, fetch:async () => ({status:400})});
  vm.runInContext(read('routing.js') + '\n' + read('worker.js'), ctx);
  return {
    state, allow:value => { allowed = value; }, writes:() => writes,
    set:(domain,mode) => ctx.queue({type:'set',domain,mode}),
    toggle:enabled => ctx.queue({type:'toggle',domain:'yandex.ru',enabled}),
    send:type => ctx.queue({type}),
    restoreBackup:data => ctx.queue({type:'import',text:JSON.stringify(data)}),
    request:(url, extra = {}) => ctx.observe({tabId:1, frameId:0, initiator:'https://yandex.ru',
      type:'xmlhttprequest', url, ...extra}),
    flush:async () => {
      timer?.();
      timer = undefined;
      await vm.runInContext('pending',ctx);
    },
    route:host => pac && vm.runInNewContext(pac + '; FindProxyForURL')('https://' + host + '/', host)
  };
}

test('import preserves other rules, validates hosts and requires permission for discovery', async () => {
  const w = worker();
  await w.set('other.org','vpn');
  const backup = {appRoute:1, rules:[['yandex.ru','direct']], learning:[['yandex.ru',['meter.example.org']]]};
  w.allow(false);
  await assert.rejects(w.restoreBackup(backup));
  w.allow(true);
  await w.restoreBackup(backup);
  assert.match(w.route('meter.example.org'),/38871/);
  assert.match(w.route('other.org'),/38872/);
  await assert.rejects(w.restoreBackup({...backup,learning:[['yandex.ru',['127.0.0.1']]]}));
  await assert.rejects(w.restoreBackup({...backup,rules:[['*.org','direct']]}));
  assert.deepEqual(w.state.learning,backup.learning);
});

test('opt-in, batched HTTPS and WebSocket requests, exact hosts and manual overrides', async () => {
  const w = worker();
  await w.set('yandex.ru','direct');
  const url = 'https://meter.example.org/path?private=1';
  await w.request(url);
  await w.flush();
  assert.equal(w.route('meter.example.org'),'DIRECT');
  w.allow(false);
  await assert.rejects(w.toggle(true), /доступ/);
  w.allow(true);
  await w.toggle(true);
  await w.request(url);
  await w.request(url);
  await w.request('wss://socket.example.org/');
  await w.flush();
  assert.equal(w.writes(),2);
  assert.deepEqual(w.state.learning,[['yandex.ru',['meter.example.org','socket.example.org']]]);
  assert.match(w.route('meter.example.org'),/38871/);
  assert.equal(w.route('x.meter.example.org'),'DIRECT');
  await w.set('yandex.ru','vpn');
  assert.match(w.route('meter.example.org'),/38872/);
  await w.set('example.org','direct');
  assert.match(w.route('meter.example.org'),/38871/);
  await w.set('example.org','auto');
  await w.toggle(false);
  assert.equal(w.route('meter.example.org'),'DIRECT');
  assert.deepEqual(w.state.learning,[]);
});

test('ignore unrelated frames, local addresses, navigation and incognito', async () => {
  const w = worker();
  await w.set('yandex.ru','direct');
  await w.toggle(true);
  for (const host of ['127.0.0.1','[::1]','192.168.0.1','foo.local','localhost','img.yandex.ru'])
    await w.request('https://' + host);
  for (const props of [{tabId:-1},{tabId:2},{frameId:2},{type:'main_frame'},
    {initiator:'https://mail.yandex.ru'},{initiator:'https://other.org'}])
    await w.request('https://unrelated.example.org',props);
  await w.flush();
  assert.deepEqual(w.state.learning,[['yandex.ru',[]]]);
});

test('shared hosts prefer VPN in either order', () => {
  const {pacFor} = vm.runInNewContext(read('routing.js') + '; ({pacFor})');
  const rules = [['a.org','direct'],['b.org','vpn']];
  const sites = rules.map(([host]) => [host,['cdn.example.org']]);
  for (const order of [sites, [...sites].reverse()]) {
    const route = vm.runInNewContext(pacFor(rules, order) + '; FindProxyForURL');
    assert.match(route('https://cdn.example.org/','cdn.example.org'),/38872/);
  }
});

test('revocation, automatic mode and reset clear learned rules', async () => {
  for (const action of ['restore','auto','reset']) {
    const w = worker();
    await w.set('yandex.ru','direct');
    await w.toggle(true);
    await w.request('https://meter.example.org');
    await w.flush();
    if (action === 'restore') w.allow(false);
    if (action === 'auto') await w.set('yandex.ru','auto');
    else await w.send(action);
    assert.deepEqual(w.state.learning,[]);
    assert.doesNotMatch(w.route('meter.example.org') || '', /PROXY/);
  }
});
