importScripts('routing.js');
const settings = chrome.proxy.settings;
const ready = chrome.storage.local.get({rules:[], learning:[]});
let watched;
function watch({rules, learning}) {
  watched = {rules:expanded(rules), sites:new Map(learning)};
}
ready.then(watch);
async function probe() {
  try {
    const response = await fetch('http://127.0.0.1:38871/', {
      method:'HEAD', cache:'no-store', credentials:'omit',
      redirect:'error', signal:AbortSignal.timeout(1800)
    });
    return response.status === 400;
  } catch { return false; }
}
async function available() {
  if (await probe()) return true;
  // Confirm a failed check before changing the proxy for the whole profile.
  await new Promise(resolve => setTimeout(resolve, 600));
  return probe();
}

async function applyRules(entries, learning) {
  const current = await settings.get({incognito:false});
  const owned = current.levelOfControl === 'controlled_by_this_extension';
  if (!entries.length) {
    if (owned) await settings.clear({scope:'regular'});
    return;
  }
  if (!owned && (current.levelOfControl !== 'controllable_by_this_extension' ||
      !['direct','system'].includes(current.value.mode)))
    throw Error('Прокси Chrome уже настроен. Проверь политику браузера и другие расширения.');
  const data = pacFor(entries, learning);
  if (owned && current.value.pacScript?.data === data) return;
  await settings.set({scope:'regular', value:{mode:'pac_script', pacScript:{data, mandatory:true}}});
  const actual = await settings.get({incognito:false});
  if (actual.levelOfControl !== 'controlled_by_this_extension') throw Error('Chrome отказал в управлении прокси.');
}

async function sync(entries, learning) {
  if (!entries.length) {
    await applyRules([]);
    await chrome.alarms.clear('appRoute');
    return {rules:entries, learning};
  }
  if (!await chrome.alarms.get('appRoute'))
    await chrome.alarms.create('appRoute',{periodInMinutes:0.5});
  const online = await available();
  await applyRules(online ? entries : [], learning);
  return {rules:entries, learning, online};
}

async function change(message) {
  const {rules:previous, learning:old} = await chrome.storage.local.get({rules:[], learning:[]});
  const sites = new Map(old);
  if (sites.size && !await chrome.permissions.contains(resourceAccess)) {
    sites.clear();
    await chrome.storage.local.set({learning:[]});
    watch({rules:previous, learning:[]});
  }
  const rollback = [...sites];
  if (message.type === 'restore') return sync(previous, rollback);
  const rules = new Map(previous);
  if (message.type === 'reset') rules.clear();
  else if (message.type === 'import') {
    const backup = parseBackup(message.text);
    if (backup.learning.size && !await chrome.permissions.contains(resourceAccess))
      throw Error('Для восстановления обнаруженных доменов нужен доступ к сайтам.');
    for (const [site, mode] of backup.rules) {
      rules.set(site, mode);
      sites.delete(site);
    }
    for (const [site, hosts] of backup.learning) sites.set(site, hosts);
  } else if (message.type === 'toggle') {
    if (!rules.has(message.domain)) throw Error('Сначала выбери маршрут сайта.');
    if (message.enabled) {
      if (!await chrome.permissions.contains(resourceAccess)) throw Error('Нужен доступ к сайтам.');
      if (!sites.has(message.domain)) sites.set(message.domain, []);
    } else sites.delete(message.domain);
  } else if (message.type === 'learn') {
    let changed = false;
    for (const [site, hosts] of message.batch) {
      if (!sites.has(site)) continue;
      const before = sites.get(site);
      const after = [...new Set([...before, ...hosts])].slice(0, resourceLimit);
      if (before.length === after.length) continue;
      sites.set(site, after);
      changed = true;
    }
    if (!changed) return;
  } else {
    if (!['direct','vpn','auto'].includes(message.mode) || !/^[a-z0-9._-]+$/.test(message.domain))
      throw Error('Недопустимый адрес сайта.');
    if (message.domain === 'hh.ru') {
      for (const host of rules.keys()) {
        if (host.endsWith('.hh.ru')) rules.delete(host);
      }
    }
    if (message.mode === 'auto') rules.delete(message.domain);
    else rules.set(message.domain, message.mode);
  }
  const entries = [...rules];
  const learning = [...sites].filter(([site]) => rules.has(site));
  try {
    const result = await sync(entries, learning);
    await chrome.storage.local.set({rules:entries, learning});
    watch(result);
    return result;
  } catch (error) {
    await sync(previous, rollback).catch(() => {});
    throw error;
  }
}
let pending = Promise.resolve();
function queue(message) {
  const result = pending.then(() => change(message));
  pending = result.catch(() => {});
  return result;
}
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!['restore','set','reset','toggle','import'].includes(message.type)) return;
  queue(message).then(reply, e => reply({error:e.message}));
  return true;
});
chrome.permissions.onRemoved.addListener(() => queue({type:'restore'}));

// Batch a page's requests so that Chrome does not reinstall the PAC for every asset.
let batch = new Map();
async function observe({tabId, frameId, initiator, url, type}) {
  if (tabId < 0 || frameId !== 0 || !initiator || type === 'main_frame' || type === 'ping') return;
  if (!watched) await ready;
  if (!watched.sites.size) return;
  const source = domainFor(initiator);
  const owner = watched.rules.find(([site]) => source === site || source.endsWith('.' + site))?.[0];
  const known = watched.sites.get(owner);
  if (!known || known.length >= resourceLimit) return;
  const host = resourceHost(url);
  if (!host || known.includes(host) || batch.get(owner)?.has(host) ||
      routeFor(watched.rules, host) !== 'auto' ||
      (owner === 'speedtest.ru' && host.endsWith('.qms.ru'))) return;
  const tab = await chrome.tabs.get(tabId);
  if (tab.incognito || !tab.url || new URL(tab.url).origin !== initiator ||
      !watched.sites.has(owner)) return;
  if (!batch.size) setTimeout(() => {
    const collected = batch;
    batch = new Map();
    queue({type:'learn', batch:collected});
  }, 400);
  if (!batch.has(owner)) batch.set(owner, new Set());
  if (batch.get(owner).size < resourceLimit - known.length) batch.get(owner).add(host);
}
chrome.webRequest.onBeforeRequest.addListener(details => {
  // Tabs can disappear during lookup. Ignore opaque origins and closed tabs.
  observe(details).catch(() => {});
}, {urls:['<all_urls>']});
chrome.runtime.onStartup.addListener(() => queue({type:'restore'}));
chrome.runtime.onInstalled.addListener(() => queue({type:'restore'}));
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'appRoute') queue({type:'restore'});
});
