importScripts('routing.js');
const settings = chrome.proxy.settings;
async function readRules() {
  const {rules = []} = await chrome.storage.local.get('rules');
  return rules;
}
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

async function applyRules(entries) {
  const current = await settings.get({incognito:false});
  const owned = current.levelOfControl === 'controlled_by_this_extension';
  if (!entries.length) {
    if (owned) await settings.clear({scope:'regular'});
    return;
  }
  if (!owned && (current.levelOfControl !== 'controllable_by_this_extension' ||
      !['direct','system'].includes(current.value.mode)))
    throw Error('Прокси Chrome уже настроен. Проверь политику браузера и другие расширения.');
  const data = pacFor(entries);
  if (owned && current.value.pacScript?.data === data) return;
  await settings.set({scope:'regular', value:{mode:'pac_script', pacScript:{data, mandatory:true}}});
  const actual = await settings.get({incognito:false});
  if (actual.levelOfControl !== 'controlled_by_this_extension') throw Error('Chrome отказал в управлении прокси.');
}

async function sync(entries) {
  if (!entries.length) {
    await applyRules([]);
    await chrome.alarms.clear('appRoute');
    return {rules:entries};
  }
  if (!await chrome.alarms.get('appRoute'))
    await chrome.alarms.create('appRoute',{periodInMinutes:0.5});
  const online = await available();
  await applyRules(online ? entries : []);
  return {rules:entries, online};
}

async function change(message) {
  const previous = await readRules();
  if (message.type === 'restore') return sync(previous);
  const rules = new Map(previous);
  if (message.type === 'reset') rules.clear();
  else {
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
  try {
    const result = await sync(entries);
    await chrome.storage.local.set({rules:entries});
    return result;
  } catch (error) {
    await sync(previous).catch(() => {});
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
  queue(message).then(reply, e => reply({error:e.message}));
  return true;
});
chrome.runtime.onStartup.addListener(() => queue({type:'restore'}));
chrome.runtime.onInstalled.addListener(() => queue({type:'restore'}));
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'appRoute') queue({type:'restore'});
});
