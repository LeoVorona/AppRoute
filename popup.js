const el = selector => document.querySelector(selector);
let tab, domain, active;
function showError(error) { el('#error').textContent = error.message; }
function render(entries) {
  active = domain && routeFor(expanded(entries),domain);
  for (const button of document.querySelectorAll('[data-mode]')) {
    button.setAttribute('aria-pressed', button.dataset.mode === active);
    button.onclick = () => update({type:'set', domain, mode:button.dataset.mode});
  }
  el('#summary').textContent = 'Правила сайтов · ' + entries.length;
  el('ul').replaceChildren();
  for (const [site, mode] of entries) {
    const row = document.createElement('li');
    row.textContent = site + ' · ' + (mode === 'vpn' ? 'VPN' : 'Напрямую');
    const remove = document.createElement('button');
    remove.textContent = '×';
    remove.title = 'Удалить правило для ' + site;
    remove.onclick = () => update({type:'set',domain:site,mode:'auto'});
    row.append(remove);
    el('ul').append(row);
  }
  el('#reset').disabled = !entries.length;
}
async function update(message) {
  const before = active;
  const buttons = document.querySelectorAll('button');
  buttons.forEach(b => b.disabled = true);
  el('#error').textContent = '';
  try {
    const result = await chrome.runtime.sendMessage(message);
    if (result.error) throw Error(result.error);
    render(result.rules);
    if (result.online === false) el('#connection').textContent =
      'AppRoute недоступен. Правила сохранены. Сейчас действует системный маршрут Windows.';
    if (result.online === true) el('#connection').textContent = 'AppRoute подключён.';
    if (domain && message.type !== 'restore' && before !== active) {
      const current = await chrome.tabs.get(tab.id);
      if (current.url === tab.url) await chrome.tabs.reload(tab.id);
      window.close();
    }
  } catch (e) { showError(e); }
  finally { buttons.forEach(b => { if (b.id !== 'reset') b.disabled = false; }); }
}
async function init() {
  [tab] = await chrome.tabs.query({active:true,currentWindow:true});
  if (tab.incognito) throw Error('Открой сайт в обычном окне Chrome.');
  try {
    domain = domainFor(tab.url);
    el('#domain').textContent = domain;
    const resources = new Map([['ozon.ru','ozone.ru'],['hh.ru','hhcdn.ru']]);
    el('#scope').textContent = 'Все вкладки и поддомены' +
      (resources.has(domain) ? ', включая ресурсы ' + resources.get(domain) : '');
    el('#choices').hidden = false;
  } catch { el('#scope').textContent = 'Открой сайт по HTTP или HTTPS.'; }
  el('#reset').onclick = () => { if (confirm('Удалить все правила сайтов?')) update({type:'reset'}); };
  render((await chrome.storage.local.get('rules')).rules || []);
  await update({type:'restore'});
}
init().catch(showError);
