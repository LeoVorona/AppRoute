const el = selector => document.querySelector(selector);
let tab, domain, active;
function showError(error) { el('#error').textContent = error.message; }
function render(entries, learning = []) {
  el('#copy').onclick = async () => {
    const text = JSON.stringify({appRoute:1, rules:entries, learning});
    el('#backup').value = text;
    el('#backup').select();
    try {
      await navigator.clipboard.writeText(text);
      el('#transferStatus').textContent = 'Правила скопированы.';
    } catch { el('#transferStatus').textContent = 'Нажми Ctrl+C для копирования.'; }
  };
  const manual = expanded(entries);
  const routes = resourceRoutes(entries, learning);
  active = domain && routeFor(manual,domain);
  const hosts = new Map(learning).get(domain);
  const checkbox = el('#discover');
  checkbox.disabled = !new Map(entries).has(domain);
  checkbox.checked = !!hosts;
  el('#hint').textContent = checkbox.disabled
    ? 'Сначала выбери маршрут для этого сайта и снова открой расширение.'
    : 'Маршрут найденных доменов действует во всех вкладках.' +
      (active === 'direct' ? ' Сторонние сервисы смогут увидеть твой обычный IP.' : '') +
      (hosts ? ' Первый запрос может пройти по прежнему маршруту.' : '');
  if (active === 'auto' && routes.has(resourceHost(tab.url)))
    el('#hint').textContent = 'Для этого адреса действует автоматический маршрут ' +
      (routes.get(resourceHost(tab.url)) === 'vpn' ? 'через VPN' : 'напрямую') + '. Можно выбрать свой маршрут.';
  el('#found').hidden = !hosts;
  el('#hosts').replaceChildren();
  if (hosts) {
    el('#count').textContent = 'Найдено доменов · ' + hosts.length + ' из ' + resourceLimit;
    for (const host of [...hosts].sort()) {
      const row = document.createElement('li');
      row.textContent = host;
      const mode = routeFor(manual, host);
      const badge = document.createElement('small');
      badge.textContent = ((mode === 'auto' ? routes.get(host) : mode) === 'vpn' ? 'VPN' : 'Напрямую') +
        (mode === 'auto' ? '' : ' · правило');
      row.append(badge);
      el('#hosts').append(row);
    }
  }
  for (const button of document.querySelectorAll('[data-mode]')) {
    button.setAttribute('aria-pressed', button.dataset.mode === active);
    button.onclick = () => update({type:'set', domain, mode:button.dataset.mode});
  }
  el('#summary').textContent = 'Правила сайтов · ' + entries.length;
  el('#rules').replaceChildren();
  for (const [site, mode] of entries) {
    const row = document.createElement('li');
    row.textContent = site + ' · ' + (mode === 'vpn' ? 'VPN' : 'Напрямую');
    const remove = document.createElement('button');
    remove.textContent = '×';
    remove.title = 'Удалить правило для ' + site;
    remove.onclick = () => update({type:'set',domain:site,mode:'auto'});
    row.append(remove);
    el('#rules').append(row);
  }
  el('#reset').disabled = !entries.length;
}
async function update(message) {
  const before = active;
  const checkbox = el('#discover');
  const disabled = checkbox.disabled;
  checkbox.disabled = true;
  const buttons = document.querySelectorAll('button');
  buttons.forEach(b => b.disabled = true);
  el('#error').textContent = '';
  try {
    const result = await chrome.runtime.sendMessage(message);
    if (result.error) throw Error(result.error);
    render(result.rules, result.learning);
    if (message.type === 'import') {
      el('#backup').value = '';
      el('#transferStatus').textContent = 'Правила импортированы.';
    }
    if (result.online === false) el('#connection').textContent =
      'AppRoute недоступен. Правила сохранены. Сейчас действует системный маршрут Windows.';
    if (result.online === true) el('#connection').textContent = 'AppRoute подключён.';
    if (domain && message.type !== 'restore' && (before !== active || message.type === 'toggle')) {
      const current = await chrome.tabs.get(tab.id);
      if (current.url === tab.url) await chrome.tabs.reload(tab.id);
      window.close();
    }
  } catch (e) {
    checkbox.disabled = disabled;
    if (message.type === 'toggle') checkbox.checked = !message.enabled;
    showError(e);
  }
  finally { buttons.forEach(b => { if (b.id !== 'reset') b.disabled = false; }); }
}
async function init() {
  [tab] = await chrome.tabs.query({active:true,currentWindow:true});
  if (tab.incognito) throw Error('Открой сайт в обычном окне Chrome.');
  try {
    domain = domainFor(tab.url);
    el('#domain').textContent = domain;
    const resources = new Map([['ozon.ru','ozone.ru'],['hh.ru','hhcdn.ru'],['speedtest.ru','измерительных серверов qms.ru']]);
    el('#scope').textContent = 'Все вкладки и поддомены' +
      (resources.has(domain) ? ', включая ресурсы ' + resources.get(domain) : '');
    el('#choices').hidden = false;
  } catch { el('#scope').textContent = 'Открой сайт по HTTP или HTTPS.'; }
  el('#reset').onclick = () => { if (confirm('Удалить все правила сайтов?')) update({type:'reset'}); };
  el('#import').onclick = async () => {
    try {
      const text = el('#backup').value;
      const backup = parseBackup(text);
      if (!confirm('Добавить правила для ' + backup.rules.size + ' сайтов? Правила совпадающих сайтов будут заменены. Импортируй только свою копию.')) return;
      if (backup.learning.size && !await chrome.permissions.request(resourceAccess))
        throw Error('Для восстановления обнаруженных доменов нужен доступ к сайтам.');
      await update({type:'import', text});
    } catch (error) { showError(error); }
  };
  el('#discover').onchange = async event => {
    const checkbox = event.target;
    const enabled = checkbox.checked;
    try {
      if (enabled && !await chrome.permissions.request(resourceAccess))
        throw Error('Для обнаружения доменов разреши доступ к сайтам.');
      await update({type:'toggle', domain, enabled});
    } catch (error) {
      checkbox.checked = false;
      showError(error);
    }
  };
  const state = await chrome.storage.local.get({rules:[], learning:[]});
  render(state.rules, state.learning);
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !changes.learning) return;
    chrome.storage.local.get({rules:[], learning:[]}).then(s => render(s.rules, s.learning));
  });
  await update({type:'restore'});
}
init().catch(showError);
