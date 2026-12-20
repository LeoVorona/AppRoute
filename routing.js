function domainFor(url) {
  const page = new URL(url);
  if (!['http:', 'https:'].includes(page.protocol)) throw Error('Открой сайт по HTTP или HTTPS.');
  const host = page.hostname.replace(/\.$/, '').replace(/^www\./, '');
  if (!host.includes('.') || host === 'localhost' || host.endsWith('.localhost') || /^127\./.test(host))
    throw Error('Выбери внешний сайт с доменным именем.');
  return host.endsWith('.hh.ru') ? 'hh.ru' : host;
}

function routeFor(rules, host) {
  for (const [domain, mode] of rules) {
    if (host === domain || host.endsWith('.' + domain)) return mode;
  }
  return 'auto';
}

function expanded(entries) {
  const rules = new Map(entries);
  if (rules.has('hh.ru') && !rules.has('hhcdn.ru')) rules.set('hhcdn.ru', rules.get('hh.ru'));
  if (rules.has('ozon.ru') && !rules.has('ozone.ru')) rules.set('ozone.ru', rules.get('ozon.ru'));
  return [...rules].sort((a,b) => b[0].length - a[0].length);
}

const resourceAccess = {origins:['<all_urls>']};
const resourceLimit = 128;

function parseBackup(text) {
  const invalid = Error('Неверный формат копии правил AppRoute.');
  if (typeof text !== 'string' || text.length > 2000000) throw invalid;
  let data;
  try { data = JSON.parse(text); } catch { throw invalid; }
  if (data?.appRoute !== 1 || !Array.isArray(data.rules) || !Array.isArray(data.learning)) throw invalid;
  const rules = new Map(), learning = new Map();
  for (const pair of data.rules) {
    if (!Array.isArray(pair) || pair.length !== 2) throw invalid;
    const [host, mode] = pair;
    if (typeof host !== 'string' || host.length > 253 || !/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$/.test(host) ||
        domainFor('https://' + host) !== host || rules.has(host) || !['direct','vpn'].includes(mode)) throw invalid;
    rules.set(host, mode);
  }
  for (const pair of data.learning) {
    if (!Array.isArray(pair) || pair.length !== 2) throw invalid;
    const [site, hosts] = pair;
    if (!rules.has(site) || learning.has(site) || !Array.isArray(hosts) || hosts.length > resourceLimit ||
        hosts.some(h => typeof h !== 'string' || resourceHost('https://' + h) !== h)) throw invalid;
    learning.set(site, hosts);
  }
  return {rules, learning};
}

function resourceHost(url) {
  const {protocol, hostname} = new URL(url);
  const host = hostname.replace(/\.$/, '');
  if (!['http:', 'https:', 'ws:', 'wss:'].includes(protocol) ||
      host.length > 253 || !/^(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*$/.test(host) ||
      /\.(localhost|local|internal|lan|home|arpa|invalid|test|onion)$/.test(host)) return;
  return host;
}

function resourceRoutes(entries, learning) {
  const modes = new Map(entries);
  const routes = new Map();
  for (const [site, hosts] of learning) {
    const mode = modes.get(site);
    if (!mode) continue;
    for (const host of hosts) {
      if (routes.get(host) !== 'vpn') routes.set(host, mode);
    }
  }
  return routes;
}

function pacFor(entries, learning = []) {
  const rules = JSON.stringify(expanded(entries));
  const resources = JSON.stringify(Object.fromEntries(resourceRoutes(entries, learning)));
  const speedtest = routeFor(entries, 'speedtest.ru');
  return `function FindProxyForURL(url, host) {
    var rules = ${rules};
    host = host.toLowerCase().replace(/\\.$/, "");
    for (var i = 0; i < rules.length; i++) {
      var domain = rules[i][0];
      if (host === domain || host.slice(-domain.length - 1) === "." + domain)
        return rules[i][1] === "direct" ? "PROXY 127.0.0.1:38871; DIRECT" : "PROXY 127.0.0.1:38872; DIRECT";
    }
    // Speedtest.ru uses separate measurement hosts. Explicit QMS rules above take priority.
    var speedtest = ${JSON.stringify(speedtest)};
    if (speedtest !== "auto" && (
        (/^[a-z0-9-]+\\.qms\\.ru$/.test(host) && /^(?:https?|wss?):\\/\\/[^/]+:20000(?:\\/|$)/i.test(url)) ||
        (host === "moscow1.qms.ru" && /^(?:https|wss):\\/\\/moscow1\\.qms\\.ru\\.?(?::443)?(?:\\/|$)/i.test(url)))) {
      return speedtest === "direct" ? "PROXY 127.0.0.1:38871; DIRECT" : "PROXY 127.0.0.1:38872; DIRECT";
    }
    var resources = ${resources};
    if (resources[host] === "direct") return "PROXY 127.0.0.1:38871; DIRECT";
    if (resources[host] === "vpn") return "PROXY 127.0.0.1:38872; DIRECT";
    return "DIRECT";
  }`;
}
