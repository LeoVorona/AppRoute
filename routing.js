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

function pacFor(entries) {
  const rules = JSON.stringify(expanded(entries));
  return `function FindProxyForURL(url, host) {
    var rules = ${rules};
    host = host.toLowerCase().replace(/\\.$/, "");
    for (var i = 0; i < rules.length; i++) {
      var domain = rules[i][0];
      if (host === domain || host.slice(-domain.length - 1) === "." + domain)
        return rules[i][1] === "direct" ? "PROXY 127.0.0.1:38871; DIRECT" : "PROXY 127.0.0.1:38872; DIRECT";
    }
    return "DIRECT";
  }`;
}
