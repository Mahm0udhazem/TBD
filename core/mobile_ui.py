"""The phone app: one shell, one script, one service worker.

Every screen the desktop window has is reachable from here, and every action
the CLI can take on the host has a button, with the host's own privilege check
deciding whether it works. Where a control cannot be mirrored honestly on a
phone, the screen says why instead of hiding it.

The markup and script are strings because they are served by the small server
in core.mobile and must ship inside the app bundle with no build step.
"""

APP_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0b0e14">
<meta name="color-scheme" content="dark">
<title>TBD</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon-192.png" sizes="192x192">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="TBD">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style>
:root{color-scheme:dark;--bg:#0b0e14;--card:#121722;--line:#1f2733;--text:#e8ecf1;
--muted:#8a94a6;--ok:#5bd67f;--warn:#ffc95b;--bad:#ff8a8a;--accent:#4dabf7}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
-webkit-text-size-adjust:100%}
body{padding-bottom:calc(72px + env(safe-area-inset-bottom))}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:10px;
padding:12px 14px;background:rgba(11,14,20,.95);backdrop-filter:blur(8px);
border-bottom:1px solid var(--line)}
header h1{font-size:17px;margin:0;letter-spacing:.02em;flex:1;white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
.badge{font-size:12px;padding:5px 11px;border-radius:999px;background:#14351f;color:var(--ok);
white-space:nowrap}
.badge.alert{background:#3a1618;color:var(--bad)}
.badge.paused{background:#3a2f14;color:var(--warn)}
main{padding:12px;display:grid;gap:12px;max-width:720px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px}
.card h2{font-size:11px;text-transform:uppercase;letter-spacing:.09em;color:var(--muted);
margin:0 0 10px}
.row{display:flex;justify-content:space-between;gap:12px;padding:7px 0;
border-bottom:1px solid #1a212c;font-size:15px}
.row:last-child{border-bottom:0}
.row .k{color:var(--muted)}
.row .v{text-align:right;word-break:break-word}
.mono{font-variant-numeric:tabular-nums}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
button{font:inherit;border-radius:12px;border:1px solid var(--line);background:#1a2231;
color:var(--text);padding:10px 13px;min-height:42px;cursor:pointer}
button:active{background:#243044}
button.primary{background:#1d4ed8;border-color:#1d4ed8}
button.danger{background:#3a1618;border-color:#5b2326;color:#ffb4b4}
button.ghost{background:transparent}
button.small{min-height:34px;padding:6px 10px;font-size:13px}
button:disabled{opacity:.45}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
input,select{font:inherit;flex:1;min-width:0;padding:10px 12px;border-radius:12px;
border:1px solid var(--line);background:#0d1219;color:var(--text);min-height:42px}
label.field{display:grid;gap:5px;margin:8px 0;font-size:13px;color:var(--muted)}
label.check{display:flex;align-items:center;gap:10px;padding:7px 0;font-size:15px;
color:var(--text)}
label.check input{flex:0 0 auto;width:20px;height:20px;min-height:0}
pre{white-space:pre-wrap;word-break:break-word;font-size:12.5px;color:#9aa4b5;margin:0;
font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.hint{color:var(--muted);font-size:13px;margin:8px 0 0}
.msg{margin-top:8px;font-size:13px;word-break:break-word}
footer{padding:18px 16px 28px;color:#5c6677;font-size:12px;text-align:center}
nav.tabs{position:fixed;left:0;right:0;bottom:0;z-index:6;display:flex;
background:rgba(13,18,25,.97);border-top:1px solid var(--line);
padding-bottom:env(safe-area-inset-bottom)}
nav.tabs a{flex:1;text-align:center;padding:9px 2px 8px;color:var(--muted);
text-decoration:none;font-size:11px;letter-spacing:.02em}
nav.tabs a b{display:block;font-size:17px;font-weight:500;line-height:1.3}
nav.tabs a.on{color:var(--accent)}
.list{display:grid;gap:2px}
.item{display:flex;align-items:center;gap:10px;justify-content:space-between;
padding:9px 0;border-bottom:1px solid #1a212c}
.item:last-child{border-bottom:0}
.item .who{min-width:0;flex:1}
.item .who div:first-child{font-size:14.5px;word-break:break-word}
.item .meta{color:var(--muted);font-size:12px;word-break:break-word}
.item .acts{display:flex;gap:6px;flex:0 0 auto}
a.tile{display:flex;justify-content:space-between;align-items:center;gap:10px;
padding:12px 0;border-bottom:1px solid #1a212c;color:var(--text);text-decoration:none}
a.tile:last-child{border-bottom:0}
a.tile span.hint{font-size:12px;display:block;margin:2px 0 0}
#pairing{display:none}
#pairing.on{display:block}
#pairing input{width:100%;text-align:center;letter-spacing:.4em;font-size:22px}
#app.off{display:none}
.danger-zone{border-color:#5b2326}
.job{margin-top:10px}
.toast{position:fixed;left:12px;right:12px;bottom:calc(78px + env(safe-area-inset-bottom));
z-index:7;padding:12px 14px;border-radius:14px;background:#1a2231;border:1px solid var(--line);
font-size:14px;box-shadow:0 8px 24px rgba(0,0,0,.45);max-width:696px;margin:0 auto}
.toast.ok{border-color:#2c6b41;color:#b8f3c9}
.toast.bad{border-color:#5b2326;color:#ffc2c2}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.dot.on{background:var(--ok)}.dot.off{background:#3a4250}
</style>
</head>
<body>
<header>
  <button id="back" class="ghost small" type="button" hidden aria-label="Back">&#8592;</button>
  <h1 id="title">TBD</h1>
  <span id="status" class="badge">Connecting</span>
</header>
<main>
  <section id="pairing" class="card">
    <h2>Pair this phone</h2>
    <p class="hint">On the host, run <b>tbd mobile pair</b> and type the six digits it prints.
    The code works once and expires in ten minutes.</p>
    <form id="pairform" autocomplete="off">
      <input id="code" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6"
             placeholder="000000" aria-label="Pairing code" required>
      <div class="actions">
        <button class="primary" type="submit">Pair</button>
      </div>
    </form>
    <p id="pairmsg" class="msg"></p>
  </section>
  <div id="app" class="off"></div>
</main>
<footer id="foot">Every change made here is written to the host log.</footer>
<div id="toast" class="toast" hidden></div>
<nav class="tabs" id="tabs">
  <a href="#/overview" data-tab="overview"><b>&#9678;</b>Overview</a>
  <a href="#/network" data-tab="network"><b>&#8644;</b>Network</a>
  <a href="#/files" data-tab="files"><b>&#9635;</b>Files</a>
  <a href="#/scan" data-tab="scan"><b>&#8981;</b>Scan</a>
  <a href="#/system" data-tab="system"><b>&#9776;</b>System</a>
</nav>
<script src="/app.js" defer></script>
</body>
</html>
"""

APP_JS = """(function () {
  'use strict';

  var session = {payload: null, mode: 'local', caps: {}};
  var poller = null;

  // ------------------------------------------------------------ DOM helpers ---
  function el(tag, cls, content) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (content !== undefined && content !== null) { node.textContent = String(content); }
    return node;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
    return node;
  }

  function card(title) {
    var node = el('section', 'card');
    if (title) { node.appendChild(el('h2', null, title)); }
    return node;
  }

  function row(key, value, cls) {
    var line = el('div', 'row');
    line.appendChild(el('span', 'k', key));
    var v = el('span', 'v' + (cls ? ' ' + cls : ''), value);
    line.appendChild(v);
    return line;
  }

  function hint(textValue) { return el('p', 'hint', textValue); }

  function button(label, handler, cls) {
    var node = el('button', cls || '', label);
    node.type = 'button';
    node.addEventListener('click', handler);
    return node;
  }

  function actions() {
    var node = el('div', 'actions');
    for (var i = 0; i < arguments.length; i += 1) { node.appendChild(arguments[i]); }
    return node;
  }

  function field(labelText, input) {
    var wrap = el('label', 'field');
    wrap.appendChild(el('span', null, labelText));
    wrap.appendChild(input);
    return wrap;
  }

  function input(value, placeholder, type) {
    var node = el('input');
    node.type = type || 'text';
    if (value !== undefined && value !== null) { node.value = String(value); }
    if (placeholder) { node.placeholder = placeholder; }
    return node;
  }

  function check(labelText, checked) {
    var wrap = el('label', 'check');
    var box = el('input');
    box.type = 'checkbox';
    box.checked = !!checked;
    wrap.appendChild(box);
    wrap.appendChild(el('span', null, labelText));
    wrap.box = box;
    return wrap;
  }

  function itemLine(title, meta, buttons) {
    var line = el('div', 'item');
    var who = el('div', 'who');
    who.appendChild(el('div', null, title));
    if (meta) { who.appendChild(el('div', 'meta', meta)); }
    line.appendChild(who);
    if (buttons && buttons.length) {
      var acts = el('div', 'acts');
      buttons.forEach(function (b) { acts.appendChild(b); });
      line.appendChild(acts);
    }
    return line;
  }

  var toastTimer = null;

  function toast(ok, text) {
    var node = document.getElementById('toast');
    node.textContent = text || (ok ? 'Done.' : 'Refused.');
    node.className = 'toast ' + (ok ? 'ok' : 'bad');
    node.hidden = false;
    if (toastTimer) { window.clearTimeout(toastTimer); }
    toastTimer = window.setTimeout(function () { node.hidden = true; }, 5000);
  }

  function message(target, ok, text) {
    target.textContent = text || (ok ? 'Done.' : 'Refused.');
    target.className = 'msg ' + (ok ? 'ok' : 'bad');
  }

  // -------------------------------------------------------------- transport ---
  function api(path) {
    return window.fetch(path, {headers: {'Accept': 'application/json'}, cache: 'no-store'})
      .then(function (response) {
        if (response.status === 401) { showPairing(''); throw new Error('unpaired'); }
        return response.json().then(function (data) {
          return {ok: response.ok, status: response.status, data: data};
        });
      });
  }

  function post(path, body) {
    return window.fetch(path, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-TBD-Client': 'mobile'},
      body: JSON.stringify(body || {})
    }).then(function (response) {
      if (response.status === 401) { showPairing(''); }
      return response.json().then(function (data) {
        return {ok: response.ok, status: response.status, data: data};
      });
    });
  }

  function act(path, body, target, after) {
    if (target) { message(target, true, 'Working.'); }
    post(path, body).then(function (result) {
      var text = result.data.message || result.data.detail;
      if (target) { message(target, result.ok, text); }
      toast(result.ok, text);
      if (after) { after(result); }
    }).catch(function () {
      if (target) { message(target, false, 'The host did not answer.'); }
      toast(false, 'The host did not answer.');
    });
  }

  // ---------------------------------------------------------------- pairing ---
  var pairing = document.getElementById('pairing');
  var appBox = document.getElementById('app');

  function setStatus(text, cls) {
    var badge = document.getElementById('status');
    badge.className = 'badge' + (cls ? ' ' + cls : '');
    badge.textContent = text;
  }

  function showPairing(text) {
    pairing.classList.add('on');
    appBox.classList.add('off');
    document.getElementById('pairmsg').textContent = text || '';
    setStatus('Not paired', 'paused');
    stopPolling();
  }

  function showApp() {
    pairing.classList.remove('on');
    appBox.classList.remove('off');
  }

  function onPair(event) {
    event.preventDefault();
    var code = document.getElementById('code').value.trim();
    var target = document.getElementById('pairmsg');
    post('/api/pair', {code: code, label: navigator.platform || 'phone'})
      .then(function (result) {
        if (result.ok) {
          message(target, true, 'Paired.');
          loadState();
        } else {
          message(target, false, result.data.detail || 'That code did not work.');
        }
      });
  }

  // ------------------------------------------------------------------- jobs ---
  function jobPanel(container) {
    var box = el('div', 'job');
    container.appendChild(box);
    return box;
  }

  function pollJob(box, onDone) {
    api('/api/job').then(function (result) {
      var job = result.data || {};
      clear(box);
      if (job.state === 'idle') { return; }
      var line = el('div', 'row');
      line.appendChild(el('span', 'k', job.kind || 'job'));
      var state = el('span', 'v ' + (job.state === 'failed' ? 'bad' : job.state === 'done' ? 'ok' : 'warn'),
                     job.state + (job.elapsed ? ' ' + job.elapsed + 's' : ''));
      line.appendChild(state);
      box.appendChild(line);
      box.appendChild(hint(job.message || ''));
      if (job.data) { renderJobData(box, job); }
      if (job.state === 'running') {
        window.setTimeout(function () { pollJob(box, onDone); }, 1200);
      } else if (onDone) {
        onDone(job);
      }
    }).catch(function () {});
  }

  function renderJobData(box, job) {
    var data = job.data;
    if (!data) { return; }
    if (data.findings && data.findings.length) {
      var pre = el('pre', null, data.findings.join('\\n'));
      box.appendChild(pre);
    } else if (data.results && data.results.length) {
      var list = el('pre', null, data.results.map(function (r) {
        return '[' + (r.score || 0) + '] ' + r.path;
      }).join('\\n'));
      box.appendChild(list);
    } else {
      box.appendChild(el('pre', null, JSON.stringify(data, null, 2)));
    }
    if (data.kind === 'file' && data.verdict && data.verdict !== 'CLEAN') {
      var target = el('p', 'msg');
      box.appendChild(target);
      box.appendChild(actions(button('Quarantine this file', function () {
        act('/api/quarantine/scanned', {}, target, function () { refreshSoon(); });
      }, 'danger')));
    }
  }

  function startJob(path, body, box, onDone) {
    post(path, body).then(function (result) {
      if (!result.ok) {
        clear(box);
        box.appendChild(hint(result.data.detail || result.data.message || 'Refused.'));
        return;
      }
      pollJob(box, onDone);
    });
  }

  function refreshSoon() {
    window.setTimeout(function () { loadState(); render(); }, 600);
  }

  // ----------------------------------------------------------------- router ---
  function currentRoute() {
    var hash = (window.location.hash || '#/overview').replace(/^#/, '');
    if (!hash) { return '/overview'; }
    return hash;
  }

  function go(hash) {
    if (window.location.hash === '#' + hash) { render(); return; }
    window.location.hash = '#' + hash;
  }

  function render() {
    var route = currentRoute();
    var target = clear(appBox);
    var title = document.getElementById('title');
    var back = document.getElementById('back');
    var root = route.split('/').filter(Boolean)[0] || 'overview';
    back.hidden = !(route.split('/').length > 2);
    var TITLES = {'/overview': 'TBD', '/network': 'Network', '/files': 'Quarantine',
                  '/scan': 'Scan', '/system': 'System', '/system/processes': 'Processes',
                  '/system/feeds': 'Feeds', '/system/update': 'Definitions',
                  '/system/canary': 'Canary', '/system/doctor': 'Doctor',
                  '/system/log': 'Log', '/system/devices': 'Phones',
                  '/system/unit': 'Service unit', '/settings': 'Settings'};
    title.textContent = TITLES[route] || 'TBD';
    Array.prototype.forEach.call(document.querySelectorAll('nav.tabs a'), function (link) {
      link.className = (link.getAttribute('data-tab') === root) ? 'on' : '';
    });
    var screen = SCREENS[route] || SCREENS['/overview'];
    screen(target);
  }

  function startPolling() {
    stopPolling();
    poller = window.setInterval(function () {
      if (currentRoute() === '/overview') { loadState(true); }
    }, 5000);
  }

  function stopPolling() {
    if (poller) { window.clearInterval(poller); poller = null; }
  }

  function loadState(quiet) {
    api('/api/state').then(function (result) {
      session.payload = result.data;
      session.mode = result.data.mode || 'local';
      session.caps = result.data.actions || {};
      showApp();
      setStatusFrom(result.data);
      saveState(result.data);
      if (currentRoute() === '/overview') { render(); }
      if (!quiet) { startPolling(); }
    }).catch(function (error) {
      if (String(error && error.message) === 'unpaired') { return; }
      var cached = cachedState();
      if (cached) {
        session.payload = cached.payload;
        showApp();
        render();
        showOffline(cached.at);
        return;
      }
      showOffline(0);
    });
  }

  function setStatusFrom(payload) {
    var state = payload.state || {};
    var text = state.status_text || 'Unknown';
    if (Number(state.threats || 0) > 0) { setStatus(text, 'alert'); }
    else if (text === 'Protection paused') { setStatus(text, 'paused'); }
    else { setStatus(text, ''); }
  }

  function saveState(payload) {
    try {
      window.localStorage.setItem('tbd.lastState',
        JSON.stringify({at: Date.now(), payload: payload}));
    } catch (error) { /* private mode: nothing to cache */ }
  }

  function cachedState() {
    try {
      var raw = window.localStorage.getItem('tbd.lastState');
      var parsed = raw ? JSON.parse(raw) : null;
      if (parsed && parsed.payload && parsed.payload.state) { return parsed; }
    } catch (error) { /* a corrupt cache is the same as no cache */ }
    return null;
  }

  function showOffline(at) {
    setStatus('Offline', 'paused');
    document.getElementById('foot').textContent = at
      ? 'Offline. Showing the last update from ' + new Date(at).toLocaleTimeString() + '.'
      : 'Offline. The host did not answer.';
  }

  // --------------------------------------------------------------- screens ---
  var SCREENS = {};

  SCREENS['/overview'] = function (root) {
    var payload = session.payload || {state: {}, actions: {}};
    var state = payload.state || {};
    var caps = payload.actions || {};

    var protection = card('Protection');
    protection.appendChild(row('Threats blocked', state.threats || 0));
    protection.appendChild(row('Canaries', state.canaries || 0));
    protection.appendChild(row('Quarantined', state.quarantine || 0));
    protection.appendChild(row('Shields running', state.shields_running || '0/0'));
    protection.appendChild(row('Host', state.hostname || ''));
    protection.appendChild(row('Uptime', state.uptime || ''));
    protection.appendChild(row('Privileges', state.privileges || ''));
    root.appendChild(protection);

    var shields = card('Shields');
    var shieldBox = el('div', 'list');
    var shieldState = state.shields || {};
    var names = Object.keys(shieldState);
    if (!names.length) {
      shieldBox.appendChild(hint('No shield reports state in this process.'));
    }
    names.forEach(function (name) {
      var running = !!shieldState[name];
      var toggle = button(running ? 'On' : 'Off', function () {
        act('/api/shield', {name: name, enabled: !running}, messageBox);
      }, running ? 'small' : 'small danger');
      var line = el('div', 'item');
      var who = el('div', 'who');
      var label = el('div');
      label.appendChild(el('span', 'dot ' + (running ? 'on' : 'off')));
      label.appendChild(el('span', null, name));
      who.appendChild(label);
      line.appendChild(who);
      var acts = el('div', 'acts');
      acts.appendChild(toggle);
      line.appendChild(acts);
      shieldBox.appendChild(line);
    });
    shields.appendChild(shieldBox);
    var messageBox = el('p', 'msg');
    shields.appendChild(messageBox);
    shields.appendChild(hint(caps.shields
      ? 'A shield switched off here stays off until it is switched back on.'
      : 'The shields are not owned by this process, so they cannot be switched here. Run tbd run.'));
    root.appendChild(shields);

    var bans = state.bans || [];
    var banCard = card('Banned addresses');
    if (!bans.length) {
      banCard.appendChild(hint('No address is banned right now.'));
    }
    bans.forEach(function (ban) {
      var lift = button('Lift', function () {
        act('/api/unban', {address: ban.ip}, banMsg);
      }, 'small');
      banCard.appendChild(itemLine(ban.ip,
        ban.count + ' failures, ' + Math.round((ban.remaining || 0) / 60) + ' min left',
        [lift]));
    });
    var banMsg = el('p', 'msg');
    banCard.appendChild(banMsg);
    root.appendChild(banCard);

    var events = card('Recent events');
    var lines = state.events || [];
    events.appendChild(el('pre', null, lines.length ? lines.join('\\n') : 'Nothing reported yet.'));
    root.appendChild(events);

    var block = card('Block an address');
    var addressInput = input('', '203.0.113.9');
    var blockMsg = el('p', 'msg');
    var blockButton = button('Block', function () {
      var value = addressInput.value.trim();
      if (value) { act('/api/block', {address: value}, blockMsg); }
    }, 'danger');
    blockButton.disabled = !caps.block;
    block.appendChild(field('Address or CIDR block', addressInput));
    block.appendChild(actions(blockButton));
    block.appendChild(blockMsg);
    block.appendChild(hint(caps.block
      ? 'Adds a TBD firewall rule that blocks this address inbound.'
      : (caps.detail || 'This host has no firewall backend TBD can control.')));
    root.appendChild(block);

    var security = card('How this app is exposed');
    var bind = payload.bind || {};
    security.appendChild(row('Listening on',
      (bind.host || '') + ':' + (bind.port || '')));
    security.appendChild(row('Reachable', bind.wide
      ? 'every device on your network' : 'this host only'));
    security.appendChild(row('Mode', payload.mode === 'remote'
      ? 'through a tunnel, over https' : 'on your own network'));
    security.appendChild(hint(bind.wide
      ? 'This port answers every device on your network. Only a phone paired on the host '
        + 'gets past the login, and every attempt is written to the host log.'
      : 'This port answers this host only.'));
    if (payload.mode === 'remote') {
      security.appendChild(hint('Remote access is on. A request that is not https, or has no '
        + 'paired phone, is answered as if the page did not exist.'));
    }
    root.appendChild(security);

    var alerts = card('Alerts');
    alerts.appendChild(actions(
      button('Turn on notifications', function () {
        if (!window.Notification) { alertHint.textContent = 'This browser has no notifications.'; return; }
        window.Notification.requestPermission().then(function (result) {
          alertHint.textContent = result === 'granted'
            ? 'Notifications are on while the app is open.'
            : 'Notifications stay off. Telegram still reaches you.';
        });
      }),
      button('Unpair this phone', function () {
        post('/api/logout', {}).then(function () {
          showPairing('This phone was unpaired. Pair it again to use it.');
        });
      })
    ));
    var alertHint = hint('Alerts show while this app is open. For a closed phone, '
      + 'use the Telegram alerts TBD already sends.');
    alerts.appendChild(alertHint);
    root.appendChild(alerts);
  };

  SCREENS['/network'] = function (root) {
    var box = card('Firewall');
    box.appendChild(hint('Reading the firewall.'));
    root.appendChild(box);
    api('/api/network').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Firewall'));
      var data = result.data || {};
      var caps = data.capabilities || {};
      box.appendChild(row('Backend', data.backend || 'none'));
      box.appendChild(row('Filtering', data.enabled ? 'on' : 'off', data.enabled ? 'ok' : 'warn'));
      box.appendChild(row('TBD rules', (data.rules || []).length));
      var msg = el('p', 'msg');
      var toggle = button(data.enabled ? 'Turn filtering off' : 'Turn filtering on',
        function () { act('/api/firewall/enabled', {enabled: !data.enabled}, msg, refresh); },
        'small');
      toggle.disabled = !caps.rules;
      box.appendChild(actions(toggle));
      box.appendChild(msg);
      box.appendChild(hint(caps.rules
        ? 'This switches the host firewall profile, the same switch the CLI uses.'
        : (caps.detail || 'This host has no firewall backend TBD can control.')));

      var addCard = card('Add a rule');
      var action = el('select');
      [['block', 'Block'], ['allow', 'Allow']].forEach(function (pair) {
        var option = el('option', null, pair[1]);
        option.value = pair[0];
        action.appendChild(option);
      });
      var direction = el('select');
      [['out', 'Outgoing'], ['in', 'Incoming']].forEach(function (pair) {
        var option = el('option', null, pair[1]);
        option.value = pair[0];
        direction.appendChild(option);
      });
      var addressField = input('', '203.0.113.9 or 203.0.113.0/24');
      var portField = input('', '443 or 8000-8010');
      var protocol = el('select');
      ['tcp', 'udp', 'any'].forEach(function (name) {
        var option = el('option', null, name);
        option.value = name;
        protocol.appendChild(option);
      });
      var programField = input('', '/usr/bin/example');
      var labelField = input('', 'what this is for');
      var addMsg = el('p', 'msg');
      var addButton = button('Add rule', function () {
        act('/api/firewall/rule', {
          action: action.value, direction: direction.value,
          address: addressField.value.trim(), port: portField.value.trim(),
          protocol: protocol.value, program: programField.value.trim(),
          label: labelField.value.trim()
        }, addMsg, refresh);
      }, 'primary');
      addButton.disabled = !caps.rules;
      addCard.appendChild(field('Action', action));
      addCard.appendChild(field('Direction', direction));
      addCard.appendChild(field('Address or range', addressField));
      addCard.appendChild(field('Port or range', portField));
      addCard.appendChild(field('Protocol', protocol));
      addCard.appendChild(field('Program path (needs a program-capable backend)', programField));
      addCard.appendChild(field('Label', labelField));
      addCard.appendChild(actions(addButton));
      addCard.appendChild(addMsg);
      root.appendChild(addCard);

      var rulesCard = card('Rules');
      var rules = data.rules || [];
      if (!rules.length) { rulesCard.appendChild(hint('TBD owns no rule on this host yet.')); }
      rules.forEach(function (rule) {
        var remove = button('Delete', function () {
          act('/api/firewall/delete', {id: rule.id}, rulesMsg, refresh);
        }, 'small danger');
        var bits = [rule.action, rule.direction, rule.address || rule.port || rule.program]
          .filter(Boolean).join(' ');
        rulesCard.appendChild(itemLine(bits, (rule.label || '') + ' ' + (rule.id || ''), [remove]));
      });
      var rulesMsg = el('p', 'msg');
      rulesCard.appendChild(rulesMsg);
      root.appendChild(rulesCard);

      var programs = (data.programs || []);
      if (programs.length) {
        var programCard = card('Blocked programs');
        programs.forEach(function (rule) {
          var unblock = button('Unblock', function () {
            act('/api/program/unblock', {path: rule.program}, programMsg, refresh);
          }, 'small');
          programCard.appendChild(itemLine(rule.program, rule.label || '', [unblock]));
        });
        var programMsg = el('p', 'msg');
        programCard.appendChild(programMsg);
        root.appendChild(programCard);
      }

      var vpnCard = card('VPN');
      vpnCard.appendChild(hint('Reading the tunnels.'));
      root.appendChild(vpnCard);
      api('/api/vpn').then(function (vpn) {
        clear(vpnCard);
        vpnCard.appendChild(el('h2', null, 'VPN'));
        var data = vpn.data || {};
        var tunnels = data.tunnels || [];
        var vpnMsg = el('p', 'msg');
        if (!data.supported && !tunnels.length) {
          vpnCard.appendChild(hint(data.reason || 'Tunnel control is not available here.'));
          return;
        }
        if (!tunnels.length) {
          vpnCard.appendChild(hint('No profile imported yet. Import one on the host with '
            + 'tbd vpn import FILE.'));
        }
        tunnels.forEach(function (tunnel) {
          var flip = button(tunnel.active ? 'Disconnect' : 'Connect', function () {
            act(tunnel.active ? '/api/vpn/down' : '/api/vpn/up', {name: tunnel.name},
                vpnMsg, refresh);
          }, 'small');
          var endpoints = tunnel.endpoints || [];
          var buttons = [flip];
          if (endpoints.length > 1) {
            buttons.unshift(button('Next server', function () {
              act('/api/vpn/switch', {name: tunnel.name}, vpnMsg, refresh);
            }, 'small'));
          }
          if (tunnel.driver === false && !tunnel.active) { flip.disabled = true; }
          var note = (tunnel.kind || '') + ' \u00b7 '
            + (tunnel.active ? 'connected' : 'stopped');
          if (tunnel.driver === false) {
            note += ' \u00b7 ' + (tunnel.driver_reason || 'driver not installed');
          }
          if (tunnel.interface && tunnel.interface !== tunnel.name) {
            note += ' \u00b7 ' + tunnel.interface;
          }
          var exit = '';
          (tunnel.peers || []).forEach(function (peer) {
            if (!exit && peer.endpoint) { exit = peer.endpoint; }
          });
          if (tunnel.active && exit) { note += ' \u00b7 ' + exit; }
          else if (endpoints.length > 1) { note += ' \u00b7 ' + endpoints.length + ' servers'; }
          vpnCard.appendChild(itemLine(tunnel.name, note, buttons));
        });
        var protection = data.protection || {};
        if (protection.tunnel && !protection.armed) {
          vpnCard.appendChild(hint('Connected, but the kill switch is off: if this tunnel '
            + 'drops, traffic goes out unprotected.'));
        }
        var killswitch = data.killswitch || {};
        if (killswitch.available) {
          var flipKs = button(killswitch.armed ? 'Turn off kill switch'
                                               : 'Turn on kill switch', function () {
            act('/api/vpn/killswitch', {on: !killswitch.armed}, vpnMsg, refresh);
          }, 'small');
          flipKs.disabled = !killswitch.can_edit && !killswitch.armed;
          vpnCard.appendChild(itemLine('Kill switch',
            (killswitch.armed ? 'armed' : 'off')
              + (killswitch.interface ? ' \u00b7 ' + killswitch.interface : ''), [flipKs]));
          vpnCard.appendChild(hint('While it is armed this host may only talk to the tunnel. '
            + 'If the tunnel drops, everything else stays blocked until you turn it off.'));
        }
        var ipCheck = data.ip_check || {};
        if (ipCheck.enabled) {
          var checkIp = button('Check', function () {
            post('/api/vpn/ip', {}).then(function (result) {
              var body = result.data || {};
              message(vpnMsg, result.ok, body.message || '');
            });
          }, 'small');
          vpnCard.appendChild(itemLine('Public IP',
            'asked of ' + ipCheck.url, [checkIp]));
        } else if (tunnels.length) {
          vpnCard.appendChild(hint('The public IP check is off. Set vpn.ip_check_url '
            + 'to an address that answers with the caller\u2019s IP to turn it on.'));
        }
        var dns = data.dns || [];
        if (dns.length) {
          vpnCard.appendChild(hint('DNS through the tunnel: '
            + dns.map(function (item) { return item.server; }).join(', ')));
        }
        vpnCard.appendChild(vpnMsg);
      });

      if (session.mode === 'local') {
        var air = card('Emergency');
        air.className = 'card danger-zone';
        air.appendChild(el('h2', null, 'Cut the network'));
        air.appendChild(hint('Disables the network adapters on the host. This is the desktop '
          + 'airgap button. Restoring it needs a keyboard on the host, and if this phone is '
          + 'connected through a tunnel it cuts that too, so it is not offered remotely.'));
        var airMsg = el('p', 'msg');
        air.appendChild(actions(
          button('Isolate', function () {
            act('/api/isolate', {}, airMsg, refresh);
          }, 'danger'),
          button('Restore', function () {
            act('/api/network/restore', {}, airMsg, refresh);
          })
        ));
        air.appendChild(airMsg);
        root.appendChild(air);
      } else {
        var remoteNote = card('Emergency');
        remoteNote.appendChild(el('h2', null, 'Cut the network'));
        remoteNote.appendChild(hint('Not offered through a tunnel: it would cut the connection '
          + 'needed to undo it. Use the desktop window or a keyboard on the host.'));
        root.appendChild(remoteNote);
      }
    });

    function refresh() { refreshSoon(); }
  };

  SCREENS['/files'] = function (root) {
    var box = card('Quarantine');
    box.appendChild(hint('Reading the vault.'));
    root.appendChild(box);
    api('/api/quarantine').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Quarantine'));
      var data = result.data || {};
      if (data.error) { box.appendChild(hint(data.error)); }
      box.appendChild(row('Files held', data.count || 0));
      var msg = el('p', 'msg');
      (data.items || []).forEach(function (item) {
        var restore = button('Restore', function () {
          act('/api/quarantine/restore', {id: item.id}, msg, function () { refreshSoon(); });
        }, 'small');
        var remove = button('Delete', function () {
          act('/api/quarantine/delete', {id: item.id}, msg, function () { refreshSoon(); });
        }, 'small danger');
        box.appendChild(itemLine(item.filename || item.id,
          (item.original_path || '') + ' | ' + (item.threat_name || '') + ' | '
          + (item.timestamp || '') + ' | ' + (item.protection || ''), [restore, remove]));
      });
      if (!(data.items || []).length) { box.appendChild(hint('Nothing is held.')); }
      box.appendChild(msg);
      box.appendChild(hint('Restore writes the file back to its original path after checking '
        + 'its SHA-256. The vault index records whether a file was sealed with AES-GCM or only '
        + 'obfuscated with the fallback mask.'));
    });
  };

  SCREENS['/scan'] = function (root) {
    var box = card('Scan a path on the host');
    var pathInput = input('', '/home/user/Downloads');
    var jobBox = jobPanel(box);
    box.appendChild(field('File or folder on the host', pathInput));
    box.appendChild(actions(
      button('Scan', function () {
        startJob('/api/scan', {path: pathInput.value.trim()}, jobBox, function () { refreshSoon(); });
      }, 'primary'),
      button('Quick scan of the home folders', function () {
        startJob('/api/scan', {quick: true}, jobBox, function () { refreshSoon(); });
      })
    ));
    box.appendChild(hint('A file goes through the heuristic scanner with the sensitivity in '
      + 'settings. A folder goes through the signature pass. Both run on the host, so this '
      + 'screen shows the host\\'s own answer.'));
    root.appendChild(box);

    var bench = card('Measure the host');
    var benchBox = jobPanel(bench);
    bench.appendChild(actions(button('Run bench', function () {
      startJob('/api/bench', {}, benchBox);
    })));
    bench.appendChild(hint('RSS, idle CPU, scan throughput and one-file latency, with the same '
      + 'thresholds the CI gate uses. Takes a few seconds of host CPU.'));
    root.appendChild(bench);

    pollJob(jobBox);
    pollJob(benchBox);
  };

  SCREENS['/system'] = function (root) {
    var box = card('System');
    var entries = [
      ['#/system/processes', 'Processes', 'Running processes, their score, block a program, end one'],
      ['#/system/feeds', 'Feeds', 'The offline blocklist cache and a sync'],
      ['#/system/update', 'Definitions', 'Signed bundle status, check, install, roll back'],
      ['#/system/canary', 'Canary', 'Decoy files: how many, plant, remove'],
      ['#/system/doctor', 'Doctor', 'The same checks the CLI runs'],
      ['#/system/log', 'Log', 'The last lines the host wrote'],
      ['#/system/devices', 'Phones', 'Paired phones, and removing one'],
      ['#/system/unit', 'Service unit', 'The systemd unit for tbd run'],
      ['#/settings', 'Settings', 'Every setting the phone may change']
    ];
    entries.forEach(function (entry) {
      var link = el('a', 'tile');
      link.href = entry[0];
      var left = el('div');
      left.appendChild(el('div', null, entry[1]));
      left.appendChild(el('span', 'hint', entry[2]));
      link.appendChild(left);
      link.appendChild(el('span', 'hint', '>'));
      box.appendChild(link);
    });
    root.appendChild(box);
  };

  SCREENS['/system/processes'] = function (root) {
    var box = card('Processes');
    box.appendChild(hint('Reading the process table.'));
    root.appendChild(box);
    var msg = el('p', 'msg');
    api('/api/processes').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Processes'));
      var data = result.data || {};
      if (data.error) { box.appendChild(hint(data.error)); }
      box.appendChild(row('Processes seen', data.total || 0));
      (data.processes || []).forEach(function (proc) {
        var buttons = [];
        if (proc.path) {
          buttons.push(button(proc.blocked ? 'Blocked' : 'Block', function () {
            act('/api/program/block', {path: proc.path}, msg, function () { refreshSoon(); });
          }, 'small danger'));
          if (proc.blocked) {
            buttons.push(button('Unblock', function () {
              act('/api/program/unblock', {path: proc.path}, msg, function () { refreshSoon(); });
            }, 'small'));
          }
        }
        buttons.push(button('End', function () {
          act('/api/process/kill', {pid: proc.pid}, msg, function () { refreshSoon(); });
        }, 'small'));
        box.appendChild(itemLine(proc.name + ' (' + proc.pid + ')',
          'score ' + proc.score + ' | cpu ' + proc.cpu + '% | mem ' + proc.mem + '%'
          + (proc.path ? ' | ' + proc.path : ''), buttons));
      });
      box.appendChild(msg);
      box.appendChild(hint('Blocking needs a firewall backend that can express per-program rules '
        + 'and root on the host. Ending a process is the desktop "End process" button; it '
        + 'cannot end the process serving this app.'));
    });
  };

  SCREENS['/system/feeds'] = function (root) {
    var box = card('Blocklist feeds');
    box.appendChild(hint('Reading the cache.'));
    root.appendChild(box);
    var jobBox = jobPanel(root);
    api('/api/feeds').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Blocklist feeds'));
      var data = result.data || {};
      if (!data.available) {
        box.appendChild(hint(data.detail || 'Feeds are not available here.'));
        return;
      }
      box.appendChild(row('Entries', data.count || 0));
      box.appendChild(row('Last sync', data.last_sync || 'never'));
      box.appendChild(row('Sources', (data.sources || []).length));
      box.appendChild(row('Auth-Key', data.auth_key_configured ? 'set' : 'not set'));
      box.appendChild(row('Cache', data.path || ''));
      if ((data.failures || []).length) {
        box.appendChild(el('pre', null, data.failures.join('\\n')));
      }
      box.appendChild(actions(button('Sync now', function () {
        startJob('/api/feed/sync', {}, jobBox, function () { refreshSoon(); });
      }, 'primary')));
      box.appendChild(hint('A sync that would shrink the cache by half is refused, so a broken '
        + 'source cannot empty the blocklist.'));
    });
    pollJob(jobBox);
  };

  SCREENS['/system/update'] = function (root) {
    var box = card('Signed definitions');
    box.appendChild(hint('Reading the installed bundle.'));
    root.appendChild(box);
    var jobBox = jobPanel(root);
    api('/api/update').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Signed definitions'));
      var data = result.data || {};
      if (data.error) { box.appendChild(hint(data.error)); }
      box.appendChild(row('Installed', data.installed ? 'yes' : 'no'));
      box.appendChild(row('Version', data.version || '-'));
      box.appendChild(row('Built', data.built_at || '-'));
      box.appendChild(row('Signing key', data.key_pinned ? 'pinned' : 'not pinned'));
      box.appendChild(row('Previous', data.previous ? 'available' : 'none'));
      var counts = data.counts || {};
      var names = Object.keys(counts);
      if (names.length) {
        box.appendChild(row('Counts', names.map(function (k) { return k + '=' + counts[k]; }).join(', ')));
      }
      box.appendChild(hint(data.key_pinned
        ? 'A bundle is verified against the pinned key before it is unpacked.'
        : 'No signing key is pinned in this build, so installs are refused. That is a limit of '
          + 'this build, not a setting.'));
    });
    var pathInput = input('', '/path/to/bundle.tbd');
    var urlInput = input('', 'https://example/bundle.tbd');
    var force = check('Install even if the bundle looks wrong', false);
    root.appendChild(field('Bundle on the host', pathInput));
    root.appendChild(field('or a URL', urlInput));
    root.appendChild(force);
    root.appendChild(actions(
      button('Check', function () {
        startJob('/api/update/check', {path: pathInput.value.trim(), url: urlInput.value.trim()}, jobBox);
      }),
      button('Install', function () {
        startJob('/api/update/apply', {path: pathInput.value.trim(), url: urlInput.value.trim(),
                                       force: force.box.checked}, jobBox);
      }, 'primary'),
      button('Roll back', function () {
        startJob('/api/update/rollback', {}, jobBox);
      }, 'danger')
    ));
    pollJob(jobBox);
  };

  SCREENS['/system/canary'] = function (root) {
    var box = card('Canary files');
    box.appendChild(hint('Reading the shield.'));
    root.appendChild(box);
    api('/api/canary').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Canary files'));
      var data = result.data || {};
      if (!data.available) {
        box.appendChild(hint(data.detail || 'The canary shield is not running here.'));
        return;
      }
      box.appendChild(row('Planted', data.count || 0));
      (data.locations || []).forEach(function (path) {
        box.appendChild(row('Location', path));
      });
      var msg = el('p', 'msg');
      box.appendChild(actions(
        button('Plant', function () {
          act('/api/canary/plant', {}, msg, function () { refreshSoon(); });
        }, 'primary'),
        button('Remove', function () {
          act('/api/canary/clean', {}, msg, function () { refreshSoon(); });
        }, 'danger')
      ));
      box.appendChild(msg);
      box.appendChild(hint('A canary is a decoy file. If ransomware rewrites it, the shield knows '
        + 'a folder is being encrypted.'));
    });
  };

  SCREENS['/system/doctor'] = function (root) {
    var box = card('Doctor');
    box.appendChild(hint('Running the checks.'));
    root.appendChild(box);
    api('/api/doctor').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Doctor'));
      var data = result.data || {};
      box.appendChild(row('Version', data.version || ''));
      box.appendChild(row('Blocking problems', data.ok ? 'none' : 'yes', data.ok ? 'ok' : 'bad'));
      (data.checks || []).forEach(function (item) {
        var cls = item.status === 'fail' ? 'bad' : item.status === 'warn' ? 'warn'
          : item.status === 'pass' ? 'ok' : '';
        box.appendChild(row(item.check, item.detail, cls));
      });
      box.appendChild(actions(button('Run again', function () { refreshSoon(); })));
    });
  };

  SCREENS['/system/log'] = function (root) {
    var box = card('Host log');
    box.appendChild(hint('Reading.'));
    root.appendChild(box);
    api('/api/log').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Host log'));
      var data = result.data || {};
      var lines = data.lines || [];
      box.appendChild(el('pre', null, lines.length ? lines.join('\\n') : 'Nothing yet.'));
      box.appendChild(actions(button('Refresh', function () { refreshSoon(); })));
      box.appendChild(hint('The same lines the console prints. Every change this app makes '
        + 'appears here with the phone that made it.'));
    });
  };

  SCREENS['/system/devices'] = function (root) {
    var box = card('Paired phones');
    box.appendChild(hint('Reading.'));
    root.appendChild(box);
    api('/api/devices').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Paired phones'));
      var data = result.data || {};
      var msg = el('p', 'msg');
      (data.devices || []).forEach(function (device) {
        var remove = button('Revoke', function () {
          act('/api/devices/revoke', {id: device.id}, msg, function () {
            if (session.payload && session.payload.device && session.payload.device.id === device.id) {
              showPairing('This phone was revoked. Pair it again from the host.');
              return;
            }
            refreshSoon();
          });
        }, 'small danger');
        box.appendChild(itemLine(device.label || device.id,
          (device.id || '') + ' | paired ' + (device.created || ''), [remove]));
      });
      box.appendChild(msg);
      box.appendChild(hint('Revoking a phone stops its cookie working immediately. Pair a new '
        + 'one with tbd mobile pair on the host.'));
    });
  };

  SCREENS['/system/unit'] = function (root) {
    var box = card('systemd unit');
    box.appendChild(hint('Reading.'));
    root.appendChild(box);
    api('/api/unit').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'systemd unit'));
      var unit = (result.data && result.data.unit) || '';
      box.appendChild(el('pre', null, unit));
      box.appendChild(actions(button('Copy', function () {
        if (navigator.clipboard) { navigator.clipboard.writeText(unit); }
      })));
      box.appendChild(hint('This is what tbd service print writes. It runs as root because the '
        + 'guard reads the auth log and the firewall writes rules.'));
    });
  };

  SCREENS['/settings'] = function (root) {
    var box = card('Settings');
    box.appendChild(hint('Reading.'));
    root.appendChild(box);
    api('/api/settings').then(function (result) {
      clear(box);
      box.appendChild(el('h2', null, 'Settings'));
      var data = result.data || {};
      if (!data.available) {
        box.appendChild(hint('Settings are not editable here.'));
        return;
      }
      var settings = data.settings || {};
      var secrets = data.secrets_set || {};
      var patch = {};
      var msg = el('p', 'msg');

      function setValue(section, key, value) {
        if (section) {
          patch[section] = patch[section] || {};
          patch[section][key] = value;
        } else {
          patch[key] = value;
        }
      }

      function toggle(labelText, section, key, value) {
        var node = check(labelText, value);
        node.box.addEventListener('change', function () {
          setValue(section, key, node.box.checked);
        });
        box.appendChild(node);
      }

      function number(labelText, section, key, value) {
        var node = input(value, '', 'number');
        node.addEventListener('change', function () {
          setValue(section, key, node.value);
        });
        box.appendChild(field(labelText, node));
      }

      function select(labelText, section, key, value, options) {
        var node = el('select');
        options.forEach(function (pair) {
          var option = el('option', null, pair[1]);
          option.value = pair[0];
          if (pair[0] === value) { option.selected = true; }
          node.appendChild(option);
        });
        node.addEventListener('change', function () { setValue(section, key, node.value); });
        box.appendChild(field(labelText, node));
      }

      function textField(labelText, section, key, value, placeholder) {
        var node = input(value, placeholder || '');
        node.addEventListener('change', function () { setValue(section, key, node.value); });
        box.appendChild(field(labelText, node));
      }

      toggle('Quarantine a hit automatically (auto-kill)', null, 'auto_kill', settings.auto_kill);
      toggle('Block a program per process (needs a backend)', null, 'per_process_firewall',
             settings.per_process_firewall);
      toggle('Use signature files as well as heuristics', null, 'use_signatures',
             settings.use_signatures);
      toggle('Lightweight mode (slower polling)', null, 'lightweight', settings.lightweight);
      select('Sensitivity', null, 'sensitivity', settings.sensitivity,
             [['Normal', 'Normal'], ['High', 'High'], ['Strict', 'Strict']]);
      select('Language', null, 'language', settings.language,
             [['en', 'English'], ['ar', 'العربية']]);
      select('Theme', null, 'theme', settings.theme,
             [['dark', 'Dark'], ['light', 'Light'], ['system', 'System']]);
      number('Telemetry seconds', null, 'telemetry_seconds', settings.telemetry_seconds);
      number('Poll seconds', null, 'poll_seconds', settings.poll_seconds);

      box.appendChild(el('h2', null, 'Brute-force guard'));
      var guard = settings.brute_force || {};
      toggle('Guard on', 'brute_force', 'enabled', guard.enabled);
      number('Failures before a ban', 'brute_force', 'threshold', guard.threshold);
      number('Window in minutes', 'brute_force', 'window_minutes', guard.window_minutes);
      number('Ban length in minutes', 'brute_force', 'ban_minutes', guard.ban_minutes);

      box.appendChild(el('h2', null, 'Canary locations'));
      var canary = settings.canary_locations || {};
      ['desktop', 'documents', 'downloads', 'pictures'].forEach(function (key) {
        toggle(key, 'canary_locations', key, canary[key]);
      });

      box.appendChild(el('h2', null, 'Telegram alerts'));
      var telegram = settings.telegram || {};
      toggle('Telegram on', 'telegram', 'enabled', telegram.enabled);
      textField('Bot token' + (secrets['telegram.token'] ? ' (already set)' : ''),
                'telegram', 'token', '', 'paste to replace');
      textField('Chat id', 'telegram', 'chat_id', telegram.chat_id);
      var telegramMsg = el('p', 'msg');
      box.appendChild(actions(button('Send a test alert', function () {
        act('/api/telegram/test', {}, telegramMsg);
      }, 'small')));
      box.appendChild(telegramMsg);

      box.appendChild(el('h2', null, 'Blocklist feeds'));
      var feeds = settings.feeds || {};
      toggle('Feeds on', 'feeds', 'enabled', feeds.enabled);
      textField('Source URLs, one per line', 'feeds', 'urls', (feeds.urls || []).join('\\n'));
      textField('abuse.ch Auth-Key' + (secrets['feeds.auth_key'] ? ' (already set)' : ''),
                'feeds', 'auth_key', '', 'paste to replace');

      box.appendChild(el('h2', null, 'Read-only panel'));
      var panel = settings.panel || {};
      toggle('Panel on (with the desktop app)', 'panel', 'enabled', panel.enabled);
      number('Panel port', 'panel', 'port', panel.port);

      box.appendChild(el('h2', null, 'This phone app'));
      var mobile = settings.mobile || {};
      toggle('Start with tbd run', 'mobile', 'enabled', mobile.enabled);
      number('App port (needs a restart)', 'mobile', 'port', mobile.port);
      toggle('Remote access through a tunnel', 'mobile', 'remote_enabled', mobile.remote_enabled);
      textField('TLS certificate path', 'mobile', 'tls_cert', mobile.tls_cert);
      textField('TLS key path', 'mobile', 'tls_key', mobile.tls_key);

      box.appendChild(actions(button('Save', function () {
        var cleaned = {};
        Object.keys(patch).forEach(function (key) {
          if (key === 'feeds' && patch.feeds.urls) {
            patch.feeds.urls = String(patch.feeds.urls).split('\\n')
              .map(function (line) { return line.trim(); })
              .filter(function (line) { return line; });
          }
          if (key === 'telegram' && patch.telegram && patch.telegram.token === '') {
            delete patch.telegram.token;
          }
          if (key === 'feeds' && patch.feeds && patch.feeds.auth_key === '') {
            delete patch.feeds.auth_key;
          }
          cleaned[key] = patch[key];
        });
        post('/api/settings', {settings: cleaned}).then(function (result) {
          var refused = (result.data.data && result.data.data.refused) || [];
          var text = (result.data.message || '') +
            (refused.length ? ' Refused: ' + refused.join('; ') : '');
          message(msg, result.ok, text);
          toast(result.ok, text);
          patch = {};
        });
      }, 'primary')));
      box.appendChild(msg);
      box.appendChild(hint('The token and the Auth-Key are write-only: the host never sends them '
        + 'back, so an empty field means "leave it as it is". Some changes need a restart of '
        + 'tbd run, and the screen says which ones.'));
    });
  };

  // ------------------------------------------------------------------- boot ---
  document.getElementById('pairform').addEventListener('submit', onPair);
  document.getElementById('back').addEventListener('click', function () {
    var parts = currentRoute().split('/').filter(Boolean);
    parts.pop();
    go('/' + parts.join('/'));
  });
  window.addEventListener('hashchange', render);
  window.addEventListener('online', function () { loadState(); });

  if (!window.location.hash) { window.location.hash = '#/overview'; }
  document.getElementById('foot').textContent = window.isSecureContext
    ? 'Every change made here is written to the host log.'
    : 'Plain http: the page works, the app cannot install. Use https to install it.';

  if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('/sw.js').catch(function () {});
    });
  }

  loadState();
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) { loadState(); }
  });
})();
"""

SW_JS = """/* TBD mobile companion service worker. Caches the shell so the app opens
   without a network, and never caches an answer from /api/. */
const CACHE = 'tbd-__VERSION__';
const SHELL = ['/', '/app.js', '/manifest.webmanifest', '/icon-192.png',
               '/icon-512.png', '/apple-touch-icon.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE)
    .then((cache) => cache.addAll(SHELL))
    .then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((key) => key !== CACHE)
      .map((key) => caches.delete(key))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') { return; }
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) { return; }
  if (url.pathname.startsWith('/api/')) { return; }
  event.respondWith(
    caches.match(request).then((hit) => hit || fetch(request).then((response) => {
      if (response && response.ok) {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(request, copy));
      }
      return response;
    }).catch(() => caches.match('/')))
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({type: 'window'}).then((list) => {
    if (list.length) { return list[0].focus(); }
    return self.clients.openWindow('/');
  }));
});
"""
