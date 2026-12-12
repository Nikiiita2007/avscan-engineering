'use strict';
(() => {
  const NL = String.fromCharCode(10);
  const CR = String.fromCharCode(13);
  const SEV = {
    critical: { rank: 0, icon: '◆', label: 'CRITICAL' },
    high: { rank: 1, icon: '▲', label: 'HIGH' },
    medium: { rank: 2, icon: '●', label: 'MEDIUM' },
    low: { rank: 3, icon: '▽', label: 'LOW' },
  };
  const STATES = {
    running: { icon: '✓', text: 'Работает', kind: 'ok' },
    starting: { icon: '…', text: 'Запускается', kind: 'warn' },
    restarting: { icon: '↻', text: 'Перезапуск', kind: 'warn' },
    stopped: { icon: '■', text: 'Остановлен', kind: 'muted' },
    failed: { icon: '✕', text: 'Сбой', kind: 'bad' },
  };
  const MAX_FINDINGS = 1000;
  const MAX_RAW = 200;
  const MAX_ROWS = 300;

  const state = { token: '', modules: [], findings: [], raw: [], authOn: null, connected: null, live: { critical: 0, high: 0 } };
  let modulesKey = '';
  let hovering = false;
  let renderPending = false;
  let renderQueued = false;
  let currentScan = null;
  let currentBackup = null;
  let argTouched = false;
  let streamAbort = null;
  let checkAbort = null;
  let wake = null;

  const $ = (id) => document.getElementById(id);

  // Builds DOM nodes with text only: event data is attacker-controlled and is never parsed as markup.
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (key === 'class') el.className = value;
        else if (key === 'text') el.textContent = value;
        else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
        else if (value === true) el.setAttribute(key, '');
        else if (value !== false && value != null) el.setAttribute(key, value);
      }
    }
    for (const kid of kids) if (kid != null) el.append(kid);
    return el;
  }

  function sleep(ms) {
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, ms);
      wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
  }

  function say(text) {
    $('message').textContent = text;
  }

  function setText(id, text) {
    const el = $(id);
    if (el.textContent !== text) el.textContent = text;
  }

  function setConn(ok) {
    const el = $('conn');
    el.className = 'conn ' + (ok ? 'conn-ok' : 'conn-bad');
    el.textContent = (ok ? '● Подключено ' : '○ Нет связи с ') + location.host;
  }

  function markUnreachable() {
    if (state.connected !== false) {
      state.connected = false;
      setConn(false);
    }
    setText('alert', 'Нет связи с оркестратором ' + location.host + '. Повтор выполняется автоматически.');
  }

  function markReachable() {
    if (state.connected === true) return;
    const was = state.connected === false;
    state.connected = true;
    setConn(true);
    setText('alert', '');
    if (was) say('Связь восстановлена.');
  }

  function describeError(status, data) {
    switch (status) {
      case 401: return 'Нужен токен или он неверен. Откройте настройки.';
      case 403: return 'Запрос отклонён: адрес или источник страницы не совпадает с сервером. Откройте панель с адреса сервера.';
      case 404: return 'Модуль не найден.';
      case 409: return 'Состояние уже изменилось.';
      case 429: return 'Очередь команд модуля заполнена. Повторите позже.';
      case 502: return 'Модуль завершился, не ответив. Проверьте его состояние.';
      case 504: return 'Модуль не ответил за 30 с; работа могла продолжаться. Смотрите ленту событий.';
      default: return data && data.error ? String(data.error) : 'Ошибка ' + status + '.';
    }
  }

  function reportHttp(status, data) {
    if (status === 401 || status === 403) setText('alert', describeError(status, data));
    else say(describeError(status, data));
  }

  async function api(path, options = {}) {
    const headers = {};
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
      cache: 'no-store',
    });
    const text = await response.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    return { status: response.status, ok: response.ok, data };
  }

  // ---- modules ----

  async function refreshModules() {
    try {
      const res = await api('/modules');
      if (!res.ok) {
        reportHttp(res.status, res.data);
        return;
      }
      markReachable();
      if (!state.token || res.status === 200) setText('alert', state.connected ? '' : $('alert').textContent);
      state.modules = Array.isArray(res.data) ? res.data : [];
      const key = JSON.stringify(state.modules);
      if (key !== modulesKey) {
        modulesKey = key;
        renderModules();
        fillCheckForm();
      }
      renderSummary();
    } catch {
      markUnreachable();
    }
  }

  function renderModules() {
    const body = $('modules-body');
    body.replaceChildren();
    $('modules-empty').hidden = state.modules.length > 0;
    $('modules-table').hidden = state.modules.length === 0;
    for (const m of state.modules) {
      const st = STATES[m.state] || { icon: '?', text: String(m.state), kind: 'muted' };
      const attempt = m.restart_attempt ? ' (попытка ' + m.restart_attempt + ')' : '';
      const badge = h('span', { class: 'badge ' + st.kind }, h('span', { 'aria-hidden': 'true', text: st.icon + ' ' }), st.text + attempt);
      const stateCell = h('td', null, badge);
      if (m.error) stateCell.append(h('details', { class: 'err' }, h('summary', { text: 'Причина' }), h('p', { text: String(m.error) })));
      const caps = m.capabilities || [];
      const active = m.state === 'running' || m.state === 'starting' || m.state === 'restarting';
      const actions = h('td', { class: 'actions' });
      actions.append(
        h('button', {
          type: 'button',
          text: active ? 'Остановить' : 'Запустить',
          'aria-label': (active ? 'Остановить ' : 'Запустить ') + m.id,
          onclick: () => control(m.id, active ? 'stop' : 'start'),
        }),
      );
      if (m.state === 'running' && caps.length) {
        actions.append(h('button', { type: 'button', text: 'Проверить', 'aria-label': 'Проверить: ' + m.id, onclick: () => openCheck(m.id) }));
      }
      body.append(h('tr', null, h('th', { scope: 'row', text: m.id }), stateCell, h('td', { text: caps.join(', ') || '-' }), actions));
    }
  }

  async function control(id, action) {
    try {
      const res = await api('/modules/' + encodeURIComponent(id) + '/' + action, { method: 'POST' });
      if (res.status === 202) say((action === 'start' ? 'Запуск: ' : 'Остановка: ') + id + '.');
      else if (res.status === 409) say('Состояние уже изменилось.');
      else reportHttp(res.status, res.data);
    } catch {
      markUnreachable();
    }
    refreshModules();
  }

  function renderSummary() {
    const m = state.modules;
    const failed = m.filter((x) => x.state === 'failed').length;
    const restarting = m.filter((x) => x.state === 'restarting').length;
    const stopped = m.filter((x) => x.state === 'stopped').length;
    let text;
    if (!m.length) text = 'Модули не настроены.';
    else if (failed + restarting > 0) text = 'Требуют внимания: ' + (failed + restarting) + ' (сбой: ' + failed + ', перезапуск: ' + restarting + ').';
    else if (stopped > 0) text = 'Остановлено модулей: ' + stopped + '.';
    else text = 'Все модули работают.';
    text += ' Находки с момента открытия: critical ' + state.live.critical + ', high ' + state.live.high + '.';
    setText('summary', text);
  }

  // ---- check form ----

  function fillCheckForm() {
    const select = $('chk-module');
    const previous = select.value;
    const options = state.modules.filter((m) => (m.capabilities || []).length > 0);
    select.replaceChildren(...options.map((m) => h('option', { value: m.id, text: m.id })));
    if (options.some((m) => m.id === previous)) select.value = previous;
    fillCommands();
    $('chk-run').disabled = options.length === 0 || checkAbort !== null;
  }

  function fillCommands() {
    const m = state.modules.find((x) => x.id === $('chk-module').value);
    const select = $('chk-command');
    const previous = select.value;
    const caps = m ? m.capabilities || [] : [];
    const commands = caps.filter((name) =>
      !(name === 'scan.file' && caps.includes('scan.full')) &&
      !(['backup.catalog', 'backup.verify'].includes(name) && caps.includes(name + '_background')));
    select.replaceChildren(...commands.map((c) => h('option', { value: c, text: c })));
    if (commands.includes(previous)) select.value = previous;
    if (m && !argTouched) $('chk-arg').value = m.id.includes('net') ? 'pcap_paths' : 'paths';
    updateScanScope();
  }

  function noCheckArgs(name) {
    return ['scan.stop', 'scan.status', 'backup.status', 'integrity.unwatch', 'winlog.collect', 'integrity.cancel', 'backup.cancel', 'winlog.cancel'].includes(name);
  }

  function selectsDirectory(name) {
    return ['integrity.baseline', 'integrity.check', 'integrity.watch', 'backup.catalog', 'backup.verify', 'backup.restore_sample', 'backup.catalog_background', 'backup.verify_background'].includes(name);
  }

  function updateScanScope() {
    const module = state.modules.find((m) => m.id === $('chk-module').value);
    const name = $('chk-command').value;
    const antivirus = module && module.id === 'antivirus';
    const full = antivirus && name === 'scan.full';
    const all = full && $('chk-scope').value === 'all';
    $('chk-scope-label').hidden = !full;
    const directory = selectsDirectory(name);
    $('chk-arg-label').hidden = Boolean(antivirus || noCheckArgs(name) || directory);
    $('chk-paths-label').hidden = Boolean(all || noCheckArgs(name));
    setText('chk-paths-caption', directory ? 'Абсолютный путь к одной разрешённой папке' : 'Пути, по одному в строке');
    $('chk-roots').hidden = !all;
    if (all) {
      const roots = module.scan_roots || [];
      setText('chk-roots', roots.length ? roots.join(NL) : 'Список разрешённых папок недоступен или пуст.');
    }
  }

  function openCheck(id) {
    $('chk-module').value = id;
    fillCommands();
    ($('chk-paths-label').hidden ? $('chk-command') : $('chk-paths')).focus();
    $('check-form').scrollIntoView({ block: 'center' });
  }

  async function runCheck(event) {
    event.preventDefault();
    const id = $('chk-module').value;
    const name = $('chk-command').value;
    if (!id || !name || checkAbort) return;
    const lines = $('chk-paths').value.split(NL).map((s) => s.trim()).filter(Boolean);
    const argName = $('chk-arg').value.trim();
    const args = {};
    if (id === 'antivirus' && (name === 'scan.full' || name === 'scan.file')) {
      const all = name === 'scan.full' && $('chk-scope').value === 'all';
      if (all) {
        const module = state.modules.find((m) => m.id === id);
        if (!module || !module.scan_roots || !module.scan_roots.length) {
          say('Список разрешённых папок недоступен или пуст.');
          return;
        }
        args.scope = 'all';
      } else {
        if (!lines.length || lines.length > 256) {
          say('Укажите от 1 до 256 абсолютных путей.');
          return;
        }
        args.paths = lines;
        if (name === 'scan.full') args.scope = 'selected';
      }
    } else if (selectsDirectory(name)) {
      if (lines.length !== 1) {
        say('Укажите ровно одну папку.');
        return;
      }
      args.paths = lines;
    } else if (!noCheckArgs(name) && lines.length && argName) {
      args[argName] = lines;
    }
    $('chk-result-details').hidden = true;
    setText('chk-result', '');
    checkAbort = new AbortController();
    $('chk-run').disabled = true;
    $('chk-cancel').hidden = false;
    let seconds = 0;
    setText('chk-wait', 'Ожидание ответа: 0 с из 30');
    const timer = setInterval(() => {
      seconds += 1;
      setText('chk-wait', 'Ожидание ответа: ' + seconds + ' с из 30');
    }, 1000);
    try {
      const res = await api('/modules/' + encodeURIComponent(id) + '/command', { method: 'POST', body: { name, args }, signal: checkAbort.signal });
      if (res.status === 200 && res.data && res.data.ok) {
        say(name === 'scan.full' ? 'Проверка запущена.' : 'Команда ' + name + ' выполнена.');
        if ((name === 'scan.full' || name === 'scan.status') && res.data.data) {
          const report = res.data.data;
          if (!currentScan || currentScan.id !== report.id || name === 'scan.status') showScan(report);
        }
        if (res.data.data?.job_id && id === 'backup_verifier') {
          showBackup(res.data.data);
        } else if (res.data.data != null && name !== 'scan.full' && name !== 'scan.status') {
          $('chk-result-details').hidden = false;
          $('chk-result-details').open = true;
          setText('chk-result', JSON.stringify(res.data.data, null, 2));
        }
      } else if (res.status === 200) say('Модуль вернул ошибку: ' + (res.data && res.data.error ? res.data.error : 'без описания') + '.');
      else reportHttp(res.status, res.data);
    } catch (error) {
      if (error && error.name === 'AbortError') say('Ожидание отменено. Модуль мог продолжить работу.');
      else markUnreachable();
    } finally {
      clearInterval(timer);
      setText('chk-wait', '');
      checkAbort = null;
      $('chk-cancel').hidden = true;
      $('chk-run').disabled = $('chk-module').options.length === 0;
    }
  }

  function showScan(report) {
    if (!report || !report.id || !report.state) return;
    if (currentScan && currentScan.id === report.id && currentScan.state !== 'running' && report.state === 'running') return;
    currentScan = report;
    const label = { running: 'Проверка идёт', finished: 'Проверка завершена', stopped: 'Проверка остановлена', failed: 'Сбой проверки' };
    if (report.state === 'finished' && report.scanned === 0 && !report.partial) {
      label.finished = 'Нет файлов для проверки';
    }
    const counts = 'Проверено ' + report.scanned + ', находок ' + report.flagged + ', пропущено ' + report.skipped + ', ошибок ' + report.errors;
    setText('chk-progress', (label[report.state] || report.state) + '. ' + counts + (report.partial ? '. Результат частичный.' : '.'));
    $('chk-stop-scan').hidden = report.state !== 'running';
    $('chk-stop-scan').disabled = false;
  }

  async function refreshBackgroundScan() {
    try {
      const res = await api('/modules/antivirus/command', { method: 'POST', body: { name: 'scan.status', args: {} } });
      if (res.ok && res.data?.ok) showScan(res.data.data);
    } catch {
      // The stream and module list already report connection errors.
    }
  }

  async function stopBackgroundScan() {
    if (!currentScan || currentScan.state !== 'running') return;
    const { id } = currentScan;
    $('chk-stop-scan').disabled = true;
    try {
      const res = await api('/modules/antivirus/command', { method: 'POST', body: { name: 'scan.stop', args: { id } } });
      if (res.status === 200 && res.data?.ok) {
        if (currentScan.id === id && currentScan.state === 'running') say('Запрошена остановка проверки.');
        return;
      }
      reportHttp(res.status, res.data);
    } catch {
      markUnreachable();
    }
    $('chk-stop-scan').disabled = false;
  }

  function showBackup(report) {
    if (currentBackup?.job_id === report.job_id && report.state === 'running' &&
      (currentBackup.state !== 'running' || currentBackup.checked > report.checked)) return;
    currentBackup = report;
    $('chk-result-details').hidden = false;
    $('chk-result-details').open = true;
    setText('chk-result', JSON.stringify(report, null, 2));
  }

  // ---- events and findings ----

  function brief(data) {
    for (const key of ['message', 'description', 'summary', 'target', 'path', 'file', 'src']) {
      if (typeof data[key] === 'string' && data[key]) return data[key].slice(0, 120);
    }
    const text = JSON.stringify(data);
    return text.length > 120 ? text.slice(0, 117) + '...' : text;
  }

  function addNote(text) {
    state.raw.push({ note: true, when: new Date(), text });
    if (state.raw.length > MAX_RAW) state.raw.shift();
    say(text);
    renderRaw();
  }

  function handleBusEvent(ev, fromHistory) {
    const data = ev && typeof ev.data === 'object' && ev.data !== null ? ev.data : {};
    const when = new Date();
    const source = String(ev.source);
    const topic = String(ev.topic);
    if (source === 'antivirus' && (topic === 'antivirus.progress' || topic === 'antivirus.scan_done')) {
      showScan(data);
    }
    if (!fromHistory && source === 'backup_verifier' && topic === 'backup_verifier.report' &&
        data.job_id && (currentBackup?.job_id === data.job_id || $('chk-module').value === source)) {
      showBackup(data);
    }
    state.raw.push({ when, source, topic, data });
    if (state.raw.length > MAX_RAW) state.raw.shift();
    const sev = typeof data.severity === 'string' ? data.severity.toLowerCase() : '';
    if (SEV[sev]) {
      state.findings.push({ when, sev, rule: data.rule == null ? '' : String(data.rule), source, topic, data, fromHistory });
      if (state.findings.length > MAX_FINDINGS) state.findings.shift();
      if (!fromHistory && (sev === 'critical' || sev === 'high')) state.live[sev] += 1;
      if (!fromHistory && sev === 'critical') setText('critical', 'Критическая находка: ' + (data.rule || topic) + ' (' + source + ').');
    }
    if (SEV[sev]) renderPending = true;
    scheduleRender();
  }

  function busy() {
    return hovering || $('find-body').querySelector('details[open]') !== null;
  }

  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => {
      renderQueued = false;
      if ($('dev').open) renderRaw();
      renderSummary();
      if (renderPending && !busy()) renderFindings();
    });
  }

  function matches(f) {
    const level = $('f-level').value;
    const module = $('f-module').value;
    const query = $('f-text').value.trim().toLowerCase();
    if (level && f.sev !== level) return false;
    if (module && f.source !== module) return false;
    if (query && !(f.rule + ' ' + f.source + ' ' + JSON.stringify(f.data)).toLowerCase().includes(query)) return false;
    return true;
  }

  function syncModuleFilter() {
    const select = $('f-module');
    const known = new Set(state.findings.map((f) => f.source));
    const have = new Set(Array.from(select.options).map((o) => o.value));
    for (const name of known) if (!have.has(name)) select.append(h('option', { value: name, text: name }));
  }

  function renderFindings() {
    renderPending = false;
    syncModuleFilter();
    const rows = state.findings
      .filter(matches)
      .sort((a, b) => SEV[a.sev].rank - SEV[b.sev].rank || b.when - a.when)
      .slice(0, MAX_ROWS);
    const body = $('find-body');
    body.replaceChildren();
    for (const f of rows) {
      const s = SEV[f.sev];
      body.append(
        h('tr', null,
          h('td', null,
            h('time', { datetime: f.when.toISOString(), text: f.when.toLocaleTimeString('ru-RU') }),
            f.fromHistory ? h('span', { class: 'tag', text: ' (из истории)' }) : null),
          h('td', null, h('span', { class: 'sev sev-' + f.sev }, h('span', { 'aria-hidden': 'true', text: s.icon + ' ' }), s.label)),
          h('td', { text: f.rule || '-' }),
          h('td', { text: f.source }),
          h('td', null, findingDetails(f.data))),
      );
    }
    $('find-empty').hidden = rows.length > 0;
    $('find-empty').textContent = state.findings.length ? 'Нет находок, подходящих под фильтры.' : 'Находок нет с момента открытия панели.';
  }

  function findingDetails(data) {
    const details = h('details', null, h('summary', { text: brief(data) }));
    details.addEventListener('toggle', () => {
      if (details.open && details.children.length === 1) {
        details.append(h('pre', { text: JSON.stringify(data, null, 2) }));
      }
      if (!busy() && renderPending) scheduleRender();
    });
    return details;
  }

  function renderRaw() {
    const lines = state.raw.slice(-100).map((e) => {
      const time = e.when.toLocaleTimeString('ru-RU');
      if (e.note) return time + ' * ' + e.text;
      return time + ' ' + e.source + ' ' + e.topic + ' ' + JSON.stringify(e.data);
    });
    $('raw').textContent = lines.join(NL);
  }

  function syncUrl() {
    const params = new URLSearchParams();
    if ($('f-level').value) params.set('level', $('f-level').value);
    if ($('f-module').value) params.set('module', $('f-module').value);
    if ($('f-text').value.trim()) params.set('q', $('f-text').value.trim());
    const query = params.toString();
    history.replaceState(null, '', query ? '?' + query : location.pathname);
  }

  function onFilter() {
    syncUrl();
    renderFindings();
  }

  // ---- live stream (fetch, so the token can travel in a header) ----

  function dispatchBlock(block) {
    let name = 'message';
    const data = [];
    for (const line of block.split(NL)) {
      if (line.startsWith(':')) continue;
      if (line.startsWith('event:')) name = line.slice(6).trim();
      else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
    }
    if (!data.length) return;
    let payload;
    try {
      payload = JSON.parse(data.join(NL));
    } catch {
      return;
    }
    if (name === 'module_event') handleBusEvent(payload, false);
    else if (name === 'lagged') addNote('Пропущено событий: ' + payload.dropped + '.');
  }

  async function readSse(stream) {
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      buffer += decoder.decode(value, { stream: true }).split(CR).join('');
      let end;
      while ((end = buffer.indexOf(NL + NL)) >= 0) {
        const block = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        dispatchBlock(block);
      }
    }
  }

  async function runStream() {
    let delay = 1000;
    let seen = false;
    for (;;) {
      let pause = true;
      try {
        streamAbort = new AbortController();
        const headers = { Accept: 'text/event-stream' };
        if (state.token) headers.Authorization = 'Bearer ' + state.token;
        const res = await fetch('/events', { headers, signal: streamAbort.signal, cache: 'no-store' });
        if (res.status === 401 || res.status === 403) {
          reportHttp(res.status, null);
        } else if (!res.ok || !res.body) {
          markUnreachable();
        } else {
          markReachable();
          if (seen) {
            addNote('Связь прерывалась, события могли быть пропущены.');
            refreshModules();
          }
          seen = true;
          delay = 1000;
          refreshBackgroundScan();
          await readSse(res.body);
          markUnreachable();
        }
      } catch (error) {
        if (error && error.name === 'AbortError') {
          pause = false;
          delay = 1000;
        } else {
          markUnreachable();
        }
      }
      if (pause) {
        await sleep(delay);
        delay = Math.min(delay * 2, 30000);
      }
    }
  }

  async function loadRecent() {
    try {
      const res = await api('/events/recent?limit=200');
      if (res.ok && Array.isArray(res.data)) for (const ev of res.data) handleBusEvent(ev, true);
    } catch {
      markUnreachable();
    }
  }

  // ---- settings and developer tools ----

  async function detectAuth() {
    try {
      const res = await fetch('/modules', { cache: 'no-store' });
      state.authOn = res.status === 401 ? true : res.ok ? false : null;
    } catch {
      state.authOn = null;
    }
    $('noauth').hidden = state.authOn !== false;
    const label = { true: 'Авторизация: включена.', false: 'Авторизация: выключена.' };
    setText('auth-state', label[String(state.authOn)] || 'Авторизация: неизвестно.');
  }

  function applyToken() {
    state.token = $('token').value.trim();
    $('token').value = '';
    setText('alert', '');
    say(state.token ? 'Токен применён и хранится только в памяти вкладки.' : 'Токен сброшен.');
    $('settings').close();
    refreshModules();
    if (streamAbort) streamAbort.abort();
    if (wake) wake();
  }

  async function publish(event) {
    event.preventDefault();
    const topic = $('pub-topic').value.trim();
    const raw = $('pub-data').value.trim();
    let data = {};
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch {
        say('Данные не являются корректным JSON.');
        return;
      }
    }
    if (data === null || typeof data !== 'object' || Array.isArray(data)) {
      say('Данные должны быть JSON-объектом.');
      return;
    }
    try {
      const res = await api('/events', { method: 'POST', body: { topic, data } });
      if (res.status === 202) say('Событие принято, получателей: ' + res.data.receivers + '.');
      else reportHttp(res.status, res.data);
    } catch {
      markUnreachable();
    }
  }

  function tick() {
    refreshModules();
    if (renderPending && !busy()) renderFindings();
  }

  function init() {
    $('api-addr').textContent = location.host;
    const params = new URLSearchParams(location.search);
    $('f-level').value = params.get('level') || '';
    $('f-text').value = params.get('q') || '';
    const wanted = params.get('module');
    if (wanted) $('f-module').append(h('option', { value: wanted, text: wanted }));
    $('f-module').value = wanted || '';

    $('open-settings').addEventListener('click', () => $('settings').showModal());
    $('token-apply').addEventListener('click', applyToken);
    $('check-form').addEventListener('submit', runCheck);
    $('chk-cancel').addEventListener('click', () => {
      if (checkAbort) checkAbort.abort();
    });
    $('chk-module').addEventListener('change', fillCommands);
    $('chk-stop-scan').addEventListener('click', stopBackgroundScan);
    $('dev').addEventListener('toggle', scheduleRender);
    $('chk-command').addEventListener('change', updateScanScope);
    $('chk-scope').addEventListener('change', updateScanScope);
    $('chk-arg').addEventListener('input', () => {
      argTouched = true;
    });
    $('pub-form').addEventListener('submit', publish);
    for (const id of ['f-level', 'f-module', 'f-text']) $(id).addEventListener(id === 'f-text' ? 'input' : 'change', onFilter);
    $('find-wrap').addEventListener('mouseenter', () => {
      hovering = true;
    });
    $('find-wrap').addEventListener('mouseleave', () => {
      hovering = false;
      if (renderPending && !busy()) renderFindings();
    });

    renderFindings();
    detectAuth();
    refreshModules().then(loadRecent);
    runStream();
    setInterval(tick, 5000);
  }

  init();
})();
