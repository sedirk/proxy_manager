/* Ordered Windows process routes. The editor keeps drafts in this tab only. */
(() => {
  'use strict';

  const endpoint = '/api/process-routing';
  const el = id => document.getElementById('process-' + id);
  const clone = value => JSON.parse(JSON.stringify(value));
  const signature = value => JSON.stringify(value);
  const escape = value => String(value ?? '').replace(/[&<>"']/g, c =>
    ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[c]);
  const list = value => value.split(/[\r\n;；]+/).map(part => part.trim()).filter(Boolean);
  const address = (host, port) => !host ? '—' : port ? (host.includes(':') ? '[' + host + ']' : host) + ':' + port : host;
  const scheme = proxy => proxy.type === 'http' ? 'HTTP CONNECT' : 'SOCKS5';
  const proxyLabel = proxy => scheme(proxy) + ' · ' + address(proxy.host, proxy.port);
  const newId = prefix => prefix + '-' + crypto.randomUUID();

  let api, timer, active = false, bound = false, reading = false, writing = false, revision = 0;
  let saved = null, draft = null, base = null, engine = null, events = [], observed = null, online = false;
  let editing = null, imported = null, tableSignature = '';
  const dirty = () => draft !== null && signature(draft) !== signature(saved);
  const conflicted = () => draft !== null && base !== signature(saved);
  const hasOpenDialog = () => el('rule-dialog').open || el('proxy-dialog').open || el('import-dialog').open;

  function note(id, message = '') {
    el(id).textContent = message;
    el(id).hidden = !message;
  }
  function actionName(rule, profile) {
    if (rule.action === 'proxy') return profile.proxies.find(proxy => proxy.id === rule.proxy_id)?.name || '未找到代理';
    return rule.action === 'block' ? '阻止连接' : '直连';
  }
  function values(items, fallback) {
    return items.length ? items.map(part => '<span class="process-values">' + escape(part) + '</span>').join('') : fallback;
  }
  function ruleRow(rule, index, profile) {
    const name = escape(rule.name);
    return `<tr>
      <th scope="row"><span class="process-rule-name"><span class="process-rule-number">${index + 1}</span>${name}</span>
        <label class="process-rule-switch"><input type="checkbox" data-route-action="toggle" data-index="${index}" aria-label="启用 ${name}" ${rule.enabled ? 'checked' : ''}>${rule.enabled ? '已启用' : '已停用'}</label></th>
      <td data-label="程序">${values(rule.applications, '所有程序')}</td><td data-label="目标地址">${values(rule.hosts, '所有目标')}</td>
      <td data-label="端口">${values(rule.ports, '任意')}</td><td data-label="动作"><span class="process-action ${escape(rule.action)}">${escape(actionName(rule, profile))}</span></td>
      <td><div class="process-row-actions">
        <button data-route-action="up" data-index="${index}" aria-label="上移 ${name}" title="上移" ${index === 0 ? 'disabled' : ''}>↑</button>
        <button data-route-action="down" data-index="${index}" aria-label="下移 ${name}" title="下移" ${index === profile.rules.length - 1 ? 'disabled' : ''}>↓</button>
        <button data-route-action="edit" data-index="${index}" aria-label="编辑规则 ${name}">编辑</button>
      </div></td></tr>`;
  }
  function drawProfile() {
    const version = signature(draft);
    if (tableSignature === version) return;
    tableSignature = version;
    const rules = draft?.rules || [], proxies = draft?.proxies || [];
    el('rule-rows').innerHTML = rules.map((rule, index) => ruleRow(rule, index, draft)).join('') ||
      '<tr><td class="process-empty" colspan="6">添加第一条规则，或导入已有的 Proxifier 配置。</td></tr>';
    el('proxies').innerHTML = proxies.map((proxy, index) =>
      `<article><div><strong>${escape(proxy.name)}</strong><small>${escape(proxyLabel(proxy))}</small></div>
        <button data-proxy-index="${index}" aria-label="编辑代理 ${escape(proxy.name)}">编辑</button></article>`).join('') ||
      '<p class="process-empty">需要通过代理连接时，在这里填写代理地址和端口。</p>';
  }
  function localTime(value) {
    if (value == null || value === '') return '—';
    const date = new Date(typeof value === 'number' && value < 1e12 ? value * 1000 : value);
    return Number.isFinite(date.getTime()) ? date.toLocaleTimeString('zh-CN', {hour12:false}) : '—';
  }
  function drawLog() {
    const live = Array.isArray(engine?.connections);
    el('log-mode-label').hidden = !live;
    if (!live) el('log-mode').value = 'events';
    const showLive = live && el('log-mode').value === 'connections';
    const rows = showLive ? engine.connections : events;
    const mode = {proxy:'代理', direct:'直连', block:'阻止连接'};
    const states = {connected:'已连接', opened:'已连接', closed:'已关闭', connecting:'连接中', failed:'失败', blocked:'已阻止', unidentified:'未能识别程序或域名'};
    el('events').innerHTML = rows.map(event =>
      `<tr><td data-label="时间">${escape(localTime(event.time))}</td><td data-label="程序">${escape(event.application || '—')}</td>
      <td data-label="目标"><span class="process-values">${escape(address(event.host, event.port))}</span></td>
      <td data-label="命中规则">${escape(event.rule || (event.action === 'direct' ? '其余连接' : '—'))}</td><td data-label="出口 / 动作">${escape(event.proxy_name || mode[event.action] || event.action || '—')}</td>
      <td data-label="状态">${escape(states[event.status] || event.status || '—')}</td></tr>`).join('') ||
      '<tr><td class="process-empty" colspan="6">' + (showLive ? '此刻没有活动连接。' : '尚未收到连接事件。') + '</td></tr>';
    el('observed').textContent = observed ? '最近读取 ' + localTime(observed) + ' · 查看此页时自动刷新' : '等待读取本机记录。';
  }
  function drawStatus() {
    const ready = online && draft !== null && !writing;
    const running = engine?.running === true, available = engine?.available === true, needsStop = engine?.needs_stop === true;
    const changed = dirty(), conflict = conflicted();
    el('engine').textContent = !online ? (observed ? '无法读取最新状态' : '等待读取引擎状态') :
      needsStop ? '停止未完成' : running ? '分流运行中' : available ? '分流已停止' : '引擎暂不可用';
    el('engine').dataset.state = needsStop || !online ? 'unavailable' : running ? 'running' : available ? 'stopped' : 'unavailable';
    el('engine-message').textContent = online ? engine?.message || '' : observed ? '可以点击「刷新状态」重新读取。' : '';
    el('autostart').checked = engine?.autostart === true;
    const mayEnableLogin = running && !needsStop && engine.applied === true && !conflict && !changed;
    el('autostart').indeterminate = !!engine?.autostart_error;
    el('autostart').disabled = !ready || !!engine?.autostart_error || (!engine?.autostart && !mayEnableLogin);
    el('autostart-note').textContent = !online ? '' : engine?.autostart_error ? '登录启动状态未知：' + engine.autostart_error : engine?.autostart
      ? '关闭分流恢复后，FlowDesk 后台仍会随登录启动。'
      : mayEnableLogin ? '只需启动后台时，请点顶部「开机自启」。'
      : '请先启动已保存的规则。只需启动后台时，请点顶部「开机自启」。';
    el('draft-state').textContent = conflict ? '已保存的规则在其他窗口发生变化。请先恢复最新规则，再继续编辑。' :
      changed ? '草稿有改动，保存后才能应用。' : !draft ? '' : needsStop ? '请再次停止并清理，再启动已保存的规则。' : running ?
      (engine.applied ? '已保存的规则正在使用。' : '已保存规则，等待应用到新连接。') : '规则已保存。';
    el('draft-state').parentElement.dataset.dirty = String(conflict || changed);
    el('save').disabled = !ready || !changed || conflict;
    el('start').disabled = !ready || !available || needsStop || changed || conflict || (running && engine.applied === true);
    el('start').textContent = running && engine?.applied !== true ? '应用已保存规则' : running ? '规则已应用' : '启动分流';
    el('stop').disabled = !ready || (!running && !needsStop);
    el('stop').textContent = needsStop ? '再次停止并清理' : '停止分流';
    el('install').hidden = engine?.can_install !== true;
    el('install').disabled = !ready || running || needsStop;
    el('discard').hidden = !changed && !conflict;
    el('discard').disabled = !ready;
    for (const id of ['import','add-rule','add-proxy']) el(id).disabled = !ready || conflict;
    el('rule-rows').inert = !ready || conflict;
    el('proxies').inert = !ready || conflict;
    el('refresh').disabled = writing || reading;
  }
  function ingest(result, reset = false) {
    const incoming = result?.profile;
    if (!incoming || !Array.isArray(incoming.rules) || !Array.isArray(incoming.proxies) || !result.engine)
      throw new Error('本机服务未返回完整的规则和引擎状态。');
    const preserve = !reset && draft !== null && (dirty() || conflicted() || hasOpenDialog());
    saved = incoming;
    if (!preserve) { draft = clone(saved); base = signature(saved); }
    engine = result.engine;
    events = Array.isArray(result.events) ? result.events : [];
    observed = Date.now();
    online = true;
    drawProfile();
    drawStatus();
    drawLog();
  }
  async function refresh(manual = false) {
    if (!active || reading || writing) return;
    const at = revision;
    reading = true;
    drawStatus();
    try {
      const state = await api(endpoint);
      if (at !== revision) return;
      const restored = !online;
      ingest(state);
      if (restored || manual) note('error');
    } catch (error) {
      if (at === revision) {
        online = false;
        note('error', '读取进程分流失败。' + error.message);
      }
    } finally {
      reading = false;
      drawStatus();
    }
  }
  async function mutate(work) {
    if (writing || !online) return;
    writing = true;
    revision++;
    note('error');
    drawStatus();
    try { await work(); }
    catch (error) { note('error', error.message); }
    finally { writing = false; drawStatus(); }
  }
  async function verifySaved() {
    const before = signature(saved);
    const state = await api(endpoint);
    if (signature(state.profile) === before) return;
    ingest(state);
    throw new Error('已保存的规则在其他窗口发生变化。请核对后重新操作。');
  }
  async function changeRuntime(command) {
    if (command === 'start' && (!saved || engine?.needs_stop || dirty() || conflicted())) return;
    const body = command === 'start' ? {expected_profile:clone(saved)} : {};
    await mutate(async () => {
      if (command === 'start') await verifySaved();
      const state = await api(endpoint + '/' + command, 'POST', body);
      ingest(state);
    });
  }
  async function saveDraft() {
    if (!dirty() || conflicted()) return;
    await mutate(async () => {
      const state = await api(endpoint, 'PUT', {profile: draft, expected_profile: saved});
      ingest(state, true);
    });
  }
  function editReady() { return online && draft && !writing && !conflicted(); }
  function changed() { note('error'); drawProfile(); drawStatus(); }
  function ruleProxyField() {
    const needsProxy = el('rule-action').value === 'proxy';
    el('rule-proxy-label').hidden = !needsProxy;
    el('rule-proxy').required = needsProxy;
  }
  function editRule(index = null) {
    if (!editReady()) return;
    const item = index === null ? null : draft.rules[index];
    if (index !== null && !item) return;
    editing = {kind:'rule', index};
    el('rule-title').textContent = item ? '编辑规则' : '添加规则';
    el('rule-name').value = item?.name || '';
    el('rule-apps').value = (item?.applications || []).join('\n');
    el('rule-hosts').value = (item?.hosts || []).join('\n');
    el('rule-ports').value = (item?.ports || []).join('; ');
    el('rule-action').value = item?.action || 'direct';
    el('rule-proxy').innerHTML = draft.proxies.map(proxy =>
      '<option value="' + escape(proxy.id) + '">' + escape(proxy.name + ' · ' + proxyLabel(proxy)) + '</option>').join('') ||
      '<option value="">先在代理服务器中添加一个入口</option>';
    if (item?.proxy_id) el('rule-proxy').value = item.proxy_id;
    el('rule-enabled').checked = item ? item.enabled : true;
    el('rule-remove').hidden = !item;
    note('rule-error');
    ruleProxyField();
    el('rule-dialog').showModal();
    el('rule-name').focus();
  }
  function editProxy(index = null) {
    if (!editReady()) return;
    const item = index === null ? null : draft.proxies[index];
    if (index !== null && !item) return;
    editing = {kind:'proxy', index};
    el('proxy-title').textContent = item ? '编辑代理' : '添加代理';
    el('proxy-name').value = item?.name || '';
    el('proxy-type').value = item?.type || 'http';
    el('proxy-host').value = item?.host || '127.0.0.1';
    el('proxy-port').value = item?.port || '';
    el('proxy-remove').hidden = !item;
    note('proxy-error');
    el('proxy-dialog').showModal();
    el('proxy-name').focus();
  }
  function changeItem(kind, remove = false) {
    const err = message => note(kind + '-error', message);
    if (!editing || editing.kind !== kind || !editReady()) return err('当前状态已变化，请返回刷新后再编辑。');
    const items = kind === 'rule' ? draft.rules : draft.proxies;
    const index = editing.index, old = items[index];
    if (remove) {
      if (!old) return;
      const used = kind === 'proxy' && draft.rules.find(rule => rule.proxy_id === old.id);
      if (used) return err('规则「' + used.name + '」仍引用此代理，请先更改它的连接动作。');
      items.splice(index, 1);
    } else {
      const name = el(kind + '-name').value.trim();
      if (!name) return err('请填写名称。');
      let item;
      if (kind === 'rule') {
        const action = el('rule-action').value, proxy = el('rule-proxy').value;
        if (action === 'proxy' && !draft.proxies.some(p => p.id === proxy)) return err('请先添加代理服务器，再选择它。');
        const apps = list(el('rule-apps').value);
        if (action !== 'direct' && (!apps.length || apps.includes('*'))) return err('请选择具体程序，或填写程序文件名。');
        item = {id:old?.id || newId(kind), name, enabled:el('rule-enabled').checked,
          applications:apps, hosts:list(el('rule-hosts').value), ports:list(el('rule-ports').value),
          action, ...(action === 'proxy' ? {proxy_id:proxy} : {})};
      } else {
        const host = el('proxy-host').value.trim(), port = Number(el('proxy-port').value);
        if (!host || /[\s@/?#]/.test(host)) return err('主机地址只填写域名或 IP。');
        if (!Number.isInteger(port) || port < 1 || port > 65535) return err('端口范围为 1 至 65535。');
        item = {id:old?.id || newId(kind), name, type:el('proxy-type').value, host, port};
      }
      if (old) items[index] = item;
      else items.push(item);
    }
    el(kind + '-dialog').close();
    changed();
  }
  function ruleAction(control) {
    if (!editReady()) return;
    const index = Number(control.dataset.index), op = control.dataset.routeAction, items = draft.rules;
    if (!Number.isInteger(index) || !items[index]) return;
    if (op === 'edit') return editRule(index);
    let focusAt = index;
    if (op === 'toggle') items[index].enabled = control.checked;
    else if (op === 'up' || op === 'down') {
      focusAt = index + (op === 'up' ? -1 : 1);
      if (!items[focusAt]) return;
      [items[focusAt], items[index]] = [items[index], items[focusAt]];
    } else return;
    changed();
    const row = el('rule-rows');
    const next = row.querySelector(`[data-index="${focusAt}"][data-route-action="${op}"]:not(:disabled)`) ||
      row.querySelector(`[data-index="${focusAt}"][data-route-action="edit"]`);
    next?.focus({preventScroll:true});
  }
  async function readProfileFile(file) {
    if (!file.size || file.size > 1024 * 1024) throw new Error('请选择不超过 1 MiB 的 Proxifier 配置文件。');
    const bytes = new Uint8Array(await file.arrayBuffer());
    const encoding = bytes[0] === 255 && bytes[1] === 254 ? 'utf-16le' :
      bytes[0] === 254 && bytes[1] === 255 ? 'utf-16be' : 'utf-8';
    const xml = new TextDecoder(encoding, {fatal:true}).decode(bytes);
    if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml)) throw new Error('此配置包含外部文档或实体声明，无法导入。');
    const parsed = new DOMParser().parseFromString(xml, 'application/xml');
    if (parsed.getElementsByTagName('parsererror').length || parsed.documentElement?.localName !== 'ProxifierProfile')
      throw new Error('此文件不是可读取的 Proxifier XML 配置。');
    const nodes = parsed.getElementsByTagName('*');
    for (const node of nodes) {
      const key = node.localName.toLowerCase();
      if ((key === 'authentication' && node.getAttribute('enabled')?.toLowerCase() === 'true') ||
          (['username', 'password'].includes(key) && node.textContent.trim()))
        throw new Error('此配置包含代理认证。请另存一份移除认证信息的配置再导入。');
    }
    return xml;
  }
  function showImport(result) {
    const profile = result?.profile;
    const complete = result?.complete === true && Array.isArray(profile?.rules) && Array.isArray(profile?.proxies);
    imported = complete ? profile : null;
    el('import-use').disabled = !complete;
    el('import-result').textContent = complete ?
      `将导入 ${profile.rules.length} 条规则和 ${profile.proxies.length} 个代理。确认后替换本页草稿，可以继续编辑。` :
      '部分设置无法等效迁移，当前规则已保留。';
    el('import-warnings').innerHTML = (result?.warnings || []).map(item => '<li>' + escape(item) + '</li>').join('');
    el('import-summary').innerHTML = !complete ? '' :
      '<h3>规则顺序</h3><ol class="process-preview-list">' + profile.rules.map(rule =>
        `<li><strong>${escape(rule.name)}</strong> · ${rule.enabled ? '启用' : '停用'}<small>${escape(rule.applications.join('；') || '所有程序')} → ${escape(rule.hosts.join('；') || '所有目标')} · 端口 ${escape(rule.ports.join('；') || '任意')} → ${escape(actionName(rule, profile))}</small></li>`).join('') +
      '<li>其余连接 → 直连</li></ol>' + (profile.proxies.length ?
        '<h3>代理服务器</h3><ul class="process-preview-list">' + profile.proxies.map(proxy =>
          '<li>' + escape(proxy.name + ' · ' + proxyLabel(proxy)) + '</li>').join('') + '</ul>' : '');
    el('import-dialog').showModal();
  }
  async function importFile() {
    const input = el('file'), file = input.files?.[0];
    input.value = '';
    if (!file || !editReady()) return;
    await mutate(async () => {
      const xml = await readProfileFile(file);
      const result = await api(endpoint + '/import', 'POST', {xml});
      if (active) showImport(result);
    });
  }
  function reviewInstall() {
    if (writing || !online || engine?.can_install !== true || engine?.needs_stop) return;
    const dialog = document.createElement('dialog');
    dialog.className = 'modal process-dialog process-install-review';
    dialog.setAttribute('aria-labelledby', 'process-install-title');
    dialog.innerHTML = `<form method="dialog">
      <div class="modal-heading"><h2 id="process-install-title">安装 Windows 进程分流组件</h2></div>
      <div class="modal-content"><p class="process-install-impact">安装驱动时 Windows 会重新绑定网卡，当前联网可能短暂中断。请在方便让远程会话和下载重连时继续。</p>
        <dl><dt>需要管理员权限</dt><dd>安装程序会获取并校验签名驱动。Windows 弹出权限提示时，请核对后确认。</dd>
        <dt>接管范围</dt><dd>仅在符合条件的物理以太网和 Wi-Fi 上处理所选程序的新 TCP 连接。虚拟网卡、TUN 和 MTU 大于 1500 的网卡不在范围内。</dd>
        <dt>防火墙权限</dt><dd>安装会为 FlowDeskBridge.exe 添加专用入站 TCP 45200–45455 许可，直至移除组件。已有显式阻止规则会保留。</dd></dl>
        <p>Windows Packet Filter 免费许可面向个人研究、教学和非营利评估。商业分发需另行授权。<a href="https://www.ntkernel.com/windows-packet-filter/licensing/" target="_blank" rel="noopener noreferrer">查看驱动许可</a></p>
      </div>
      <div class="modal-actions"><button value="cancel" class="button button-quiet" autofocus>返回</button><button value="install" class="button button-primary">确认安装组件</button></div>
    </form>`;
    dialog.addEventListener('close', () => {
      const accepted = dialog.returnValue === 'install';
      dialog.remove();
      if (accepted && active && engine?.can_install === true && !engine?.needs_stop)
        return mutate(async () => ingest(await api(endpoint + '/install', 'POST', {})));
    }, {once:true});
    document.body.append(dialog);
    dialog.showModal();
  }
  function wireControls() {
    bound = true;
    el('add-rule').addEventListener('click', () => editRule());
    el('add-proxy').addEventListener('click', () => editProxy());
    el('rule-rows').addEventListener('click', event => {
      const control = event.target.closest('button[data-route-action]');
      if (control) ruleAction(control);
    });
    el('rule-rows').addEventListener('change', event => {
      if (event.target.dataset.routeAction === 'toggle') ruleAction(event.target);
    });
    el('proxies').addEventListener('click', event => {
      const button = event.target.closest('[data-proxy-index]');
      if (button) editProxy(Number(button.dataset.proxyIndex));
    });
    el('rule-action').addEventListener('change', ruleProxyField);
    el('rule-pick').addEventListener('click', async () => {
      const owner = editing;
      el('rule-pick').disabled = true;
      try {
        const selected = await api('/api/catalog/pick-executable', 'POST', {});
        if (editing !== owner || !el('rule-dialog').open || selected.cancelled || !selected.executable) return;
        const apps = list(el('rule-apps').value);
        if (!apps.includes(selected.executable)) apps.push(selected.executable);
        el('rule-apps').value = apps.join('\n');
      } catch (error) { if (editing === owner) note('rule-error', error.message); }
      finally { el('rule-pick').disabled = false; }
    });
    for (const kind of ['rule','proxy']) {
      el(kind + '-form').addEventListener('submit', event => {event.preventDefault(); changeItem(kind);});
      el(kind + '-remove').addEventListener('click', () => changeItem(kind, true));
      el(kind + '-dialog').addEventListener('close', () => { if (editing?.kind === kind) editing = null; });
    }
    document.querySelectorAll('[data-process-close]').forEach(button =>
      button.addEventListener('click', () => button.closest('dialog').close()));
    el('discard').addEventListener('click', () => {
      if (!saved || writing) return;
      draft = clone(saved);
      base = signature(saved);
      changed();
    });
    el('save').addEventListener('click', saveDraft);
    el('start').addEventListener('click', () => changeRuntime('start'));
    el('stop').addEventListener('click', () => changeRuntime('stop'));
    el('install').addEventListener('click', reviewInstall);
    el('autostart').addEventListener('change', () => {
      const enabled = el('autostart').checked;
      const body = enabled ? {enabled, expected_profile:clone(saved)} : {enabled};
      return mutate(async () => ingest(await api(endpoint + '/autostart', 'POST', body)));
    });
    el('import').addEventListener('click', () => el('file').click());
    el('file').addEventListener('change', importFile);
    el('import-use').addEventListener('click', () => {
      if (!imported || !editReady()) return;
      draft = clone(imported);
      el('import-dialog').close();
      changed();
    });
    el('import-dialog').addEventListener('close', () => {
      imported = null;
      el('import-summary').replaceChildren();
    });
    el('refresh').addEventListener('click', () => refresh(true));
    el('log-mode').addEventListener('change', drawLog);
    document.addEventListener('flowdesk:startup-changed', () => refresh());
    document.addEventListener('keydown', event => {
      if (active && !hasOpenDialog() && !document.querySelector('#startup-dialog[open]') &&
          (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
        event.preventDefault();
        if (!el('save').disabled) saveDraft();
      }
    });
  }
  window.FlowDeskProcessRules = {
    setActive(selected, request) {
      api = request;
      if (selected === active) return;
      active = selected;
      if (!selected) { clearInterval(timer); return; }
      if (!bound) wireControls();
      refresh();
      timer = setInterval(() => { if (!document.hidden) refresh(); }, 4000);
    }
  };
})();
