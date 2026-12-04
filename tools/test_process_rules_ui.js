/* Exercise the editor through the actual button handlers, with an isolated local API. */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {randomUUID} = require('node:crypto');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'web/index.html'), 'utf8');
const source = fs.readFileSync(path.join(root, 'web/process-rules.js'), 'utf8');
const clone = value => JSON.parse(JSON.stringify(value));

class Element {
  constructor() {
    Object.assign(this, {listeners:{}, dataset:{}, parentElement:{dataset:{}}, hidden:false, disabled:false,
      checked:false, open:false, value:'', textContent:'', innerHTML:''});
  }
  addEventListener(name, action) { (this.listeners[name] ||= []).push(action); }
  async fire(name, target = this) {
    for (const action of this.listeners[name] || []) await action({target, preventDefault(){}});
  }
  showModal() { this.open = true; }
  close() { this.open = false; this.fire('close'); }
  focus() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  replaceChildren() { this.innerHTML = ''; }
  closest() { return this; }
  setAttribute(key, value) { this[key] = value; }
  remove() { if (doc.body.dialog === this) doc.body.dialog = null; }
}
const elements = new Map([...html.matchAll(/\bid="(process-[^"]+)"/g)].map(match => [match[1], new Element()]));
function get(id) {
  assert(elements.has(id), 'actual markup must supply ' + id);
  return elements.get(id);
}
const el = id => get('process-' + id);
const click = id => el(id).fire('click');
const setValue = (id, value) => {el(id).value = value;};
const drain = () => new Promise(resolve => setImmediate(resolve));
const oneRule = {id:'alpha', name:'Cloud <demo>', enabled:true, applications:['Demo.exe'], hosts:['cloud.example.com'],
  ports:['443'], action:'proxy', proxy_id:'local'};
const proxy = {id:'local', name:'Local & Relay', type:'http', host:'127.0.0.1', port:18080};
const profile = {proxies:[proxy], rules:[oneRule, {...oneRule, id:'other', name:'Private', hosts:['192.0.2.8'], action:'block', proxy_id:undefined}],
  default_action:'direct'};
let backend = {profile:clone(profile), engine:{running:false, available:true, applied:false, autostart:false, connections:[], can_install:false},
  events:[{time:1700000000, application:'demo.exe', host:'cloud.example.com', port:443, action:'proxy', rule:'Cloud <demo>', status:'connected'}]};
let calls = [], poll, nextRead, importResult, failSave = false, count = 0, throwOnGet = false, externalSaveOnStart = false;
const doc = new Element();
doc.getElementById = get;
doc.createElement = () => new Element();
doc.body = {append(element){this.dialog=element;}};
class XMLFixture {
  parseFromString(xml) {
    // The backend XML parser is tested separately. Exercise the browser's credential gate before any upload.
    const hasPassword = xml.includes('<Password>');
    return {documentElement:{localName:'ProxifierProfile'}, getElementsByTagName(tag) {
      if (tag === 'parsererror') return [];
      return hasPassword ? [{localName:'Password', textContent:'fixture-secret', getAttribute(){return null;}}] : [];
    }};
  }
}
const context = {document:doc, window:{}, crypto:{randomUUID}, TextDecoder, Uint8Array, DOMParser:XMLFixture,
  setInterval(fn) {poll=fn; return 5;}, clearInterval(){poll=null;}};
Object.defineProperty(context, 'localStorage', {get(){ throw Error('profiles must not enter browser storage'); }});
vm.runInNewContext(source, context);
async function api(url, method='GET', body) {
  calls.push({url, method, body:body && clone(body)});
  if (method === 'GET') {
    if (nextRead) {const result=nextRead;nextRead=null;return await result;}
    if (throwOnGet) throw new Error('fixture disconnected');
    return clone(backend);
  }
  if (method === 'PUT') {
    if (failSave || JSON.stringify(body.expected_profile) !== JSON.stringify(backend.profile)) throw Error('fixture profile changed');
    backend.profile = clone(body.profile); backend.engine.applied = false;
  } else if (url.endsWith('/import')) return clone(importResult);
  else if (url.endsWith('/start')) {
    if (externalSaveOnStart) {
      externalSaveOnStart = false;
      backend.profile.rules[0].name = 'Updated after preflight';
    }
    if (JSON.stringify(body.expected_profile) !== JSON.stringify(backend.profile)) throw Error('fixture profile changed');
    Object.assign(backend.engine,{running:true,applied:true});
  }
  else if (url.endsWith('/stop')) Object.assign(backend.engine,{running:false,applied:false});
  else if (url.endsWith('/autostart')) {
    if (body.enabled && (!backend.engine.running || !backend.engine.applied)) throw Error('only a running saved profile can start at login');
    if (body.enabled) assert.deepEqual(clone(body.expected_profile),backend.profile);
    backend.engine.autostart=body.enabled;
  }
  else if (url.endsWith('/install')) Object.assign(backend.engine,{available:true,can_install:false});
  else if (url.endsWith('/pick-executable')) return {executable:'C:\\Applications\\Demo.exe'};
  else throw Error('unexpected API: ' + url);
  return clone(backend);
}
function routeAction(index, routeAction, checked) {
  const node = new Element();
  node.dataset = {index:String(index),routeAction};
  node.checked = checked;
  return el('rule-rows').fire(routeAction === 'toggle' ? 'change' : 'click',node);
}
function editProxy(index) {
  const control = new Element();
  control.dataset.proxyIndex = String(index);
  return el('proxies').fire('click',control);
}
async function pickFile(xml) {
  const bytes = Buffer.from(xml);
  el('file').files = [{size:bytes.length,arrayBuffer:async()=>bytes}];
  el('file').value = 'synthetic-file';
  await el('file').fire('change');
  assert.equal(el('file').value,'');
}
async function check(name, test) { await test(); count++; console.log('ok', name); }

async function testStartupSettings() {
  const product = fs.readFileSync(path.join(root, 'web/app.js'), 'utf8');
  const start = product.indexOf('  function bindStartupSettings() {');
  const end = product.indexOf('  bindStartupSettings();', start);
  assert(start >= 0 && end > start);
  const nodes = new Map([...html.matchAll(/\bid="(startup-[^"]+)"/g)].map(match => ['#' + match[1], new Element()]));
  const startup = key => nodes.get('#startup-' + key);
  let persisted = {enabled:false, available:true, restore_routing:false, message:'', last_login:null};
  let nextGet, failRead = false, failAfterWrite = false;
  const requests = [];
  async function startupApi(url, method='GET', body) {
    assert.equal(url, '/api/startup');
    requests.push(method);
    if (method === 'POST') {
      persisted = {...persisted, enabled:body.enabled, restore_routing:persisted.restore_routing && body.enabled};
      if (failAfterWrite) throw Error('fixture response lost');
    } else if (failRead) throw Error('fixture read failed');
    else if (nextGet) return nextGet;
    return clone(persisted);
  }
  const notices = [];
  vm.runInNewContext(product.slice(start, end) + '\nbindStartupSettings();', {
    $: selector => nodes.get(selector), api:startupApi, CustomEvent:class {constructor(type){this.type=type;}},
    document:{dispatchEvent:event => notices.push(event.type)}
  });
  await check('startup dialog reads Windows settings on every open and ignores duplicate requests while pending', async () => {
    let resolve;
    nextGet = new Promise(done => { resolve = done; });
    const open = startup('button').fire('click');
    await startup('refresh').fire('click');
    assert.equal(startup('dialog').open, true);
    assert.equal(startup('toggle').disabled, true);
    assert.deepEqual(requests, ['GET']);
    resolve(clone(persisted));
    nextGet = null;
    await open;
    assert.equal(startup('toggle').disabled, false);
    assert.equal(startup('status').textContent, '已关闭');
    assert.equal(startup('last').hidden, true);
    startup('toggle').checked = true;
    await startup('toggle').fire('change');
    assert.equal(persisted.enabled, true);
    assert.equal(persisted.restore_routing, false);
    assert.equal(startup('toggle').checked, true);
    assert.deepEqual(notices, ['flowdesk:startup-changed']);
    startup('dialog').close();
    persisted = {...persisted, restore_routing:true, last_login:{time:'2026-01-01T10:30:12+08:00', status:'ok', message:'已恢复分流'}};
    await startup('button').fire('click');
    assert.match(startup('routing').textContent, /关闭开机自启也会关闭分流恢复/);
    assert.equal(startup('last').hidden, false);
    assert.equal(startup('last-result').textContent, '已恢复分流');
    assert.match(startup('last-time').textContent, /2026/);
  });
  await check('a lost write response shows the error and rechecks the actual saved switch', async () => {
    failAfterWrite = true;
    startup('toggle').checked = false;
    await startup('toggle').fire('change');
    assert.deepEqual(requests.slice(-2), ['POST','GET']);
    assert.equal(startup('toggle').checked, false);
    assert.equal(startup('status').textContent, '已关闭');
    assert.equal(startup('error').hidden, false);
    assert.match(startup('error').textContent, /fixture response lost/);
  });
  await check('read failures hide unverified switch state and external restrictions explain a disabled switch', async () => {
    failRead = true;
    await startup('refresh').fire('click');
    assert.equal(startup('toggle').hidden, true);
    assert.equal(startup('toggle').disabled, true);
    assert.equal(startup('status').textContent, '状态未知');
    assert.match(startup('error').textContent, /fixture read failed/);
    failRead = false;
    persisted = {...persisted, available:false, message:'Windows 已禁用启动项'};
    await startup('refresh').fire('click');
    assert.equal(startup('toggle').hidden, false);
    assert.equal(startup('toggle').disabled, true);
    assert.equal(startup('detail').textContent, persisted.message);
  });
}

(async () => {
  await testStartupSettings();
  const view = context.window.FlowDeskProcessRules;
  await check('loads its API only when selected, shows escaped rule fields and actual connection evidence', async () => {
    view.setActive(false,api);assert.equal(calls.length,0);
    view.setActive(true,api);await drain();
    assert.equal(calls[0].url,'/api/process-routing');assert.equal(el('save').disabled,true);
    assert.match(el('rule-rows').innerHTML,/Cloud &lt;demo&gt;/);assert.match(el('rule-rows').innerHTML,/Demo.exe/);
    assert.match(el('rule-rows').innerHTML,/Local &amp; Relay/);assert.match(el('events').innerHTML,/cloud.example.com:443/);
    assert.equal(el('install').hidden,true);
  });
  await check('actual engine status, stop and startup toggle use distinct operations', async () => {
    assert.equal(el('autostart').disabled,true);
    await click('start');assert.deepEqual(calls.at(-1),{url:'/api/process-routing/start',method:'POST',body:{expected_profile:backend.profile}});
    assert.equal(el('engine').textContent,'分流运行中');assert.equal(el('start').disabled,true);
    el('autostart').checked = true;await el('autostart').fire('change');
    assert.deepEqual(calls.at(-1).body,{enabled:true,expected_profile:backend.profile});assert.equal(el('autostart').checked,true);
    await click('stop');assert.equal(el('engine').textContent,'分流已停止');assert.equal(el('autostart').disabled,false);
    el('autostart').checked = false;await el('autostart').fire('change');
    assert.deepEqual(calls.at(-1).body,{enabled:false});assert.equal(el('autostart').checked,false);
  });
  await check('a second window saving after preflight cannot start a different revision', async () => {
    externalSaveOnStart=true;
    await click('start');
    assert.match(el('error').textContent,/fixture profile changed/);
    assert.equal(backend.engine.running,false);
    await click('refresh');
    assert.match(el('rule-rows').innerHTML,/Updated after preflight/);
    backend.profile = clone(profile);
    await click('refresh');
  });
  await check('rule editor can select a program and retain explicit path, destinations and port ranges', async () => {
    const writes = calls.filter(call=>call.method==='PUT').length;
    await click('add-rule');await click('rule-pick');assert.match(el('rule-apps').value,/Applications/);
    setValue('rule-name','Second');setValue('rule-apps','C:\\Apps\\*\\client.exe; client2.exe');
    setValue('rule-hosts','one.example\n*.two.example');setValue('rule-ports','443；8200-8240');
    setValue('rule-action','proxy');setValue('rule-proxy','local');
    await el('rule-action').fire('change');assert.equal(el('rule-proxy-label').hidden,false);
    await el('rule-form').fire('submit');assert.equal(el('rule-dialog').open,false);
    assert.equal(el('start').disabled,true);assert.equal(el('save').disabled,false);
    await routeAction(2,'up');await routeAction(0,'toggle',false);
    assert.equal(calls.filter(call=>call.method==='PUT').length,writes);
    await click('save');
    const written = calls.at(-1);
    assert.equal(written.method,'PUT');assert.deepEqual(written.body.expected_profile,clone(profile));
    assert.equal(written.body.profile.rules[0].enabled,false);const added=written.body.profile.rules[1];
    assert.deepEqual(added.applications,['C:\\Apps\\*\\client.exe','client2.exe']);assert.deepEqual(added.hosts,['one.example','*.two.example']);
    assert.deepEqual(added.ports,['443','8200-8240']);assert.equal(added.action,'proxy');assert.equal(added.proxy_id,'local');
    assert.equal(backend.engine.running,false);assert.equal(el('save').disabled,true);
  });
  await check('referenced proxies cannot be removed and edits do not run the engine', async () => {
    await editProxy(0);await click('proxy-remove');assert.equal(el('proxy-dialog').open,true);
    assert.match(el('proxy-error').textContent,/仍引用/);setValue('proxy-port','18081');
    await el('proxy-form').fire('submit');assert.match(el('proxies').innerHTML,/18081/);
    await click('discard');assert.match(el('proxies').innerHTML,/18080/);
  });
  await check('program scope is required to send traffic to a proxy', async () => {
    await click('add-rule');setValue('rule-name','Mistyped');setValue('rule-action','proxy');setValue('rule-proxy','local');
    setValue('rule-apps','*');await el('rule-form').fire('submit');assert.match(el('rule-error').textContent,/具体程序/);
    assert.equal(el('rule-dialog').open,true);el('rule-dialog').close();
  });
  await check('polling preserves a draft and reports a concurrent save with a reload path', async () => {
    await routeAction(1,'toggle',false);
    backend.profile.rules[0].name='Changed in a second tab';await poll();await drain();
    assert.equal(el('save').disabled,true);assert.match(el('draft-state').textContent,/其他窗口/);
    assert.doesNotMatch(el('rule-rows').innerHTML,/Changed in a second tab/);
    await click('discard');assert.match(el('rule-rows').innerHTML,/Changed in a second tab/);
  });
  await check('authentication is refused before sending any PPX data and partial migration cannot replace', async () => {
    const before=calls.length;
    await pickFile('<ProxifierProfile><Password>fixture-secret</Password></ProxifierProfile>');
    assert.equal(calls.length,before);assert.match(el('error').textContent,/认证/);
    importResult={complete:false,profile:null,warnings:['unsupported <chain>']};
    await pickFile('<ProxifierProfile/>');assert.equal(el('import-use').disabled,true);
    assert.match(el('import-warnings').innerHTML,/&lt;chain&gt;/);
    assert.equal(el('save').disabled,true);el('import-dialog').close();
  });
  await check('import shows exact rule destinations, proxy endpoint and ordering before replacing only the draft', async () => {
    importResult={complete:true,profile:clone(profile),warnings:[]};await pickFile('<ProxifierProfile/>');
    assert.equal(el('import-use').disabled,false);assert.match(el('import-summary').innerHTML,/cloud.example.com/);
    assert.match(el('import-summary').innerHTML,/127.0.0.1:18080/);const before=calls.length;
    await click('import-use');assert.equal(calls.length,before);assert.equal(el('save').disabled,false);
    assert.match(backend.profile.rules[0].name,/second tab/);assert.equal(el('import-dialog').open,false);
  });
  await check('failed save retains the imported draft and saved-revision check', async () => {
    failSave=true;await click('save');assert.match(el('error').textContent,/fixture profile changed/);
    assert.equal(el('save').disabled,false);assert.equal(el('start').disabled,true);
    failSave=false;await click('save');assert.equal(backend.profile.rules[0].name,'Cloud <demo>');
  });
  await check('older reads cannot overwrite a completed mutation', async () => {
    const stale=clone(backend);let release;nextRead=new Promise(resolve=>{release=resolve;});
    poll();await drain();await click('start');assert.equal(el('engine').textContent,'分流运行中');
    release(stale);await drain();assert.equal(el('engine').textContent,'分流运行中');
  });
  await check('live connections and recent events are independent, missing components have an explicit install action', async () => {
    backend.engine.connections=[{host:'current.example',port:443,status:'connected'}];
    await poll();await drain();setValue('log-mode','connections');await el('log-mode').fire('change');
    assert.match(el('events').innerHTML,/current.example/);assert.doesNotMatch(el('events').innerHTML,/cloud.example.com/);
    await click('stop');Object.assign(backend.engine,{available:false,can_install:true});await poll();await drain();
    assert.equal(el('start').disabled,true);assert.equal(el('install').hidden,false);
    const before=calls.length;await click('install');const review=doc.body.dialog;
    assert.equal(review.open,true);assert.match(review.innerHTML,/45200–45455/);assert.match(review.innerHTML,/短暂中断/);
    assert.equal(calls.length,before);review.returnValue='cancel';await review.fire('close');assert.equal(calls.length,before);
    await click('install');doc.body.dialog.returnValue='install';await doc.body.dialog.fire('close');
    assert.equal(calls.at(-1).url,'/api/process-routing/install');assert.equal(el('install').hidden,true);
  });
  await check('failed refresh marks prior results stale and switching away stops polling', async () => {
    throwOnGet=true;await click('refresh');assert.equal(el('start').disabled,true);
    assert.match(el('engine').textContent,/最新状态/);assert.match(el('error').textContent,/fixture disconnected/);
    throwOnGet=false;await click('refresh');assert.equal(el('error').hidden,true);
    view.setActive(false,api);assert.equal(poll,null);
  });
  await check('partial shutdown exposes cleanup while blocking a second engine or component install', async () => {
    Object.assign(backend.engine,{running:false,available:true,applied:false,needs_stop:true,can_install:true});
    view.setActive(true,api);await drain();
    assert.equal(el('stop').disabled,false);assert.match(el('stop').textContent,/清理/);
    assert.equal(el('start').disabled,true);assert.equal(el('install').disabled,true);
    const before=calls.length;await click('install');assert.equal(calls.length,before);
    view.setActive(false,api);
  });
  console.log(`${count} process-routing UI checks passed.`);
})().catch(error => {console.error(error);process.exitCode=1;});
