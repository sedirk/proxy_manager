(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const h = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const icon = name => `<svg aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const clone = value => JSON.parse(JSON.stringify(value));
  const ids = prefix => `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const recipes = [
    {id:'codex',name:'Codex',symbol:'⌘',category:'codex',note:'保留当前工作连接',protected:true},
    {id:'steam',name:'Steam',symbol:'S',category:'steam',note:'下载 / 社区域名分流'},
    {id:'wows',name:'World of Warships',symbol:'W',category:'wows',note:'WG 亚服 · 360 国服 · Steam'},
    {id:'rustdesk',name:'RustDesk',symbol:'R',category:'rustdesk',note:'旁路 TUN 需协议与路由证据'},
    {id:'browser',name:'其他应用',symbol:'↗',category:'browser',note:'需要支持显式代理入口'},
    {id:'uu',name:'UU 加速器',symbol:'U',category:'uu',note:'独立加速层 · 设置需手动核对'},
    {id:'dns',name:'hosts / DNS',symbol:'≡',category:'dns',note:'定位系统解析与代理解析'}
  ];
  const initialPlan = () => ({version:1,name:'日常 · 下载与代理共存',targets:[
    {id:'direct',name:'直连出口',type:'direct'},
    {id:'proxy',name:'现有代理入口',type:'http',host:'127.0.0.1',port:0},
    {id:'block',name:'阻断出口',type:'block'}],channels:[
    {id:'steam',name:'Steam',app_id:'steam',default_target:'direct',rules:[{id:'steam-community',domains:['steamcommunity.com','*.steamcommunity.com'],target:'proxy'}]},
    {id:'wows-wg',name:'WG 亚服更新',app_id:'wows_wg',default_target:'direct',rules:[]},
    {id:'wows-cn360',name:'360 国服更新',app_id:'wows_cn360',default_target:'direct',rules:[]},
    {id:'wows-steam',name:'Steam 版更新',app_id:'wows_steam',default_target:'direct',rules:[]},
    {id:'rustdesk',name:'RustDesk 待验证',app_id:'rustdesk',default_target:'direct',rules:[]}
  ],dns_overrides:{},layout:{nodes:{},viewport:{x:0,y:0,zoom:1}}});
  const state = {plan:initialPlan(),snapshot:null,runtime:{running:false,channels:[]},system:{},history:[],events:[],activity:[],eventKeys:new Set(),selected:{kind:'channel',id:'steam'},dirty:false,connected:false,token:null,busy:false,preview:null,previewSignature:null,systemPreview:null,pending:null,undo:[],worldNodes:[],view:{x:30,y:40,zoom:.8},runtimeSignature:null,discovering:false,eventCursor:0,compact:innerWidth<=1000,focusMode:true,serverPlan:null,recoveredDraft:false,probeLayers:[],probeScope:''};
  Object.assign(state,{workspace:'routing',appMode:true,appRoutes:null,appDraftTargets:{},appScene:[],appLayout:{},appFlowLoading:false,appFlowBusy:false,catalog:null,catalogLoading:false,catalogSignature:null,catalogSelected:null,catalogDrafts:{},profileResult:null,catalogMutationBusy:false,catalogRevision:0});
  const category = appId => /codex|app-server/i.test(appId || '') ? 'codex' : /wows|warships|wgc/i.test(appId || '') ? 'wows' : /steam/i.test(appId || '') ? 'steam' : /rustdesk/i.test(appId || '') ? 'rustdesk' : /^(uu|netease_uu)$/i.test(appId || '') ? 'uu' : 'browser';
  const channel = id => state.appMode ? appFlowChannels().find(c=>c.id===id) : state.plan.channels.find(c => c.id === id);
  const target = id => state.appMode ? appFlowTargets().find(t=>t.id===id) : state.plan.targets.find(t => t.id === id);
  const targetName = id => { const item = target(id); return item?.name || ({direct:'直连',http:'HTTP 代理',socks5:'SOCKS5 代理',block:'阻断'}[item?.type]) || id || '未接线'; };
  const endpointText = item => item.type === 'direct' ? (item.interface_index ? `网卡 ${item.interface_index} · 套接字直连` : '直连 · 跟随系统路由') : item.type === 'block' ? '拒绝中继收到的请求' : item.host && Number(item.port) > 0 ? `${item.host.includes(':') ? `[${item.host}]` : item.host}:${item.port}` : '未指定 · 请先检测或填写';
  const time = value => { const date = value ? new Date(typeof value==='number'&&value<1e12?value*1000:value) : new Date(); return Number.isNaN(+date) ? '时间未知' : date.toLocaleTimeString('zh-CN',{hour12:false}); };
  const routeSignature = () => JSON.stringify({targets:state.plan.targets,channels:state.plan.channels,dns_overrides:state.plan.dns_overrides});
  let toastTimer, edgeFrame, pointer, spaceDown = false, polling = false;

  function toast(message, error = false) { const node = $('#toast'); node.textContent = message; node.classList.toggle('error',error); node.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => {node.hidden = true;}, error ? 7000 : 4200); }
  function activity(message, kind = '设计动作', detail = '') { state.activity.unshift({time:new Date().toISOString(),message,kind,detail}); state.activity = state.activity.slice(0,100); renderActivity(); }
  function persistLocal() { try { localStorage.setItem('flowdesk.plan.v1',JSON.stringify({plan:state.plan,dirty:state.dirty})); } catch (_) {} }
  function checkpoint() { if(state.appMode)return;state.undo.push(clone(state.plan)); if (state.undo.length > 30) state.undo.shift(); }
  function changed(message, redraw = true) { if(state.appMode){appFlowPersist();if(message)activity(message);if(redraw){renderGraph();renderInspector();}return;}state.dirty = true; state.preview = null; state.previewSignature = null; persistLocal(); if (message) activity(message); renderHeader(); if (redraw) { renderGraph(); renderInspector(); } }
  function normalizePlan(value) {
    if (!value || Number(value.version || 1) !== 1 || !Array.isArray(value.targets) || !Array.isArray(value.channels)) throw new Error('方案需要 version:1、targets 和 channels 列表。');
    const targets = value.targets.map(t => { if (!t.id || !['direct','http','socks5','block'].includes(t.type)) throw new Error('出口 ID 或类型无效。'); return {id:String(t.id),...(t.name ? {name:String(t.name)} : {}),type:t.type,...(['http','socks5'].includes(t.type) ? {host:String(t.host || ''),port:Number(t.port || 0)} : {}),...(t.interface_index ? {interface_index:Number(t.interface_index)} : {})}; });
    const targetIds = new Set(targets.map(t=>t.id)); if (targetIds.size !== targets.length) throw new Error('出口 ID 不能重复。');
    const channels = value.channels.map(c => ({id:String(c.id || ids('channel')),name:String(c.name || c.app_id || '未命名通道'),app_id:String(c.app_id || 'custom'),listen_port:Number(c.listen_port||0),default_target:String(c.default_target || ''),rules:(c.rules || []).map(r=>({id:String(r.id || ids('rule')),domains:Array.isArray(r.domains) ? r.domains.map(String) : String(r.domains || '').split(/[\n,]+/).filter(Boolean),target:String(r.target || '')}))}));
    if (new Set(channels.map(c=>c.id)).size !== channels.length) throw new Error('通道 ID 不能重复。');
    if (channels.some(c => !targetIds.has(c.default_target) || c.rules.some(r=>!targetIds.has(r.target)))) throw new Error('有通道或规则引用了不存在的出口。');
    const overrides = {}; if (value.dns_overrides && typeof value.dns_overrides === 'object') Object.entries(value.dns_overrides).forEach(([host,ip])=>{if(typeof ip==='string') overrides[host] = ip;});
    return {version:1,name:String(value.name || '未命名方案'),...(value.id ? {id:String(value.id)} : {}),targets,channels,dns_overrides:overrides,notes:Array.isArray(value.notes)?value.notes.filter(n=>typeof n==='string'):[],limits:Object.fromEntries(Object.entries(value.limits||{}).filter(([k,v])=>['connect_timeout','header_timeout','idle_timeout','max_header_bytes','max_connections','stop_timeout'].includes(k)&&typeof v==='number')),layout:clone(value.layout || {nodes:{},viewport:{}})};
  }
  async function api(path, method = 'GET', body, retried=false) {
    if (location.protocol === 'file:') throw new Error('当前是离线设计模式。请从本机服务提供的 http://127.0.0.1 地址打开，才能检测或运行。');
    if (!state.token && path !== '/api/session') { const session = await api('/api/session'); state.token = session.token || session.session_token; if (!state.token) throw new Error('本机服务没有返回会话令牌。'); }
    const headers = {'Accept':'application/json'}; if (state.token) headers['X-Session-Token'] = state.token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(path,{method,headers,credentials:'same-origin',cache:'no-store',...(body === undefined ? {} : {body:JSON.stringify(body)})});
    let data; try {data = await response.json();} catch (_) {throw new Error(`本机服务返回了无法读取的响应（HTTP ${response.status}）。`);}
    if([401,403].includes(response.status)&&path!=='/api/session'){state.token=null;state.eventCursor=0;state.eventKeys.clear();state.events=[];if(method==='GET'&&!retried)return api(path,method,body,true);throw new Error('本机会话已变化，请再次点击此操作；不会自动重发修改请求。');}
    if (!response.ok) throw new Error(typeof data.error === 'string' ? data.error : data.message || `请求未完成（HTTP ${response.status}）。`);
    return data;
  }
  async function task(button, work) { if (state.busy) return; state.busy = true; button?.classList.add('loading'); try {return await work();} catch (error) {toast(error.message,true); activity(error.message,'需处理');} finally {state.busy = false;button?.classList.remove('loading');renderHeader();} }
  function ingest(data, usePlan = false) { const oldSnapshot=state.snapshot?.captured_at,oldRuntime=JSON.stringify(state.runtime.channels||[]);if ('snapshot' in data) state.snapshot = data.snapshot&&(data.snapshot.captured_at||Object.keys(data.snapshot.layers||{}).length)?data.snapshot:null; if (data.runtime) state.runtime = data.runtime; if ('system' in data) state.system = data.system || {}; if (Array.isArray(data.history)) state.history = data.history; if('discovering' in data)state.discovering = Boolean(data.discovering); if(data.plan)state.serverPlan=normalizePlan(data.plan);if(data.running_plan&&state.runtime.running){const running=normalizePlan(data.running_plan);state.runtimeSignature=JSON.stringify({targets:running.targets,channels:running.channels,dns_overrides:running.dns_overrides});}if (usePlan && data.plan) {state.plan = normalizePlan(data.plan);state.dirty = false;}renderHeader();renderLibrary();renderActivity();renderEvidence();renderRuntime();const changed=oldSnapshot!==state.snapshot?.captured_at||oldRuntime!==JSON.stringify(state.runtime.channels||[]);if(usePlan||changed){if(!pointer)renderGraph();if(!document.activeElement?.closest('#inspector-content'))renderInspector();} }
  async function refresh(usePlan = false) { const data = await api('/api/state'); state.connected = true; state.snapshotStale=Boolean(data.snapshot_stale);state.discoveryError=data.discovery_error;ingest(data,usePlan); refreshCatalog();if(state.appMode)appFlowLoad(); return data; }

  function renderHeader() {
    $('#plan-title').textContent = state.plan.name; $('#save-status').textContent = state.recoveredDraft ? '已恢复未保存草稿' : state.dirty ? '草稿未保存' : state.connected ? '方案已保存' : '离线设计方案'; $('#save-status').classList.toggle('saved',state.connected && !state.dirty);
    $('#service-status').classList.toggle('connected',state.connected); $('#service-status').innerHTML = `<i></i>${state.connected ? '本机服务已连接' : location.protocol === 'file:' ? '离线设计模式' : '本机服务未连接'}`;
    $('#discover-button').innerHTML = `${icon('scan')}${state.discovering ? '正在检测…' : '自动检测'}`;
    $('#stop-button').disabled = !state.runtime.running || state.busy; $('#start-button').disabled = !state.connected || state.busy || state.runtime.running;$('#restore-server-plan').hidden=!state.recoveredDraft; $('#preview-button').disabled = !state.connected || state.busy; $('#save-button').disabled = !state.connected || state.busy; $('#system-preview-button').disabled = !state.runtime.running || state.busy;
    $('#level-observed').textContent = state.snapshot ? `本机已观察 · ${time(state.snapshot.captured_at || state.snapshot.collected_at || state.snapshot.timestamp || state.snapshot.generated_at)}` : '本机尚未检测'; $('#level-observed').classList.toggle('active',Boolean(state.snapshot));
    $('#level-relay').textContent = state.runtime.running ? '中继端口已监听' : '中继未启动'; $('#level-relay').classList.toggle('active',Boolean(state.runtime.running));
    const appVerified = state.runtime.application_verified === true; $('#level-app').textContent = appVerified ? '真实应用有验证记录' : '真实应用未验证'; $('#level-app').classList.toggle('active',appVerified);
    $('#workspace-status').innerHTML = `<i></i>${state.runtime.running ? (state.runtimeSignature && state.runtimeSignature === routeSignature() ? '本地中继运行中 · 真实应用请单独验证' : '本地中继运行中 · 画布改动需重新预览应用') : '方案编辑 · 尚未改变系统网络'}`;
    renderSystem();renderWorkspaceStatus();
  }
  function observedApp(recipe) { return (state.snapshot?.apps || []).find(a => recipe.id==='browser'?/browser|chrome|edge|firefox/i.test(a.id):recipe.id==='wows'?/wows|warships|wgc/i.test(a.id):a.id===recipe.id); }
  const appFlowApps = () => state.appRoutes?.catalog?.apps || [];
  function syncCompactPanels(){
    const grid=$('.main-grid'),compact=Boolean(state.compact),library=compact&&grid.classList.contains('library-open'),inspector=compact&&grid.classList.contains('inspector-open');
    $('#library-panel').inert=compact&&!library;$('#inspector-panel').inert=compact&&!inspector;
    $('#toggle-library').setAttribute('aria-expanded',String(library));$('#toggle-inspector').setAttribute('aria-expanded',String(inspector));
    $('#toggle-library').setAttribute('aria-label',library?'收起应用与工具':'展开应用与工具');$('#toggle-inspector').setAttribute('aria-label',inspector?'收起节点属性':'展开节点属性');
    $('#compact-panel-backdrop').hidden=!(library||inspector);
  }
  function setCompactPanel(name,open,focus=false){
    if(!state.compact)return;const grid=$('.main-grid');
    if(open){grid.classList.remove('library-open','inspector-open');grid.classList.add(name+'-open');}else grid.classList.remove(name+'-open');
    syncCompactPanels();if(focus)$(open?(name==='library'?'#app-search':'#close-inspector'):'#toggle-'+name).focus({preventScroll:true});
  }
  function closeCompactPanels(focus=false){
    const grid=$('.main-grid'),name=grid.classList.contains('library-open')?'library':'inspector';
    if(state.compact&&(grid.classList.contains('library-open')||grid.classList.contains('inspector-open')))setCompactPanel(name,false,focus);
  }
  function resizeCanvas(){
    const viewport=$('#graph-viewport'),width=viewport.clientWidth,height=viewport.clientHeight,compact=innerWidth<=1000,changed=compact!==state.compact;
    state.compact=compact;$('.main-grid').classList.toggle('compact',compact);if(changed)$('.main-grid').classList.remove('library-open','inspector-open');syncCompactPanels();
    if(width<1||height<1||state.workspace!=='routing'||pointer)return;
    const old=state.canvasSize;if(!changed&&old&&old.width===width&&old.height===height)return requestEdges();
    state.canvasSize={width,height};
    requestAnimationFrame(()=>{if(pointer||state.workspace!=='routing')return;
      if(changed||!old||state.viewAutoFit!==false)fit();
      else{state.view.x+=(width-old.width)/2;state.view.y+=(height-old.height)/2;applyView();requestEdges();}
    });
  }
  const appFlowRoute = id => state.appRoutes?.routes?.find(item=>item.app_id===id);
  function appFlowTargets(){
    const items=[{id:'flow-default',name:'沿用默认设置',type:'inherit'},{id:'flow-clear',name:'不使用环境代理',type:'clear'}];
    (state.appRoutes?.tools||[]).forEach(tool=>(tool.proxy_options||[]).filter(option=>option.protocol==='http').forEach(option=>{if(!items.some(item=>item.proxy_url===option.proxy_url))items.push({id:'flow-proxy:'+option.proxy_url,name:tool.name+' · '+option.port,type:'http',host:option.host,port:option.port,proxy_url:option.proxy_url,tool});}));
    (state.runtime.channels||[]).filter(channel=>channel.proxy_url).forEach(channel=>{if(!items.some(item=>item.proxy_url===channel.proxy_url)){const address=new URL(channel.proxy_url);items.push({id:'flow-proxy:'+channel.proxy_url,name:'本地分流 · '+channel.name,type:'http',host:address.hostname.replace(/^\[|\]$/g,''),port:Number(address.port),proxy_url:channel.proxy_url,tool:{name:'工作台运行中的中继'}});}});
    (state.appRoutes?.routes||[]).filter(route=>route.saved&&route.mode==='http_environment').forEach(route=>{if(!items.some(item=>item.proxy_url===route.proxy_url))items.push({id:'flow-proxy:'+route.proxy_url,name:'已保存的代理入口',type:'http',proxy_url:route.proxy_url,unavailable:true});});
    return items;
  }
  function appFlowTargetId(id){const route=appFlowRoute(id);return state.appDraftTargets[id]||(route?.mode==='http_environment'?'flow-proxy:'+route.proxy_url:route?.mode==='clear_environment'?'flow-clear':'flow-default');}
  function appFlowChannels(){return state.appScene.filter(id=>appFlowApps().some(app=>app.id===id)).map(id=>({id:'flow:'+id,app_id:id,name:appFlowApps().find(app=>app.id===id).name,default_target:appFlowTargetId(id),rules:[]}));}
  function appFlowChoice(id){const item=appFlowTargets().find(item=>item.id===appFlowTargetId(id));return item?{app_id:id,mode:item.type==='http'?'http_environment':item.type==='clear'?'clear_environment':'inherit',proxy_url:item.proxy_url||''}:null;}
  function appFlowSaved(id){const route=appFlowRoute(id),choice=appFlowChoice(id);return Boolean(route?.saved&&choice&&route.mode===choice.mode&&route.proxy_url===choice.proxy_url);}
  function appFlowPersist(){try{localStorage.setItem('flowdesk.app-canvas.v1',JSON.stringify({apps:state.appScene,tools:state.appToolScene||[],layout:state.appLayout}));}catch(_){}}
  const appFlowTool = id => (state.appRoutes?.tools||[]).find(tool=>tool.id===id);
  function appFlowToolTargets(tool){const urls=new Set((tool?.proxy_options||[]).filter(option=>option.protocol==='http').map(option=>option.proxy_url));return appFlowTargets().filter(item=>item.type==='http'&&urls.has(item.proxy_url));}
  function appFlowToolIsProxy(tool){return Boolean(tool&&!['uu','atrust','zerotier'].includes(tool.id)&&!/加速|隧道|组网/.test(tool.kind||'')&&(['v2rayn','xray','v2ray','sing_box','clash','mihomo','clash_verge','mihomo_party','ssr','surge','nekobox','hiddify','proxifier','system-proxy'].includes(tool.id)||/代理/.test(tool.kind||'')));}
  function appFlowToolCanCheck(tool){
    if(!tool||['uu','atrust','zerotier'].includes(tool.id)||/加速|隧道|组网/.test(tool.kind||''))return false;
    if(typeof tool.can_check_http==='boolean')return tool.can_check_http;
    return ['v2rayn','xray','v2ray','sing_box','clash','mihomo','clash_verge','mihomo_party','ssr','surge','nekobox','hiddify','proxifier'].includes(tool.id)&&((tool.endpoints||[]).some(item=>String(item.transport).toLowerCase()==='tcp')||(tool.proxy_options||[]).length>0);
  }
  function appFlowToolMeaning(tool){
    if(appFlowToolTargets(tool).length)return '已识别 HTTP 代理入口，可连接应用；显示或拖动只定位卡片。';
    if((tool.proxy_options||[]).some(item=>/^socks/i.test(item.protocol||'')))return '目前仅识别到 SOCKS 入口，当前应用连接需要 HTTP 入口。可在代理软件启用 HTTP 或混合入口后重新检测。';
    if(appFlowToolCanCheck(tool))return '发现监听端口，尚未确认 HTTP 协议。先检测代理入口，确认后才能连接应用。';
    if(/代理/.test(tool.kind||'')&&(tool.endpoints||[]).length)return '发现监听端口，尚未确认 HTTP 协议；当前没有符合检测条件的本机候选，请自动检测或在代理软件中核对 HTTP／混合入口。';
    return tool.notice||'这是网络工具的观察卡片；其专用端口不能直接用作 HTTP 代理入口。';
  }
  function appFlowFocusNode(id){
    const chosen=state.worldNodes.find(node=>node.id===id),viewport=$('#graph-viewport');if(!chosen||!viewport?.clientWidth||!viewport?.clientHeight)return;
    const app=state.worldNodes.find(node=>node.kind==='source'&&node.id===state.appFlowSelected),shown=app&&app!==chosen?[app,chosen]:[chosen];
    const box=node=>{const element=$$('[data-node]').find(item=>item.dataset.node===node.id);return {x:node.position.x,y:node.position.y,width:element?.offsetWidth||280,height:element?.offsetHeight||190};};
    const bounds=items=>{const left=Math.min(...items.map(item=>item.x)),top=Math.min(...items.map(item=>item.y));return {left,top,width:Math.max(...items.map(item=>item.x+item.width))-left,height:Math.max(...items.map(item=>item.y+item.height))-top};};
    let area=bounds(shown.map(box));if(Math.min((viewport.clientWidth-64)/area.width,(viewport.clientHeight-85)/area.height)<.45)area=bounds([box(chosen)]);
    const {left,top,width,height}=area,zoom=Math.max(.25,Math.min(1.05,(viewport.clientWidth-64)/width,(viewport.clientHeight-85)/height));state.view={zoom,x:(viewport.clientWidth-width*zoom)/2-left*zoom,y:48+(viewport.clientHeight-85-height*zoom)/2-top*zoom};applyView();requestEdges();
  }
  function appFlowShowTool(id,position){
    const tool=appFlowTool(id);if(!tool)return;
    if(state.selected.kind==='channel')state.appFlowSelected=state.selected.id;
    cancelConnection();const entrances=appFlowToolTargets(tool),focused=entrances.find(item=>item.id===state.selected.id)||entrances.find(item=>item.id===channel(state.appFlowSelected)?.default_target)||entrances[0];
    const nodeId=focused?'target:'+focused.id:'context:'+tool.id;
    if(focused){state.appToolScene=(state.appToolScene||[]).filter(item=>item!==id);state.appFlowTargetTool=id;state.selected={kind:'target',id:focused.id};}
    else{state.appToolScene??=[];if(!state.appToolScene.includes(id))state.appToolScene.push(id);state.selected={kind:'context',id};}
    if(position&&Number.isFinite(position.x)&&Number.isFinite(position.y))state.appLayout[nodeId]={x:Math.max(15,position.x),y:Math.max(40,position.y)};
    appFlowPersist();renderGraph();renderInspector();showInspector();const selected=state.selected.kind+':'+state.selected.id;
    requestAnimationFrame(()=>{if(state.appMode&&selected===state.selected.kind+':'+state.selected.id)appFlowFocusNode(nodeId);});
  }
  function appFlowToolClick(event){const card=event.target.closest('[data-flow-tool]');if(!state.appMode||!card)return false;appFlowShowTool(card.dataset.flowTool);return true;}
  function appFlowToolKeydown(event){
    if(!state.appMode||!['Enter',' '].includes(event.key)||event.target.closest('button'))return false;
    const card=event.target.closest('[data-flow-tool]');if(!card)return false;event.preventDefault();appFlowShowTool(card.dataset.flowTool);return true;
  }
  function appFlowToolDragStart(event){
    const card=event.target.closest('[data-flow-tool]');if(!state.appMode||!card)return false;
    if(!appFlowTool(card.dataset.flowTool)){event.preventDefault();return true;}
    event.dataTransfer.setData('application/x-flowdesk-tool',card.dataset.flowTool);event.dataTransfer.effectAllowed='copy';return true;
  }
  function appFlowToolDrop(event){
    if(!state.appMode)return false;const id=event.dataTransfer.getData('application/x-flowdesk-tool');if(!id)return false;
    event.preventDefault();if(appFlowTool(id)){const rect=$('#graph-viewport').getBoundingClientRect();appFlowShowTool(id,{x:(event.clientX-rect.left-state.view.x)/state.view.zoom,y:(event.clientY-rect.top-state.view.y)/state.view.zoom});}return true;
  }
  function appFlowToolForTarget(item){const preferred=appFlowTool(state.appFlowTargetTool);return preferred&&appFlowToolTargets(preferred).some(target=>target.id===item.id)?preferred:appFlowTool(item.tool?.id);}
  function appFlowToolInspector(tool){
    const report=state.appToolChecks?.[tool.id],message=state.appToolMessages?.[tool.id],options=appFlowToolTargets(tool);
    return `<section class="flow-tool-inspector"><h3>${h(tool.name)}</h3><p class="flow-tool-meaning">${h(appFlowToolMeaning(tool))}</p><p class="field-note">${h(tool.state_label||'状态未确认')} · ${Number(tool.listener_count??tool.endpoints?.length)||0} 个监听端口</p>${options.length?'<p class="field-note">要让软件采用这个入口，请点软件输出圆点，再点入口输入圆点，最后保存并应用。显示卡片不会自动改线。</p>':''}${(tool.endpoints||[]).length?`<ul class="flow-tool-listeners">${tool.endpoints.map(item=>`<li>${h(String(item.transport||'未知').toUpperCase())} ${h(item.address||'地址未返回')}:${h(item.port)}${item.owner?' · '+h(item.owner):''}</li>`).join('')}</ul>`:''}${appFlowToolCanCheck(tool)?`<button id="flow-tool-check" class="button button-outline full-width" data-flow-check-tool="${h(tool.id)}" ${state.appFlowBusy?'disabled':''}>${state.appToolChecking===tool.id?'正在检测代理入口…':'检测代理入口'}</button><p class="field-note">验证本机 HTTP 转发，不修改系统代理或应用连接；网站访问仍需单独验证。</p>`:`<p class="field-note">${appFlowToolIsProxy(tool)?((tool.proxy_options||[]).some(item=>/^socks/i.test(item.protocol||''))?'当前应用连接需要 HTTP 入口；请在代理软件启用 HTTP 或混合入口后重新自动检测。':'尚未发现可检测的本机监听，请先打开代理软件，再点自动检测。'):'此工具没有可检测的通用 HTTP 入口；加速和组网功能请在原软件中核对。'}</p>`}${report?appFlowCheckReport(report):''}${message?`<p class="field-note ${message.error?'danger-text':''}" role="status">${h(message.text)}</p>`:''}</section>`;
  }
  async function appFlowToolCheck(id){
    const tool=appFlowTool(id);if(state.appFlowBusy||!appFlowToolCanCheck(tool))return;
    const selected=state.selected.kind+':'+state.selected.id;state.appFlowBusy=true;state.appToolChecking=id;(state.appToolMessages??={})[id]={text:'正在核对本机候选入口…',error:false};if(state.appToolChecks)delete state.appToolChecks[id];renderInspector();
    try{
      const result=await api('/api/network-tools/check','POST',{tool_id:id});if(!result.app_routes||!Array.isArray(result.app_routes.routes)||!Array.isArray(result.app_routes.tools))throw new Error('检测未返回完整应用连接状态，请重新自动检测。');
      state.appRoutes=result.app_routes;state.appFlowSignature=JSON.stringify(result.app_routes);(state.appToolChecks??={})[id]={summary:result.summary,checks:result.checks};state.appToolMessages[id]={text:result.summary||'入口检测完成，请核对证据后连接应用。',error:false};renderLibrary();renderGraph();
      if(state.appMode&&selected===state.selected.kind+':'+state.selected.id&&appFlowToolTargets(appFlowTool(id)).length)appFlowShowTool(id);
      activity('已检测网络工具的本机代理入口；应用连接设置未改变。','入口检查');
    }catch(error){state.appToolMessages[id]={text:error.message,error:true};if(selected===state.selected.kind+':'+state.selected.id)toast(error.message,true);}
    finally{state.appFlowBusy=false;state.appToolChecking=null;renderInspector();}
  }
  async function appFlowLoad(){
    if(!state.connected||state.appFlowLoading||state.appFlowBusy)return;state.appFlowLoading=true;
    try{const data=await api('/api/app-routes'),signature=JSON.stringify(data);if(signature===state.appFlowSignature)return;state.appFlowSignature=signature;state.appRoutes=data;
      data.routes.filter(route=>route.saved).forEach(route=>{if(!state.appScene.includes(route.app_id))state.appScene.push(route.app_id);});
      if(!state.appScene.length){const first=data.catalog.apps.find(app=>app.manual&&!app.protected);if(first)state.appScene.push(first.id);}
      if(state.appPendingAdd&&data.catalog.apps.some(app=>app.id===state.appPendingAdd)){const added=state.appPendingAdd;state.appPendingAdd=null;appFlowAdd(added);}
      renderLibrary();if(state.appMode&&!pointer){renderGraph();if(!document.activeElement?.closest('#inspector-content'))renderInspector();const firstHttp=appFlowTargets().find(item=>item.type==='http'&&!item.unavailable);if((!state.appFlowInitialFit&&(data.catalog.apps.length||data.tools.length))||(!state.appFlowEntranceFit&&firstHttp)){state.appFlowInitialFit=true;state.appFlowEntranceFit=Boolean(firstHttp);const id=firstHttp?'target:'+firstHttp.id:state.worldNodes[0]?.id;requestAnimationFrame(()=>{if(state.appMode&&!pointer)appFlowFocusNode(id);});}}
    }catch(error){if(state.appMode)toast(error.message,true);}finally{state.appFlowLoading=false;}
  }
  function renderAppFlowLibrary(){
    const query=$('#app-search').value.toLowerCase(),apps=appFlowApps().filter(app=>!['proxy','accelerator','tunnel','tool'].includes(app.category));
    $('#app-count').textContent=apps.length+' 个本机软件';
    $('#library-toggle-count').textContent=String(apps.length+(state.appRoutes?.tools||[]).length);
    $('#application-library').innerHTML=apps.filter(app=>(app.name+' '+(app.executable||'')).toLowerCase().includes(query)).map(app=>`<div class="app-card ${app.protected?'protected':''}" data-app="${h(app.id)}" draggable="${!app.protected}"><span class="app-symbol">${h(app.name.slice(0,1))}</span><div class="app-card-copy"><strong>${h(app.name)}</strong><small>${app.protected?'保留现有工作连接':appFlowRoute(app.id)?.saved?'已有连接设置':app.running_processes.length?'正在运行 · 设置用于下次启动':'添加到画布设置连接'}</small></div><button class="app-add" data-add-app="${h(app.id)}" aria-label="将${h(app.name)}加入画布">${icon(app.protected?'lock':'plus')}</button></div>`).join('')+`<button class="button button-outline full-width" data-flow-add>＋ 添加其他软件</button><div class="flow-tools-heading">已识别的网络工具</div>`+(state.appRoutes?.tools||[]).map(tool=>`<div class="flow-tool-card" data-flow-tool="${h(tool.id)}" draggable="true" role="button" tabindex="0" aria-label="显示${h(tool.name)}；也可拖入画布"><div class="flow-tool-copy"><strong>${h(tool.name)}</strong><small>${h(tool.state_label||'状态未确认')} · ${(tool.proxy_options||[]).length?h(tool.proxy_options.map(item=>String(item.protocol).toUpperCase()+' '+item.port).join(' / ')):h(tool.kind||'协议待确认')}</small><small>${appFlowToolTargets(tool).length?'显示已有入口 · 可拖动定位':'查看网络工具 · 可拖入画布'}</small></div><button class="flow-tool-show" type="button" aria-label="${appFlowToolTargets(tool).length?'显示':'查看'}${h(tool.name)}">${appFlowToolTargets(tool).length?'显示':'查看'}</button></div>`).join('');
  }
  function appFlowAdd(id,position){
    const app=appFlowApps().find(item=>item.id===id);if(!app)return;
    if(app.protected){state.selected={kind:'protected',id};renderInspector();showInspector();return;}
    if(!state.appScene.includes(id))state.appScene.push(id);
    state.selected={kind:'channel',id:'flow:'+id};if(position)state.appLayout['flow:'+id]=position;appFlowPersist();renderGraph();renderInspector();showInspector();requestAnimationFrame(fit);
  }
  function renderAppFlowGraph(){
    $('.canvas-legend').innerHTML='<i class="legend-line"></i>软件启动设置 · 实际连接请在原软件验证';
    $('.workbench').classList.toggle('app-flow-active',state.workspace==='routing');
    $('.main-grid').classList.add('app-connection-mode');$('.routing-workspace').classList.add('app-connection-mode');
    $('#focus-view').textContent=state.focusMode?'全部软件':'聚焦软件';$('.canvas-view-label').innerHTML='<i></i>应用连接设置';$('.canvas-topline-note').textContent='检查 → 诊断 → 预览应用 → 验证';
    let channels=appFlowChannels();if(state.focusMode&&channels.length){const selected=channels.find(item=>item.id===state.selected.id)||channels.find(item=>item.id===state.appFlowSelected)||channels[0];state.appFlowSelected=selected.id;channels=[selected];if(state.selected.kind==='channel'||!state.selected.id)state.selected={kind:'channel',id:selected.id};}
    state.worldNodes=channels.map((c,index)=>({id:c.id,kind:'source',name:c.name,category:'browser',channels:[c],position:state.appLayout[c.id]||{x:45,y:150+index*210}}));
    appFlowTargets().forEach((item,index)=>state.worldNodes.push({id:'target:'+item.id,kind:'target',target:item,position:state.appLayout['target:'+item.id]||{x:460,y:35+index*190}}));
    (state.appToolScene||[]).map(appFlowTool).filter(tool=>tool&&!appFlowToolTargets(tool).length).forEach((tool,index)=>state.worldNodes.push({id:'context:'+tool.id,kind:'context',category:tool.id,name:tool.name,tool,position:state.appLayout['context:'+tool.id]||{x:790,y:90+index*220}}));
    $('#node-layer').innerHTML=state.worldNodes.map(node=>{const style=`left:${node.position.x}px;top:${node.position.y}px`,selected=isSelected(node)?' selected':'';
      if(node.kind==='target'){const item=node.target;return `<article class="graph-node target-node${selected}" data-node="${h(node.id)}" style="${style}"><button class="port-button input-port" data-target-input="${h(item.id)}" aria-label="连接到${h(item.name)}" ${item.unavailable?'disabled':''}></button><div class="node-title" tabindex="0" role="button"><span class="mini-symbol ${item.type==='http'?'proxy':'direct'}">${item.type==='http'?'⇄':'↗'}</span><div class="node-title-copy"><h3>${h(item.name)}</h3><span class="node-kicker">${item.type==='http'?'已识别的 HTTP 入口':item.type==='clear'?'清除新进程代理变量':'继承默认环境与应用设置'}</span></div></div><div class="node-body"><span class="endpoint-label">${h(item.proxy_url|| (item.type==='clear'?'浏览器使用显式参数；其他软件需支持变量':'按软件和系统现有设置运行'))}</span></div><div class="node-footer">${item.unavailable?'当前未发现入口，请重新识别':item.tool?'归属 '+h(item.tool.name):'不修改全局代理或系统路由'}</div></article>`;}
      if(node.kind==='context')return `<article class="graph-node context-node flow-tool-context${selected}" data-node="${h(node.id)}" style="${style}"><div class="node-title" tabindex="0" role="button"><span class="mini-symbol direct">↗</span><div class="node-title-copy"><h3>${h(node.name)}</h3><span class="node-kicker">${h(node.tool.kind||'网络工具')} · 观察卡片</span></div></div><div class="node-body"><p>${h(appFlowToolMeaning(node.tool))}</p></div><div class="node-footer">${appFlowToolIsProxy(node.tool)?'确认 HTTP 入口后即可连接应用':'专用端口不作为 HTTP 代理出口'}</div></article>`;
      const c=node.channels[0],route=appFlowRoute(c.app_id),saved=appFlowSaved(c.app_id),destination=appFlowTargets().find(item=>item.id===c.default_target);return `<article class="graph-node${selected}" data-node="${h(node.id)}" style="${style}"><div class="node-title" tabindex="0" role="button"><span class="app-symbol">${h(c.name.slice(0,1))}</span><div class="node-title-copy"><h3>${h(c.name)}</h3><span class="node-kicker">${saved?'连接设置已保存':'选择连接方式后保存'}</span></div></div><div class="node-body"><div class="node-port-row"><span>软件连接</span><span class="port-route-label">${h(destination?.name||'未选择')}</span><button class="port-button ${state.pending?.channel===c.id?'pending':''}" data-channel-output="${h(c.id)}" aria-label="${h(c.name)}的连接输出"></button></div></div><div class="node-footer"><span>${saved&&route.session?'最近启动 · PID '+h(route.session.pid):saved?'用于下次从此处启动':'连线尚未保存'}</span></div></article>`;
    }).join('');$('#canvas-empty').hidden=channels.length>0||(state.appToolScene||[]).some(id=>appFlowTool(id));applyView();requestEdges();
  }
  function renderAppFlowEdges(){
    const paths=[];appFlowChannels().forEach(c=>{const output=$$('[data-channel-output]').find(node=>node.dataset.channelOutput===c.id),input=$$('[data-target-input]').find(node=>node.dataset.targetInput===c.default_target);if(!output||!input)return;const a=point(output),b=point(input),saved=appFlowSaved(c.app_id);paths.push(`<path class="graph-edge ${saved?'running':''}" d="${curve(a,b)}" marker-end="url(#edge-arrow)"/><text class="edge-label" x="${(a.x+b.x)/2}" y="${(a.y+b.y)/2-9}">${saved?'设置已保存':'待保存'}</text>`);});$('#edge-layer').innerHTML=paths.join('');
  }
  function appFlowConnect(to){
    if(!state.pending){state.selected={kind:'target',id:to};renderGraph();renderInspector();return;}
    const c=channel(state.pending.channel),destination=target(to);if(!c||!destination||destination.unavailable)return;
    state.appDraftTargets[c.app_id]=to;cancelConnection();renderGraph();renderInspector();activity(`${c.name} → ${destination.name}；点击右侧保存连接设置。`,'连接草稿');
  }
  function appFlowSelected(id){return state.selected.kind==='channel'&&channel(state.selected.id)?.app_id===id;}
  function appFlowMessage(id,text,error=false){
    (state.appFlowMessages??={})[id]={text,error};
    if(appFlowSelected(id)){const node=$('#flow-action-message');if(node){node.textContent=text;node.classList.toggle('danger-text',error);}}
  }
  function appFlowCheckReport(report){
    const labels={ok:'已确认',warning:'需要注意',unknown:'尚未确认'};
    return `<div class="flow-inspection-result" role="status"><p class="flow-inspection-summary">${h(report.summary||'检查已返回，请核对各项结果。')}</p>${(Array.isArray(report.checks)?report.checks:[]).slice(0,20).map(check=>`<article class="flow-check flow-check-${['ok','warning','unknown'].includes(check.status)?check.status:'unknown'}"><div><strong>${h(check.label||'检查项')}</strong><span>${labels[check.status]||labels.unknown}</span></div><p>${h(check.detail||'未返回详细信息')}</p></article>`).join('')}</div>`;
  }
  function appFlowWorkflow(id){
    const workflows=state.appFlowWorkflows??={};
    return workflows[id]??={url:'',revision:0,diagnosis:null,verification:null,review:null,applied:false};
  }
  function appFlowRouteStamp(id){
    const route=appFlowRoute(id);
    return JSON.stringify([route?.key,route?.executable,route?.saved,route?.mode,route?.proxy_url,route?.updated_at]);
  }
  function appFlowInvalidate(id){
    const flow=appFlowWorkflow(id);flow.revision++;flow.diagnosis=null;flow.verification=null;flow.review=null;flow.applied=false;
    if(state.appFlowInspections)delete state.appFlowInspections[id];
  }
  function appFlowWorkflowSync(id){
    const flow=appFlowWorkflow(id),choice=JSON.stringify(appFlowChoice(id)),route=appFlowRouteStamp(id);
    if(flow.choice!==undefined&&(flow.choice!==choice||flow.route!==route))appFlowInvalidate(id);
    flow.choice=choice;flow.route=route;return flow;
  }
  function appFlowUrlInput(value){
    const c=channel(state.selected.id);if(!state.appMode||!c)return;
    const flow=appFlowWorkflowSync(c.app_id),url=String(value).slice(0,2048);
    if(flow.url!==url){
      appFlowInvalidate(c.app_id);flow.url=url;
      const stale='<p class="field-note">地址已变化，请重新检测；旧结果不再适用。</p>';
      for(const selector of ['#flow-diagnosis-evidence','#flow-verification-evidence','#flow-review']){const node=$(selector);if(node)node.innerHTML=stale;}
      const inspection=$('#flow-inspection');if(inspection)inspection.innerHTML=appFlowInspection(c.app_id);
    }
  }
  function appFlowContext(id){
    const flow=appFlowWorkflowSync(id);
    return {revision:flow.revision,choice:JSON.stringify(appFlowChoice(id)),route:appFlowRouteStamp(id),url:flow.url.trim(),selection:state.appFlowSelectionEpoch||0};
  }
  function appFlowCurrent(id,context,selection=false){
    const flow=appFlowWorkflowSync(id);
    return flow.revision===context.revision&&JSON.stringify(appFlowChoice(id))===context.choice&&appFlowRouteStamp(id)===context.route&&flow.url.trim()===context.url&&(!selection||(appFlowSelected(id)&&(state.appFlowSelectionEpoch||0)===context.selection));
  }
  function appFlowInspection(id){
    const report=state.appFlowInspections?.[id];return report?appFlowCheckReport(report):'<p class="field-note">读取当前进程和已适配后台的代理线索；不会启动或重启软件。</p>';
  }
  function appFlowReport(report){
    if(!report)return '';
    const results=report.comparison?.results||[],recommendation=report.comparison?.recommendation;
    return `<div class="flow-diagnosis-result" role="status"><p class="flow-inspection-summary">${h(report.summary||'检测完成，请核对证据。')}</p>${results.length?`<ul class="flow-route-comparison">${results.map(item=>`<li><strong>${h(item.name||'检测路径')}</strong><span class="${item.ok?'flow-path-pass':'flow-path-unknown'}">${h(item.label||'尚未确认')}</span></li>`).join('')}</ul>`:''}${recommendation?.reason?`<p class="field-note">${h(recommendation.reason)}</p>`:''}${(report.next_steps||[]).length?`<ol class="flow-next-steps">${report.next_steps.map(step=>`<li>${h(step)}</li>`).join('')}</ol>`:''}${report.comparison?.scope?`<p class="field-note">${h(report.comparison.scope)}</p>`:''}<p class="flow-evidence-time">本次证据：${h(report.captured_at||'时间未返回')} · 检测成功不代表原软件业务成功</p></div>`;
  }
  function appFlowRecommendationTarget(report){
    const choice=report?.recommendation;if(!choice)return null;
    return appFlowTargets().find(item=>!item.unavailable&&(choice.mode==='http_environment'?item.type==='http'&&item.proxy_url===choice.proxy_url:choice.mode==='clear_environment'?item.type==='clear':choice.mode==='inherit'&&item.type==='inherit'));
  }
  function appFlowAdoptRecommendation(){
    if(state.appFlowBusy)return;const c=channel(state.selected.id);if(!c)return;
    const flow=appFlowWorkflowSync(c.app_id),destination=appFlowRecommendationTarget(flow.diagnosis);
    if(!destination)return toast('建议入口已不可用，请重新检测。',true);
    state.appDraftTargets[c.app_id]=destination.id;appFlowInvalidate(c.app_id);appFlowWorkflowSync(c.app_id);
    appFlowMessage(c.app_id,'建议已放入连线草稿。核对后保存，再预览应用；尚未改变软件。');renderGraph();renderInspector();
  }
  function appFlowReview(id){
    const flow=appFlowWorkflowSync(id),entry=flow.review;
    if(!entry)return '';
    if(!appFlowCurrent(id,entry.context,true)||Date.now()>entry.expires){flow.review=null;return '<p class="field-note">应用预览已失效，请重新预览。</p>';}
    const prepared=entry.prepared;
    return `<div class="flow-apply-review"><h4>本次操作预览</h4><p>${h(prepared.summary||'请核对本次操作。')}</p><ol>${(prepared.steps||[]).map(step=>`<li>${h(step)}</li>`).join('')}</ol><p>${h(prepared.notice||'')}</p>${prepared.requires_confirmation?'<p class="flow-review-impact">包含后台变更。请先核对影响范围与正在进行的任务。</p>':''}${prepared.can_launch===true?`<button id="flow-apply" class="button button-primary full-width" ${state.appFlowBusy?'disabled':''}>确认并应用</button>`:''}<button id="flow-cancel-review" class="button button-quiet full-width" ${state.appFlowBusy?'disabled':''}>取消本次预览</button></div>`;
  }
  function renderAppFlowInspector(){
    const host=$('#inspector-content');$('#selection-type').textContent='应用连接';
    const selection=state.selected.kind+':'+state.selected.id;
    if(state.appFlowInspectorSelection!==selection){
      state.appFlowInspectorSelection=selection;state.appFlowSelectionEpoch=(state.appFlowSelectionEpoch||0)+1;
      Object.values(state.appFlowWorkflows||{}).forEach(flow=>{flow.review=null;});
    }
    if(state.selected.kind==='protected'){const app=appFlowApps().find(item=>item.id===state.selected.id);host.innerHTML=`<h3>${h(app?.name||'受保护软件')}</h3><p class="field-note">当前工作连接或网络基础组件受保护，请在软件自身界面操作。</p>`;return;}
    if(state.selected.kind==='context'){const tool=appFlowTool(state.selected.id);host.innerHTML=tool?appFlowToolInspector(tool):'<p>该网络工具已不在当前快照，请重新自动检测。</p>';return;}
    if(state.selected.kind==='target'){const item=target(state.selected.id),tool=item&&appFlowToolForTarget(item);host.innerHTML=item?`<h3>${h(item.name)}</h3><p class="field-note">${h(item.proxy_url||'新进程连接方式')}</p><p class="field-note">点击软件的输出圆点，再点击此节点的输入圆点，最后在软件属性中保存。</p>${tool?appFlowToolInspector(tool):''}`:'<p>入口已变化，请重新识别。</p>';return;}
    const c=channel(state.selected.id),app=c&&appFlowApps().find(item=>item.id===c.app_id),route=app&&appFlowRoute(app.id);if(!app||!route){host.innerHTML='<h3>在图中设置软件连接</h3><p class="field-note">从左侧添加软件，再按右侧步骤检查、诊断、应用并验证。</p>';return;}
    const saved=appFlowSaved(app.id),managed=Boolean(route.capabilities?.managed_backend),message=state.appFlowMessages?.[app.id],flow=appFlowWorkflowSync(app.id),verification=flow.verification;
    const status=managed?'这个软件由独立后台发送部分请求。应用前会检查窗口、后台身份与任务状态，具体操作先预览。':route.running?'目标正在运行。需要变更启动环境时，请先正常退出，再按预览应用。':'保存后可预览本次启动方式。';
    const result=verification?.application_result,resultText=result?.source==='user_report'?(result.status==='resolved'?'你已确认：原软件操作成功':'你已反馈：原软件仍然失败，请根据新证据继续诊断'):'原软件业务结果尚未确认；请回到原软件重试，再记录结果。';
    const progress=result?.source==='user_report'?(result.status==='resolved'?'用户反馈已恢复':'用户反馈仍然失败'):verification?'检查已完成，等待原软件复测':flow.applied?'已执行应用，等待验证':'尚未确认实际生效';
    const recommended=appFlowRecommendationTarget(flow.diagnosis),busy=state.appFlowBusy?'disabled':'';
    host.innerHTML=`<div class="selected-node-heading"><span class="app-symbol">${h(app.name.slice(0,1))}</span><div><h3>${h(app.name)}</h3><p>${saved?'连接设置已保存':'当前连线尚未保存'} · ${progress}</p></div></div>
      <ol class="flow-workflow-nav" aria-label="处理流程"><li>1 检查</li><li>2 诊断</li><li>3 应用</li><li>4 验证</li></ol>
      <label class="field" for="flow-destination"><span>连接到</span><select id="flow-destination" aria-label="连接到">${appFlowTargets().map(item=>`<option value="${h(item.id)}" ${item.id===appFlowTargetId(app.id)?'selected':''} ${item.unavailable?'disabled':''}>${h(item.name)}</option>`).join('')}</select></label><p class="field-note">在画布上连线与这里选择是同一设置。保存不会立即改变软件的连接。</p>
      <section class="flow-workflow-step"><h3><b>1</b> 检查当前软件</h3><p class="field-note">${saved?'按已保存的设置核对当前进程。':'当前连线未保存；检查与诊断以已保存设置为准，无保存时按默认设置。'}</p><button id="flow-inspect" class="button button-outline full-width" ${busy}>检查此软件</button><div id="flow-inspection">${appFlowInspection(app.id)}</div></section>
      <section class="flow-workflow-step"><h3><b>2</b> 诊断并选择下一步</h3><label class="field"><span>遇到问题的公开地址 · 可留空</span><input id="flow-workflow-url" type="url" value="${h(flow.url)}" placeholder="https://…" autocomplete="off" spellcheck="false" maxlength="2048"></label><p class="field-note">留空只检查软件；填写后比较工作台访问该地址的路径。请勿填入账号、令牌或查询参数。</p><button id="flow-diagnose" class="button button-outline full-width" ${busy}>诊断此软件</button><button id="flow-open-catalog" class="button button-quiet full-width">查看此软件的设置与日志</button><div id="flow-diagnosis-evidence">${appFlowReport(flow.diagnosis)}${flow.diagnosis?.recommendation?`<button id="flow-adopt-recommendation" class="button button-outline full-width" ${!recommended||state.appFlowBusy?'disabled':''}>将建议放入连线草稿</button><p class="field-note">${recommended?'只修改草稿，下一步由你保存并预览应用。':'建议入口当前未被识别，请重新自动检测后诊断。'}</p>`:''}</div></section>
      <section class="flow-workflow-step"><h3><b>3</b> 保存并预览应用</h3><div class="flow-application-status">${h(status)}</div>${route.integration?`<div class="flow-integration-note"><strong>${h(route.integration.label||'应用接入方式')}</strong><p>${h(route.integration.notice||'')}</p></div>`:''}<p class="field-note">应用方式：${h(route.method)}<br>${h(route.notice)}</p><button id="flow-save" class="button button-primary full-width" ${!route.can_apply||state.appFlowBusy?'disabled':''}>保存连接设置</button><button id="flow-launch" class="button button-outline full-width" ${!route.can_apply||!saved||state.appFlowBusy?'disabled':''}>预览应用步骤</button><div id="flow-review">${appFlowReview(app.id)}</div>${!route.can_apply?'<p class="field-note">当前接入方式不可用。请核对上方适配说明；路径未确认时选择准确主程序。</p><button class="text-button" data-flow-add>选择主程序</button>':''}</section>
      <section class="flow-workflow-step"><h3><b>4</b> 验证并记录实际结果</h3><p class="field-note">重新核对软件是否采用已保存设置；上方填有地址时再探测这条路径。实际操作结果由你在原软件确认。</p><button id="flow-verify" class="button button-outline full-width" ${!saved||state.appFlowBusy?'disabled':''}>验证已保存设置</button><div id="flow-verification-evidence">${verification?appFlowCheckReport(verification.inspection||{summary:'未返回软件检查',checks:[]}):''}${appFlowReport(verification)}<p class="flow-business-result ${result?.status==='failed'?'danger-text':''}">${h(resultText)}</p>${verification?`<div class="flow-feedback-actions"><button id="flow-feedback-resolved" class="button button-outline" ${busy}>原软件已正常</button><button id="flow-feedback-failed" class="button button-outline" ${busy}>仍然失败</button></div>`:''}</div></section>
      <button id="flow-shortcut" class="button button-outline full-width" ${!route.can_apply||!saved||state.appFlowBusy?'disabled':''}>创建桌面快捷方式</button><p class="flow-shortcut-note">以后双击使用最新保存的设置，无需输入 Launch。连接修改后先保存；快捷启动仍会检查适用的操作条件。</p><p id="flow-action-message" class="field-note ${message?.error?'danger-text':''}" role="status">${h(message?.text||'')}</p><p class="field-note">${h(route.executable||'')}</p>${state.appRoutes.error?`<div class="notice danger">${h(state.appRoutes.error)}</div>`:''}`;
  }
  async function appFlowAction(action){
    if(state.appFlowBusy)return;const c=channel(state.selected.id);if(!c)return;const choice=appFlowChoice(c.app_id);if(!choice)return;
    if(['launch','apply','shortcut','verify','feedback-resolved','feedback-failed'].includes(action)&&!appFlowSaved(c.app_id))return toast('连线已变化，请先保存连接设置。',true);
    const sourceId=c.app_id,context=appFlowContext(sourceId),flow=appFlowWorkflow(sourceId);state.appFlowBusy=true;renderInspector();
    // Rendering may be the first observation of this selected node.
    context.selection=state.appFlowSelectionEpoch||0;
    try{
      if(action==='inspect'){
        if(state.appFlowInspections)delete state.appFlowInspections[sourceId];
        flow.review=null;flow.diagnosis=null;flow.verification=null;renderInspector();
        const report=await api('/api/app-routes/inspect','POST',{app_id:sourceId});
        if(!appFlowCurrent(sourceId,context))return appFlowMessage(sourceId,'设置已变化，本次检查结果未采用，请重新检查。');
        (state.appFlowInspections??={})[sourceId]=report;appFlowMessage(sourceId,'检查完成。继续诊断可结合目标地址比较路径。');return;
      }
      if(['diagnose','verify'].includes(action)){
        const slot=action==='diagnose'?'diagnosis':'verification';flow[slot]=null;flow.review=null;if(action==='diagnose')flow.verification=null;renderInspector();
        appFlowMessage(sourceId,action==='diagnose'?'正在刷新本机信息并诊断…':'正在核对已保存设置…');
        const report=await api('/api/app-routes/'+action,'POST',{app_id:sourceId,...(context.url?{url:context.url}:{})});
        if(!appFlowCurrent(sourceId,context))return appFlowMessage(sourceId,'设置或地址已变化，本次结果未采用，请重新检测。');
        if(report.app_id!==sourceId||report.stage!==action||!report.check_id)throw new Error('返回的检查记录与此软件不一致，请重新检测。');
        flow[slot]=report;(state.appFlowInspections??={})[sourceId]=report.inspection;
        appFlowMessage(sourceId,action==='verify'?'已重新核对设置。请在原软件重试，再记录实际结果。':'诊断完成。先阅读证据和下一步，建议不会自动应用。');return;
      }
      if(action.startsWith('feedback-')){
        const report=flow.verification;if(!report)throw new Error('请先验证已保存设置，再记录原软件结果。');
        const outcome=action==='feedback-resolved'?'resolved':'failed',result=await api('/api/app-routes/feedback','POST',{app_id:sourceId,check_id:report.check_id,outcome});
        if(!appFlowCurrent(sourceId,context)||flow.verification?.check_id!==report.check_id)return;
        if(result.check_id!==report.check_id||result.application_result?.source!=='user_report'||result.application_result?.status!==outcome)throw new Error('服务未返回对应的实际操作记录，请重新验证。');
        flow.verification={...report,application_result:result.application_result};appFlowMessage(sourceId,result.message||'已记录原软件的实际结果。');return;
      }
      if(action==='shortcut'){
        const result=await api('/api/app-routes/shortcut','POST',{app_id:sourceId});
        appFlowMessage(sourceId,result.notice||'桌面快捷方式已创建。以后双击即可使用已保存的连接设置。');activity('已创建应用代理快捷方式，尚未启动目标软件。','应用连接');return;
      }
      if(action==='launch'){
        flow.review=null;appFlowMessage(sourceId,'正在检查并准备本次应用步骤…');
        const prepared=await api('/api/app-routes/prepare-launch','POST',{app_id:sourceId});
        if(!appFlowCurrent(sourceId,context,true)||!appFlowSaved(sourceId))throw new Error('所选软件或连接方式已变化，请重新预览。');
        if(prepared.can_launch===true&&!prepared.ticket)throw new Error('服务未返回有效的应用预览，请重新检查。');
        flow.review={prepared,context,expires:Date.now()+180000};
        appFlowMessage(sourceId,prepared.can_launch?'预览已准备。核对步骤后点击“确认并应用”；目前尚未启动或重启软件。':prepared.summary||'当前不能应用，请按预览提示处理。',prepared.can_launch!==true);return;
      }
      if(action!=='save'&&action!=='apply')return;
      let payload=choice,endpoint=action;
      if(action==='apply'){
        const review=flow.review;flow.review=null;
        if(!review||review.prepared.can_launch!==true||!review.prepared.ticket||Date.now()>review.expires||!appFlowCurrent(sourceId,review.context,true))throw new Error('本次预览已失效，请重新预览应用步骤。');
        payload={app_id:sourceId,ticket:review.prepared.ticket};endpoint='launch';appFlowMessage(sourceId,'正在应用已确认的连接设置，请稍候…');
      }
      // Even a failed response may follow a partial backend change.
      appFlowInvalidate(sourceId);renderInspector();
      const result=await api('/api/app-routes/'+endpoint,'POST',payload);
      if(!result||!Array.isArray(result.routes))throw new Error('服务未返回完整连接状态，请刷新后核对结果。');
      state.appRoutes=result;state.appFlowSignature=JSON.stringify(result);
      const current=appFlowChoice(sourceId);if(current?.mode===choice.mode&&current.proxy_url===choice.proxy_url)delete state.appDraftTargets[sourceId];
      appFlowInvalidate(sourceId);const updated=appFlowWorkflowSync(sourceId);updated.applied=action==='apply';
      appFlowMessage(sourceId,action==='save'?'连接设置已保存。下一步预览应用；保存本身没有改变软件。':result.launch?.notice||'应用操作已返回。继续第 4 步验证，并在原软件重试。');
      renderGraph();activity(action==='save'?'应用连接设置已保存，尚未应用。':'已执行确认的应用连接操作，请继续验证。','应用连接');
    }catch(error){appFlowMessage(sourceId,error.message,true);if(appFlowSelected(sourceId))toast(error.message,true);}
    finally{state.appFlowBusy=false;renderInspector();}
  }
  function appFlowCancelReview(){
    if(state.appFlowBusy)return;const c=channel(state.selected.id);if(!c)return;
    appFlowWorkflow(c.app_id).review=null;appFlowMessage(c.app_id,'已取消本次预览，没有应用或重启软件。');renderInspector();
  }
  function appFlowOpenCatalog(){
    const c=channel(state.selected.id),app=c&&appFlowApps().find(item=>item.id===c.app_id);if(!app)return;
    if(!state.catalog?.apps?.some(item=>item.id===app.id))state.catalog=state.appRoutes.catalog;
    state.catalogSelected=app.id;state.profileResult=null;appFlowWorkflow(app.id).review=null;
    $('#catalog-search').value='';$('#catalog-running-only').checked=false;
    switchWorkspace('catalog');$('#catalog-detail').scrollTop=0;
  }
  function appFlowInspectorClick(event){
    if(!state.appMode)return;
    if(event.target.closest('[data-flow-add]'))showCatalogAdd();
    const actions={'flow-save':'save','flow-launch':'launch','flow-apply':'apply','flow-inspect':'inspect','flow-shortcut':'shortcut','flow-diagnose':'diagnose','flow-verify':'verify','flow-feedback-resolved':'feedback-resolved','flow-feedback-failed':'feedback-failed'};
    for(const [id,action] of Object.entries(actions))if(event.target.closest('#'+id)){appFlowAction(action);return;}
    if(event.target.closest('#flow-adopt-recommendation'))appFlowAdoptRecommendation();
    if(event.target.closest('#flow-cancel-review'))appFlowCancelReview();
    if(event.target.closest('#flow-open-catalog'))appFlowOpenCatalog();
    const toolCheck=event.target.closest('[data-flow-check-tool]');if(toolCheck)appFlowToolCheck(toolCheck.dataset.flowCheckTool);
  }
  function renderLibrary() {
    if(state.appMode)return renderAppFlowLibrary();
    $('#library-toggle-count').textContent=String(recipes.length);
    const query = $('#app-search').value.toLowerCase(); $('#app-count').textContent = state.snapshot ? `${(state.snapshot.apps || []).length} 项本机记录` : '方案参考';
    $('#application-library').innerHTML = recipes.filter(r=>`${r.name}${r.note}`.toLowerCase().includes(query)).map(r=>{const app=observedApp(r), running=Array.isArray(app?.running_processes) ? app.running_processes.length : 0;const status=app ? running ? `已观察 ${running} 个进程 · 路线待验证` : '检测到应用记录 · 未确认运行' : r.note;return `<div class="app-card ${r.protected?'protected':''}" data-app="${h(r.id)}" draggable="${!r.protected && !['dns','uu'].includes(r.id)}"><span class="app-symbol ${h(r.category)}">${h(r.symbol)}</span><div class="app-card-copy"><strong>${h(r.name)}</strong><small class="${app?'observed':''}">${h(status)}</small></div>${r.protected?`${icon('lock')}`:`<button class="app-add" data-add-app="${h(r.id)}" aria-label="${['dns','uu'].includes(r.id)?'查看只读上下文':`将${h(r.name)}加入方案`}">${icon(['dns','uu'].includes(r.id)?'search':'plus')}</button>`}</div>`;}).join('');
  }
  function relayChannelStatus(c) {return FlowDeskRouting.status(c,state.runtime,state.runtimeSignature===routeSignature(),state.connected);}
  function relayViewSignature() {return JSON.stringify([state.connected,state.runtime.running,state.runtimeSignature,state.dirty]);}
  function relayTargetOptions(selected) {return state.plan.targets.map(t=>`<option value="${h(t.id)}" ${t.id===selected?'selected':''}>${h(FlowDeskRouting.targetLabel(t))}</option>`).join('');}
  function relaySourceRows(node) {
    return node.channels.map(c=>{
      const rules=c.rules.map(rule=>{
        const groups=FlowDeskRouting.domains(rule),shown=groups.slice(0,3);
        return `<div class="node-port-row relay-route-row"><button class="route-domain-button" data-edit-rule="${h(rule.id)}" data-rule-channel="${h(c.id)}" title="${h(FlowDeskRouting.explanation(rule,target(rule.target)))}"><small>这些网站</small><strong>${h(shown.join('、')||'点击填写网站')}</strong>${groups.length>3?`<small>还有 ${groups.length-3} 组，点击查看</small>`:''}<small class="route-edit-hint">点击查看或修改</small></button><span class="route-destination">→ ${h(FlowDeskRouting.targetLabel(target(rule.target)))}</span><button class="port-button ${state.pending?.rule===rule.id?'pending':''}" data-channel-output="${h(c.id)}" data-rule-output="${h(rule.id)}" aria-label="${h(FlowDeskRouting.ruleTitle(rule))}，点击后选择连接方式"></button></div>`;
      }).join('');
      const covered=c.rules.some(rule=>rule.domains.includes('*'));
      return `${node.channels.length>1?`<div class="relay-channel-caption">${h(c.name)} · ${h(relayChannelStatus(c).label)}</div>`:''}${rules}<div class="node-port-row relay-route-row relay-fallback-row"><div class="route-fallback-copy"><strong>${covered?'其他网站（已被上方覆盖）':c.rules.length?'其他网站':'所有网站'}</strong><small>${covered?'上方已有“所有网站”规则':c.rules.length?'没有匹配上面的网站时':'没有设置网站例外'}</small></div><span class="route-destination">→ ${h(FlowDeskRouting.targetLabel(target(c.default_target)))}</span><button class="port-button ${state.pending?.channel===c.id&&!state.pending.rule?'pending':''}" data-channel-output="${h(c.id)}" aria-label="${h(c.name)}，其他网站使用的连接方式"></button></div>`;
    }).join('');
  }
  function relayRuleEditor(c) {
    return `<section class="inspector-section"><h3>哪些网站要单独设置？</h3><p class="field-note">从上往下检查，符合一条就使用那条设置；都不符合时，使用“其他网站”的连接方式。</p><div id="rules-list">${c.rules.map((rule,index)=>`<article class="rule-card readable-rule" data-rule-card="${h(rule.id)}"><div class="rule-header"><span>先检查 ${index+1}</span><button class="icon-button" data-remove-rule="${h(rule.id)}" aria-label="删除 ${h(FlowDeskRouting.ruleTitle(rule))}">${icon('close')}</button></div><h4>${h(FlowDeskRouting.ruleTitle(rule))}</h4><p class="rule-explanation">${h(FlowDeskRouting.explanation(rule,target(rule.target)))}</p><label class="field"><span>网站或服务器地址 · 每行一个</span><textarea data-rule-domains="${h(rule.id)}" spellcheck="false" placeholder="example.com\n*.example.com">${h(rule.domains.join('\n'))}</textarea></label><label class="field"><span>这些网站走哪里？</span><select data-rule-target="${h(rule.id)}">${relayTargetOptions(rule.target)}</select></label></article>`).join('')}</div><button id="add-rule-button" class="add-rule-button">＋ 添加要单独设置的网站</button><details class="rule-format-help"><summary>网站地址怎么填？</summary><p><code>example.com</code>：只匹配这个网站本身。<br><code>*.example.com</code>：匹配它的子域名，不包括 example.com 本身。<br>两行同时填写，就包含网站本身和所有子域名。<br><code>*</code>：匹配所有网站，排在它后面的设置不会再命中。<br>填写域名或 IP，不需要 https:// 或网址路径。</p></details><p class="field-note">只会处理经过分流入口的请求。列出部分网站，不代表某个软件的全部下载都已覆盖。</p></section>`;
  }
  function relayStatusPanel(c) {
    const status=relayChannelStatus(c),url=status.entry&&(status.entry.proxy_url||`http://127.0.0.1:${status.entry.actual_port}`);
    return `<section class="relay-status-panel" aria-label="分流生效情况"><div><span>① 方案</span><strong>${!state.connected?'本机草稿':state.dirty?'有未保存的改动':'规则已保存'}</strong></div><div class="${status.loaded?'loaded':''}"><span>② 分流入口</span><strong>${h(status.label)}</strong></div><div><span>③ 软件实际使用</span><strong>尚未验证</strong></div><p>${h(status.detail)}</p>${url?`<p>这个分流入口：<code>${h(url)}</code></p><button class="button button-outline full-width" data-copy="${h(url)}">复制这个分流入口</button><p>在“应用连接”里，将目标软件连到“本地分流 · ${h(c.name)}”，保存后启动，再到原软件中重试。</p><button class="text-button" data-open-app-connections>去应用连接设置软件</button>`:'<p>下一步：点击上方“预览影响”，检查后启动本地入口，再让目标软件使用它。</p>'}</section>`;
  }
  function selectRelayRule(channelId,ruleId) {
    state.selected={kind:'channel',id:channelId};renderGraph();renderInspector();showInspector();
    const card=$$('[data-rule-card]').find(item=>item.dataset.ruleCard===ruleId);
    card?.scrollIntoView({block:'nearest',behavior:'smooth'});card?.querySelector('textarea')?.focus({preventScroll:true});
  }
  function showInspector() {setCompactPanel('inspector',true);}
  function focusedNodes(nodes) {
    if(!state.focusMode)return nodes;
    const selected=state.selected;let focus=selected.kind==='channel'?nodes.find(n=>n.channels?.some(c=>c.id===selected.id)):selected.kind==='protected'?nodes.find(n=>n.kind==='protected'):selected.kind==='context'?nodes.find(n=>n.id===`context:${selected.id}`):null;
    if(selected.kind==='target')focus=nodes.find(n=>n.kind==='source'&&n.channels.some(c=>c.default_target===selected.id||c.rules.some(r=>r.target===selected.id)))||nodes.find(n=>n.kind==='source');
    if(!focus)focus=nodes.find(n=>n.kind==='source')||nodes[0];
    const destinations=new Set();(focus.channels||[]).forEach(c=>{destinations.add(c.default_target);c.rules.forEach(r=>destinations.add(r.target));});if(selected.kind==='target')destinations.add(selected.id);if(state.pending)state.plan.targets.forEach(t=>destinations.add(t.id));
    const chosen=nodes.filter(n=>n.id===focus.id||n.kind==='target'&&destinations.has(n.target.id));let index=0;const saved=state.plan.layout?.focus_nodes||{};
    chosen.forEach(n=>{n.position=saved[n.id]|| (n.kind==='target'?{x:475,y:75+(index++)*205}:{x:50,y:150});});return chosen;
  }
  function setNodePosition(id,position) {if(state.appMode){state.appLayout[id]=position;return;}const key=state.focusMode?'focus_nodes':'nodes';state.plan.layout[key]??={};state.plan.layout[key][id]=position;}
  function renderUU() {
    const layer=state.snapshot?.layers?.accelerators||{},uu=(layer.apps||[]).find(a=>a.id==='uu');
    $('#inspector-content').innerHTML=`<div class="selected-node-heading"><span class="app-symbol uu">U</span><div><h3>UU 加速器</h3><p>独立加速层 · 只读共存观察</p></div></div><div class="capability-notice warning">${icon('info')}<div><strong>不作为通用代理出口</strong>UU 的私有监听与驱动重定向不等于 HTTP/SOCKS。不会将它自动接到现有代理入口，也不会关闭它。</div></div><dl class="support-facts"><dt>本机运行</dt><dd>${uu?uu.running?'已观察到运行':'未观察到运行':'尚未检测'}</dd><dt>相关监听</dt><dd>${h(layer.listener_count??'未知')}</dd><dt>禁用代理设置</dt><dd>需在 UU 界面手动核对</dd><dt>hosts 冲突设置</dt><dd>需在 UU 界面手动核对</dd><dt>游戏会话验证</dt><dd>${layer.game_session_verified===true?'有明确验证记录':'未验证'}</dd></dl><p class="field-note">系统代理、hosts 变化及加速层分别展示。设置发生变化不说明一定由 UU 写入；请核对下方变化记录，保留当前工作连接。</p>`;
  }
  function visualNodes() {
    const nodes = [{id:'protected:codex',kind:'protected',category:'codex',name:'Codex',channels:[],position:{x:65,y:70}}];
    const groups = new Map(); state.plan.channels.filter(c=>category(c.app_id)!=='codex'&&category(c.app_id)!=='uu').forEach(c=>{const group=category(c.app_id);const id=['steam','wows','rustdesk'].includes(group)?`app:${group}`:`channel:${c.id}`;if(!groups.has(id))groups.set(id,{id,kind:'source',category:group,name:group==='steam'?'Steam':group==='wows'?'World of Warships':group==='rustdesk'?'RustDesk':c.name,channels:[]});groups.get(id).channels.push(c);});
    let y=225; groups.forEach(node=>{node.position={x:65,y};y+=170+node.channels.reduce((sum,c)=>sum+70+c.rules.length*95,0);nodes.push(node);});
    state.plan.targets.forEach((item,index)=>nodes.push({id:`target:${item.id}`,kind:'target',target:item,position:{x:665,y:item.type==='http'||item.type==='socks5'?90:item.type==='direct'?335:575+index*5}}));
    nodes.push({id:'context:dns',kind:'context',category:'dns',name:'hosts / DNS',position:{x:370,y:Math.max(670,y-100)}});if((state.snapshot?.apps||[]).some(a=>a.id==='uu')||state.snapshot?.layers?.accelerators)nodes.push({id:'context:uu',kind:'context',category:'uu',name:'UU 加速器',position:{x:665,y:790}});
    const layout=state.plan.layout?.nodes || state.plan.layout || {}; nodes.forEach(node=>{const saved=layout[node.id];if(saved && Number.isFinite(+saved.x)&&Number.isFinite(+saved.y))node.position={x:+saved.x,y:+saved.y};}); return focusedNodes(nodes);
  }
  function isSelected(node) { return state.selected.kind==='target'?node.id===`target:${state.selected.id}`:state.selected.kind==='context'?node.kind==='context'&&node.category===state.selected.id:state.selected.kind==='protected'?node.kind==='protected':node.channels?.some(c=>c.id===state.selected.id); }
  function renderGraph() {
    if(state.appMode)return renderAppFlowGraph();
    state.relayGraphSignature=relayViewSignature();
    $('#focus-view').textContent=state.focusMode?'全部节点':'聚焦通道';$('.canvas-view-label').innerHTML=`<i></i>${state.focusMode?'当前通道':'方案总览'}`;
    $('.canvas-topline-note').textContent='先看网站，再看连接方式；软件是否使用需单独确认';
    $('.canvas-legend').innerHTML='<i class="legend-line relay-draft"></i>虚线：方案未应用 <i class="legend-line relay-loaded"></i>实线：入口已加载规则';
    state.worldNodes=visualNodes();
    $('#node-layer').innerHTML=state.worldNodes.map(node=>{
      const selected=isSelected(node)?' selected':'';const style=`left:${node.position.x}px;top:${node.position.y}px`;
      if(node.kind==='protected')return `<article class="graph-node protected-node${selected}" data-node="${node.id}" style="${style}"><div class="node-title" tabindex="0" role="button" aria-label="查看 Codex 保护说明"><span class="app-symbol codex">⌘</span><div class="node-title-copy"><h3>Codex</h3><span class="node-kicker">当前工作连接 · 保留</span></div><span class="node-status protected-status">${icon('lock')}</span></div><div class="node-body">既有代理与进程环境保持原样。<br><span class="node-note">本方案不重启、不接管它。</span></div><div class="node-footer"><span>受保护上下文</span><span>本机路径仍需证据</span></div></article>`;
      if(node.kind==='target'){const item=node.target,proxy=['http','socks5'].includes(item.type);return `<article class="graph-node target-node relay-target ${proxy?'proxy-target':item.type==='block'?'block-target':''}${selected}" data-node="${h(node.id)}" style="${style}"><button class="port-button input-port" data-target-input="${h(item.id)}" aria-label="连接到${h(FlowDeskRouting.targetLabel(item))}"></button><div class="node-title" tabindex="0" role="button" aria-label="编辑${h(FlowDeskRouting.targetLabel(item))}"><span class="mini-symbol ${proxy?'proxy':item.type}">${proxy?'⇄':item.type==='block'?'⊘':'↗'}</span><div class="node-title-copy"><h3>${proxy?'走代理':item.type==='block'?'不允许访问':'走普通网络'}</h3><span class="node-kicker">${h(proxy?item.name||'通过已有代理访问网站':item.type==='block'?'仅阻止经过分流入口的请求':item.interface_index?'使用指定网卡':'使用电脑当前的网络连接')}</span></div></div><div class="node-body"><span class="endpoint-label">${h(proxy?endpointText(item):item.type==='direct'?item.interface_index?'指定网卡 '+item.interface_index:'跟随电脑的网络设置':'拒绝访问')}</span><span class="node-note">${proxy?'连接到此代理，再由它访问目标网站。':item.type==='direct'?'电脑启用了 VPN 或加速器时，也可能经过它们。':'只影响经过本工具分流入口的请求。'}</span></div><div class="node-footer"><span>连接方式 · 由分流入口调用</span></div></article>`;}
      if(node.kind==='context'&&node.category==='uu')return `<article class="graph-node${selected}" data-node="${node.id}" style="${style}"><div class="node-title" tabindex="0" role="button" aria-label="查看UU加速器独立加速层"><span class="app-symbol uu">U</span><div class="node-title-copy"><h3>UU 加速器</h3><span class="node-kicker">独立加速层 · 只读上下文</span></div></div><div class="node-body">不作为 HTTP / SOCKS 出口。<br><span class="node-note">加速与系统代理、hosts 影响需分开核对。</span></div></article>`;
      if(node.kind==='context')return `<article class="graph-node${selected}" data-node="${node.id}" style="${style}"><div class="node-title" tabindex="0" role="button" aria-label="查看 hosts 与 DNS"><span class="app-symbol dns">≡</span><div class="node-title-copy"><h3>hosts / DNS</h3><span class="node-kicker">系统解析 ≠ 代理侧解析</span></div></div><div class="node-body">比较解析结果与实际拨号地址。<br><span class="node-note">映射只作用于本方案中继，不改系统 hosts。</span></div></article>`;
      const recipe=recipes.find(r=>r.id===node.category)||recipes[4],c=node.channels.find(item=>item.id===state.selected.id)||node.channels[0],status=relayChannelStatus(c);
      return `<article class="graph-node relay-source${selected}" data-node="${h(node.id)}" style="${style}"><div class="node-title" tabindex="0" role="button" aria-label="编辑${h(node.name)}；Alt加方向键移动"><span class="app-symbol ${h(node.category)}">${h(recipe.symbol)}</span><div class="node-title-copy"><h3>${h(node.name)}</h3><span class="node-kicker">先检查下面的网站例外，再处理其他网站</span></div></div><div class="relay-node-banner ${status.loaded?'loaded':''}">${h(status.label)}</div><div class="node-body">${relaySourceRows(node)}</div><div class="relay-node-stages"><span>① 规则<strong>${!state.connected?'本机草稿':state.dirty?'有未保存改动':'已保存'}</strong></span><span>② 入口<strong>${status.loaded?'运行中':status.live?'仍用上次规则':state.connected?'未启动':'未同步'}</strong></span><span>③ 软件接入<strong>待验证</strong></span></div>${node.channels.length>1?`<div class="node-footer">状态对应：${h(c.name)}</div>`:''}</article>`;
    }).join('');
    $('#canvas-empty').hidden=state.plan.channels.length>0; applyView(); requestEdges();
  }
  function applyView() { $('#graph-world').style.transform=`translate(${state.view.x}px,${state.view.y}px) scale(${state.view.zoom})`;$('#zoom-value').textContent=`${Math.round(state.view.zoom*100)}%`; }
  function point(element) { const rect=element.getBoundingClientRect(),world=$('#graph-world').getBoundingClientRect();return{x:(rect.left+rect.width/2-world.left)/state.view.zoom,y:(rect.top+rect.height/2-world.top)/state.view.zoom}; }
  function curve(a,b) {const bend=Math.max(90,Math.abs(b.x-a.x)*.48);return`M${a.x},${a.y} C${a.x+bend},${a.y} ${b.x-bend},${b.y} ${b.x},${b.y}`;}
  function requestEdges() {cancelAnimationFrame(edgeFrame);edgeFrame=requestAnimationFrame(renderEdges);}
  function renderEdges() {
    if(state.appMode)return renderAppFlowEdges();
    const paths=[];state.plan.channels.forEach(c=>{const outputs=[...c.rules.map(r=>({rule:r,to:r.target})),{rule:null,to:c.default_target}];outputs.forEach(item=>{const output=$$('[data-channel-output]').find(e=>e.dataset.channelOutput===c.id && (e.dataset.ruleOutput||null)===(item.rule?.id||null)),input=$$('[data-target-input]').find(e=>e.dataset.targetInput===item.to);if(!output||!input)return;const a=point(output),b=point(input),running=relayChannelStatus(c).loaded;paths.push(`<path class="graph-edge ${running?'running':''} ${state.selected.id===c.id?'selected':''}" d="${curve(a,b)}" data-edge-channel="${h(c.id)}" data-edge-rule="${h(item.rule?.id||'')}" marker-end="url(#${running?'edge-arrow':'edge-arrow-draft'})"/><text class="edge-label" x="${(a.x+b.x)/2}" y="${(a.y+b.y)/2-7}">${h(FlowDeskRouting.edgeLabel(item.rule))}</text>`);});});$('#edge-layer').innerHTML=paths.join('');
  }
  function fit() {state.viewAutoFit=true;const viewport=$('#graph-viewport'),nodes=$$('.graph-node');if(!nodes.length)return;const maxX=Math.max(...nodes.map(n=>parseFloat(n.style.left)+n.offsetWidth)),maxY=Math.max(...nodes.map(n=>parseFloat(n.style.top)+n.offsetHeight));const minX=Math.min(...nodes.map(n=>parseFloat(n.style.left))),minY=Math.min(...nodes.map(n=>parseFloat(n.style.top)));const zoom=Math.min(1.05,Math.max(.25,Math.min((viewport.clientWidth-75)/(maxX-minX),(viewport.clientHeight-100)/(maxY-minY))));state.view={zoom,x:(viewport.clientWidth-(maxX-minX)*zoom)/2-minX*zoom,y:55-minY*zoom};applyView();requestEdges();}
  function overview() {state.focusMode=false;renderGraph();requestAnimationFrame(fit);}
  function zoom(factor,x,y) {state.viewAutoFit=false;const viewport=$('#graph-viewport');x??=viewport.clientWidth/2;y??=viewport.clientHeight/2;const next=Math.max(.3,Math.min(1.65,state.view.zoom*factor)),ratio=next/state.view.zoom;state.view.x=x-(x-state.view.x)*ratio;state.view.y=y-(y-state.view.y)*ratio;state.view.zoom=next;applyView();requestEdges();}
  function selectNode(node) {if(state.appMode&&node.kind==='source')state.appFlowSelected=node.channels[0].id;state.selected=node.kind==='target'?{kind:'target',id:node.target.id}:node.kind==='protected'?{kind:'protected',id:'codex'}:node.kind==='context'?{kind:'context',id:node.category||'dns'}:{kind:'channel',id:node.channels[0].id};renderGraph();renderInspector();showInspector();}
  function connect(to) {if(state.appMode)return appFlowConnect(to);if(!state.pending){state.selected={kind:'target',id:to};renderGraph();renderInspector();return;}checkpoint();const c=channel(state.pending.channel);if(!c)return;const rule=state.pending.rule?c.rules.find(r=>r.id===state.pending.rule):null;if(rule)rule.target=to;else c.default_target=to;const name=c.name;cancelConnection();changed(`设计连线：${name} → ${targetName(to)}；尚未改变运行中的应用。`);}
  function cancelConnection() {state.pending=null;$('#connection-hint').hidden=true;$('#pending-edge').setAttribute('d','');$$('.port-button.pending').forEach(e=>e.classList.remove('pending'));}

  const targetOptions = selected => state.plan.targets.map(t=>`<option value="${h(t.id)}" ${t.id===selected?'selected':''}>${h(targetName(t.id))}</option>`).join('');
  function renderInspector() {
    if(state.appMode)return renderAppFlowInspector();
    renderInspectorBase();
    const host=$('#inspector-content'),c=state.selected.kind==='channel'?channel(state.selected.id):null;
    if(c){
      const label=document.createElement('label');label.className='field';label.innerHTML=`<span>本地入口端口 · 0 为自动分配</span><input data-channel-field="listen_port" type="number" min="0" max="65535" value="${Number(c.listen_port||0)}"><span class="field-note">固定端口便于应用重启后继续使用；被占用会明确报错，不隐式换端口。</span>`;
      const advanced=document.createElement('details');advanced.className='relay-advanced';advanced.innerHTML='<summary>高级：固定本地入口端口</summary>';advanced.append(label);host.append(advanced);
      const running=relayChannelStatus(c).entry,section=document.createElement('details');section.className='inspector-section relay-advanced';
      section.innerHTML=`<summary>检查这个分流入口能否联网</summary><p class="field-note">${running?'检测使用正在运行的入口及其规则。结果只证明工作台的检测请求，不能证明目标软件已经接入。':'先预览并启动这个分流入口，才能通过它检测。'}</p><label class="field"><span>要检测的网址</span><input id="probe-target" placeholder="https://example.com" autocomplete="off"></label><button id="probe-button" class="button button-outline full-width" ${running?'':'disabled'}>通过分流入口检测</button>`;
      host.append(section);
    }
    const probe=$('#probe-target');if(probe&&!$('#probe-mode')){const mode=document.createElement('label');mode.className='field';mode.innerHTML='<span>探测层</span><select id="probe-mode"><option value="http">HTTP 响应 / TLS</option><option value="websocket">WebSocket 升级握手</option></select>';probe.closest('.probe-row, label').before(mode);}
  }
  function renderInspectorBase() {
    const selection=state.selected,node=$('#inspector-content');$('#selection-type').textContent={channel:'应用通道',target:'出口',protected:'受保护',context:'解析与映射'}[selection.kind]||'通道';
    if(selection.kind==='protected'){node.innerHTML=`<div class="selected-node-heading"><span class="app-symbol codex">⌘</span><div><h3>Codex 既有连接</h3><p>仅显示保护上下文</p></div></div><div class="capability-notice">${icon('lock')}<div><strong>保留，不接管</strong>不会重启 Codex，不修改它的代理环境、认证或配置。本工具检测到的监听入口也不自动等于 Codex 正在使用它。</div></div><section class="inspector-section"><h3>需要确认的证据</h3><p class="field-note">配置已保存、进程已继承、实际代理连接、WebSocket 握手和持续流式响应应分别检查。历史 HTTP 101 不能替代当前会话证据。</p></section>`;return;}
    if(selection.kind==='context'){if(selection.id==='uu')renderUU();else renderDNS();return;}
    if(selection.kind==='target'){
      const item=target(selection.id);if(!item){state.selected={kind:'context',id:'dns'};renderInspector();return;}
      const proxy=['http','socks5'].includes(item.type);const interfaces=state.snapshot?.interfaces||[];
      node.innerHTML=`<div class="selected-node-heading"><span class="mini-symbol ${proxy?'proxy':item.type}">${proxy?'⇄':item.type==='block'?'⊘':'↗'}</span><div><h3>${h(targetName(item.id))}</h3><p>方案出口 · 预览后用于中继</p></div></div><label class="field"><span>节点名称</span><input data-target-field="name" value="${h(item.name||targetName(item.id))}"></label><label class="field"><span>出口类型</span><select data-target-field="type">${[['direct','直连（跟随系统路由）'],['http','HTTP CONNECT 上游'],['socks5','SOCKS5 上游'],['block','阻断']].map(([v,n])=>`<option value="${v}" ${item.type===v?'selected':''}>${n}</option>`).join('')}</select></label>${proxy?`<div class="field-row"><label class="field"><span>代理入口地址</span><input data-target-field="host" value="${h(item.host||'')}" placeholder="127.0.0.1" autocomplete="off"></label><label class="field"><span>端口</span><input data-target-field="port" type="number" min="1" max="65535" value="${Number(item.port)>0?Number(item.port):''}" placeholder="待检测"></label></div><p class="field-note">没有按端口猜协议。选择协议前，请核对已有代理的实际入站与测试证据。</p>`:item.type==='direct'?`<label class="field"><span>出口网卡（可选）</span><select data-target-field="interface_index"><option value="">跟随系统路由，未承诺绕过 TUN</option>${interfaces.map(i=>{const index=i.interface_index??i.index??i.InterfaceIndex;return index?`<option value="${h(index)}" ${Number(item.interface_index)===Number(index)?'selected':''}>${h(i.name||i.alias||i.InterfaceAlias||`网卡 ${index}`)} · ${h(index)}${i.virtual_hint?' · 虚拟线索':''}</option>`:'';}).join('')}</select></label><div class="capability-notice warning">${icon('info')}<div><strong>DIRECT 与旁路 TUN 分开验证</strong>直连套接字仍可能经过系统默认 TUN 路由。指定网卡也需实际路由、回包和应用协议证据。</div></div>`:`<p class="field-note">只阻断经过本地中继入口的请求，不创建系统防火墙规则。</p>`}<section class="inspector-section"><h3>有界连通探测</h3><div class="probe-row"><input id="probe-target" placeholder="https://example.com" aria-label="探测目标"><button id="probe-button" class="button button-outline">探测</button></div><p class="field-note">探测结果只证明返回的对应层，不等于真实应用已可用。</p></section>`;return;
    }
    const c=channel(selection.id);if(!c){node.innerHTML='<p class="field-note">选择一个节点查看属性，或从左侧加入通道。</p>';return;}
    const group=category(c.app_id),recipe=recipes.find(r=>r.id===group)||recipes[4],siblings=state.plan.channels.filter(item=>category(item.app_id)===group);
    node.innerHTML=`<div class="selected-node-heading"><span class="app-symbol ${h(group)}">${h(recipe.symbol)}</span><div><h3>${h(c.name)}</h3><p>按访问的网站选择连接方式</p></div></div>${siblings.length>1?`<div class="small-chips">${siblings.map(item=>`<button class="${item.id===c.id?'selected':''}" data-select-channel="${h(item.id)}">${h(item.name.replace(/更新$/,''))}</button>`).join('')}</div>`:''}${relayStatusPanel(c)}<label class="field"><span>这组分流的名称</span><input data-channel-field="name" value="${h(c.name)}"></label>${relayRuleEditor(c)}<section class="inspector-section relay-default-setting"><h3>${c.rules.length?'其他网站':'所有网站'}</h3><label class="field"><span>${c.rules.length?'没有匹配上面的网站时，走哪里？':'这些网站走哪里？'}</span><select data-channel-field="default_target">${relayTargetOptions(c.default_target)}</select></label></section><p class="field-note">设置只作用于使用这个分流入口的请求。修改后先保存、预览，再启动入口；已运行的入口仍使用上次的规则。</p><button id="remove-channel-button" class="text-button remove-channel">从方案移除这组分流</button>`;
  }
  function renderDNS() {const mappings=Object.entries(state.plan.dns_overrides||{}).map(([host,ip])=>`${host} = ${ip}`).join('\n');$('#inspector-content').innerHTML=`<div class="selected-node-heading"><span class="app-symbol dns">≡</span><div><h3>hosts / DNS 定位</h3><p>区分系统解析与上游解析</p></div></div><div class="capability-notice">${icon('info')}<div><strong>系统 hosts 不一定经过代理侧解析</strong>对比系统解析、hosts 条目与实际拨号地址，不能仅凭代理已开启判断 hosts 已失效。</div></div><section class="inspector-section"><h3>只读解析对照</h3><div class="probe-row"><input id="resolve-host" placeholder="要检查的精确域名" aria-label="解析对照域名"><button id="resolve-button" class="button button-outline">解析</button></div><div id="resolve-result" class="field-note">尚未执行本次解析。</div></section><section class="inspector-section"><h3>本方案显式映射</h3><label class="field"><span>精确域名 = IP · 每行一项</span><textarea id="dns-overrides" spellcheck="false" placeholder="example.com = 203.0.113.10">${h(mappings)}</textarea></label><p class="field-note">仅影响接入本方案中继的连接，不写系统 hosts。只接受精确域名及 IP；HTTP Host 与 TLS 端到端域名保留。须预览后应用到中继。</p></section>`;}

  function renderActivity() {
    const rows=[...state.events.slice(-55).reverse().map(e=>{
      const channel_id=e.channel_id||e.channel,target_id=e.target_id||e.target;
      const progress=(e.stage==='established'||e.status==='connected'||e.status==='established')?'路径已建立 / 进行中（未证明应用会话）':e.status||'已记录';
      const route=`通道 ${channel_id||'未知'} → 出口 ${target_id||'未知'} · ${e.rule_id?'规则 '+e.rule_id:target_id?'默认出口':'未记录命中规则'}`;
      return {event:e,time:e.time||e.timestamp,message:`${e.host||'未知主机'}${e.port?':'+e.port:''} · ${route} · ${e.stage||'事件'} / ${progress}${e.dial_host&&e.dial_host!==e.host?' · 拨号 '+e.dial_host:''}${e.dns_source?' · DNS '+e.dns_source:''}`,kind:'中继证据',detail:target_id||''};
    }),...state.activity].slice(0,65);
    $('#event-count').textContent=state.events.length;$('#activity-list').innerHTML=rows.length?rows.map(row=>`<div class="activity-row"><span class="activity-time">${h(time(row.time))}</span><span class="activity-kind ${row.event?'observed':row.kind==='需处理'?'warning':''}"><i></i>${h(row.kind)}</span><span class="activity-message">${h(row.message)}</span>${row.event?.host&&(row.event?.channel_id||row.event?.channel)?`<button class="event-rule-button" data-event-rule="${h(row.event.host)}" data-event-channel="${h(row.event.channel_id||row.event.channel)}">添加直连规则</button>`:`<span class="activity-route">${h(row.detail)}</span>`}</div>`).join(''):`<div class="activity-empty">${icon('info')}尚无活动。先编辑方案或运行一次只读检测；不会生成示例流量。</div>`;
  }
  function layerStatus(layer) {return layer?.evidence_status||layer?.status||'unknown';}
  function appendObservedEvidence(layers,endpoints) {
    const grid=$('#evidence-grid'),card=(name,status,detail)=>`<article class="evidence-card"><div class="evidence-card-top"><h3>${h(name)}</h3><span class="evidence-badge ${h(status)}">${h({observed:'已观察',passed:'对应层通过',failed:'失败',unknown:'未知'}[status]||status)}</span></div><p>${h(detail)}</p></article>`;
    const win=layers.wininet||{},enabled=win.proxy_enabled??win.enabled;
    if(state.snapshot)grid.insertAdjacentHTML('beforeend',card('当前系统代理',layerStatus(win),`${enabled===undefined?'启用状态按后端记录':enabled?'已启用':'未启用'}；${win.proxy_server||win.server||'未返回静态入口'}。环境变量与 WinHTTP 分开处理。`));
    const candidates=endpoints.filter(e=>e.role==='proxy_candidate');candidates.slice(0,8).forEach(e=>grid.insertAdjacentHTML('beforeend',card(`代理候选 · ${e.owner||'归属未知'}`,'observed',`${e.address}:${e.port} · 配置声明 ${e.declared_protocol||'未知'}；${e.protocol_verified===true?'具协议验证记录':'尚未验证实际协议'}。`)));
    const accelerator=layers.accelerators;if(accelerator){const uu=(accelerator.apps||[]).find(a=>a.id==='uu');grid.insertAdjacentHTML('beforeend',card('UU / 独立加速层',layerStatus(accelerator),`${uu?`UU ${uu.running?'运行中':'未观察到运行'}，${uu.process_count??0} 个进程；`:''}${accelerator.listener_count??0} 项相关私有监听，${accelerator.hosts_redirect_count??0} 项 hosts 监听匹配。开关需手动核对，不是 HTTP 代理出口，游戏会话未验证。`));}
    (state.snapshot?.findings||[]).forEach(item=>grid.insertAdjacentHTML('beforeend',card(item.title||'本机发现',item.severity==='error'?'failed':item.evidence_status||'observed',item.detail||item.message||'')));
    const changes=state.snapshot?.changes_since_previous;const value=v=>String(typeof v==='string'?v:(JSON.stringify(v)??'未记录')).replace(/\/\/[^/@\s]+@/g,'//[凭据已隐藏]@').slice(0,210);
    (changes?.items||[]).forEach(item=>grid.insertAdjacentHTML('beforeend',card(`变化 · ${item.name||item.section}`,'observed',`${value(item.before)} → ${value(item.after)}；写入者：${item.writer||'unknown'}。${item.notice||'时间相关不证明由同一程序写入。'}`)));
    state.probeLayers.forEach(item=>grid.insertAdjacentHTML('beforeend',card(`${item.layer} · 本次有界探测`,item.status,`${item.http_status?'HTTP '+item.http_status+'；':''}${item.elapsed_ms!==undefined?item.elapsed_ms+' ms；':''}${item.meaning||item.message||state.probeScope}。不代表真实应用已接入。`)));
  }
  function renderEvidence() {
    const snapshot=state.snapshot,layers=snapshot?.layers||{}, allEndpoints=snapshot?.endpoints||[],endpoints=allEndpoints.filter(e=>e.role==='proxy_candidate'),interfaces=snapshot?.interfaces||[];
    const cards=[
      ['物理网络 / 接口',interfaces.length?'observed':'unknown',interfaces.length?`已观察 ${interfaces.length} 个接口；是否为本次连接出口仍需路由证据。`:'尚未获取接口、地址及指标。'],
      ['默认路由',layerStatus(layers.default_routes),'DIRECT 仍可能沿系统 TUN 默认路由；不会批量禁用网卡。'],
      ['系统代理 / WinINet',layerStatus(layers.wininet),'只读记录当前用户设置；不等于所有应用都会继承。'],
      ['WinHTTP',layerStatus(layers.winhttp),'与 WinINet 是独立设置，按实际使用库分别验证。'],
      ['进程 / 用户 / 机器环境',layerStatus(layers.environment),'已保存的环境变量不等于运行中进程已继承。'],
      ['代理入口',endpoints.length?'observed':'unknown',endpoints.length?`本机监听共 ${allEndpoints.length} 项，其中代理候选 ${endpoints.length} 项；${endpoints.filter(e=>e.protocol_verified===true).length} 项具协议验证。端口号不证明协议。`:'未检测真实监听、归属与协议。'],
      ['hosts / DNS',layerStatus(layers.hosts),'分别比较系统解析、显式映射与上游解析；未运行对照时保持未知。'],
      ['TLS / WebSocket / 应用','unknown','握手、持续数据与真实应用会话需独立证据；中继监听不代表通过。']
    ];$('#evidence-grid').innerHTML=cards.map(([name,status,detail])=>`<article class="evidence-card"><div class="evidence-card-top"><h3>${h(name)}</h3><span class="evidence-badge ${h(status)}">${h(({observed:'已观察',passed:'对应层通过',failed:'失败',unsupported:'不支持',unknown:'未知'})[status]||status)}</span></div><p>${h(detail)}</p></article>`).join('');
    appendObservedEvidence(layers,allEndpoints);
  }
  function renderRuntime() {
    const channels=state.runtime.channels||[];$('#runtime-list').innerHTML=state.runtime.running&&channels.length?channels.map(c=>{const proxy=c.proxy_url||`http://${c.listen_host||'127.0.0.1'}:${c.actual_port||c.listen_port}`;return`<div class="runtime-row"><strong>${h(c.name||c.id)}</strong><code>${h(proxy)}</code><span>${c.socks_url?`SOCKS5 ${h(c.socks_url)}`:'仅按后端声明的入站协议使用'}</span><button class="copy-button" data-copy="${h(proxy)}">复制入口</button></div>`;}).join('')+`<p class="runtime-notice">仅表示这些本机端口正在监听。把支持代理的应用显式接入后，再查看活动与真实应用证据。${h(state.runtime.direct_notice||'')}</p>`:`<div class="activity-empty">${icon('flow')}本地入口尚未启动。预览不会修改系统代理，也不会启动目标应用。</div>`;
  }
  function renderSystem() {
    const selector=$('#system-channel'),selected=selector.value;selector.innerHTML=(state.runtime.channels||[]).map(c=>`<option value="${h(c.id)}">${h(c.name||c.id)}</option>`).join('')||'<option value="">先启动本地入口</option>';if([...selector.options].some(o=>o.value===selected))selector.value=selected;
    const system=state.system||{},phase=system.phase||'detached',active=['armed','trial','confirmed','restore_failed','conflict'].includes(phase),trial=phase==='trial';$('#system-live-actions').hidden=!active;$('#system-confirm-button').hidden=!trial;
    const labels={detached:'系统接入未应用。默认只提供本地入口。',armed:'回退保护正在准备，请等待后端状态。',trial:'系统接入试用中；未确认会自动回退。',confirmed:'系统接入已确认；退出后台会尝试恢复原设置。',restored:'原系统代理已恢复。',restore_failed:'系统恢复失败，请处理冲突；入口会保持运行以避免中断。',conflict:'检测到其他程序修改了系统代理；不会强行覆盖，请先核对。'};
    let label=labels[phase]||phase;if(trial&&system.deadline){const millis=typeof system.deadline==='number'?system.deadline*1000:Date.parse(system.deadline);if(Number.isFinite(millis))label=`${Math.max(0,Math.ceil((millis-Date.now())/1000))} 秒内确认，否则恢复原设置。`;}
    $('#system-state').textContent=label+(system.reason?' '+system.reason:'');
  }
  function renderAll() {renderHeader();renderLibrary();renderGraph();renderInspector();renderActivity();renderEvidence();renderRuntime();renderCatalog();}

  function switchWorkspace(name) {
    state.workspace=['routing','guide','process'].includes(name)?name:'catalog';$('.workbench').classList.toggle('catalog-active',state.workspace==='catalog');$('.workbench').classList.toggle('guide-active',state.workspace==='guide');
    const processActive=state.workspace==='process';
    $('.workbench').classList.toggle('process-active',processActive);
    $('#process-workspace').hidden=!processActive;
    $$('[data-workspace]').forEach(button=>button.setAttribute('aria-selected',String(button.dataset.workspace===state.workspace)));
    $('#catalog-workspace').hidden=state.workspace!=='catalog';$('#routing-workspace').hidden=state.workspace!=='routing';$('#guide-workspace').hidden=state.workspace!=='guide';
    if(state.workspace==='routing')requestAnimationFrame(()=>{renderGraph();fit();});else if(!processActive){renderCatalog();refreshCatalog();}
    window.FlowDeskProcessRules?.setActive(processActive,api);
    if(processActive&&!window.FlowDeskProcessRules){$('#process-error').hidden=false;$('#process-error').textContent='进程分流界面未能加载，请刷新工作台。';}
    renderWorkspaceStatus();
    document.dispatchEvent(new CustomEvent('flowdesk:workspace',{detail:{name:state.workspace}}));
    $('.workbench').classList.toggle('app-flow-active',state.workspace==='routing'&&state.appMode);
  }
  function renderWorkspaceStatus(){const observedAt=state.catalog?.snapshot_captured_at||state.snapshot?.captured_at;const date=observedAt?new Date(observedAt):null;$('#catalog-evidence-summary').textContent=!date?'尚未采集连接快照；自动检测后可查看设置、连接和日志线索。':`连接观察：${Number.isNaN(+date)?'时间未记录':date.toLocaleString('zh-CN',{hour12:false})}${state.discovering?' · 正在重新检测':state.snapshotStale||state.catalog?.snapshot_stale?' · 上次快照，尚未完成新检测':''}${state.discoveryError?' · 检测有未完成项，详见分层证据':''}。`;if(state.workspace==='catalog')$('#workspace-status').innerHTML=`<i></i>${state.catalogLoading?'正在读取应用设置线索':state.catalog?'应用与设置 · 观察结果不等于实际出口验证':'应用与设置 · 等待读取本机记录'}`;else if(state.workspace==='guide')$('#workspace-status').innerHTML='<i></i>按问题引导 · 检测与实际操作分别确认';else $('#workspace-status').innerHTML=`<i></i>${state.runtime.running?(state.runtimeSignature&&state.runtimeSignature===routeSignature()?'本地中继运行中 · 真实应用请单独验证':'本地中继运行中 · 画布改动需重新预览应用'):'方案编辑 · 尚未改变系统网络'}`;}
  function catalogApps(){return Array.isArray(state.catalog?.apps)?state.catalog.apps:[];}
  function catalogApp(){return catalogApps().find(app=>app.id===state.catalogSelected);}
  function catalogValue(value,setting={}){
    if(typeof value==='string')return value||'未记录';
    const observed=setting.status==='observed',empty=observed?'未设置':'尚未确认';
    if(value&&typeof value==='object'&&!Array.isArray(value)){
      if(setting.layer==='wininet'){
        const toggle=item=>!observed?'尚未确认':item===true?'已开启':item===false?'已关闭':'尚未确认';
        return [`手动代理：${toggle(value.enabled)}`,`代理地址：${value.proxy||empty}`,`自动配置脚本（PAC）：${value.pac||empty}`,`自动检测：${toggle(value.auto_detect)}`].join('\n');
      }
      if(setting.layer==='winhttp'){
        const mode=observed?({direct:'默认配置：直连',named_proxy:'默认配置：使用代理',automatic:'默认配置：自动选择代理',default:'默认配置：采用默认代理策略'}[value.mode]||'默认代理状态：尚未确认'):'默认代理状态：尚未确认';
        return mode+(value.proxy?`\n代理地址：${value.proxy}`:value.mode==='named_proxy'?'\n代理地址：未返回地址':'');
      }
      if(String(setting.layer||'').startsWith('environment')){
        const entries=Object.entries(value).sort(([left],[right])=>left.localeCompare(right));
        return entries.length?entries.map(([key,item])=>`${key} = ${catalogValue(item)}`).join('\n'):observed?'未设置代理环境变量':'代理环境变量：尚未确认';
      }
      return Object.entries(value).map(([key,item])=>`${key}：${catalogValue(item)}`).join('\n')||'未记录';
    }
    return value===null||value===undefined?'未记录':Array.isArray(value)?value.map(item=>catalogValue(item)).join('、')||'未记录':typeof value==='boolean'?(value?'是':'否'):String(value);
  }
  function catalogSymbol(app){return app.protected?'⌘':/steam/i.test(app.id)?'S':/wgc|wows|warship/i.test(app.id)?'W':/chrome|edge|firefox/i.test(app.id)?'◉':(app.name||'?').slice(0,1).toUpperCase();}
  function renderCatalogLayers(){
    const layers=state.snapshot?.layers||{},win=layers.wininet||{},http=layers.winhttp||{},environment=layers.environment||{},interfaces=state.snapshot?.interfaces||[];
    const variables=['user','machine','process'].reduce((sum,scope)=>sum+Object.keys(environment[scope]?.values||{}).length,0);
    const tunnel=interfaces.filter(item=>item.is_tunnel||item.tunnel||/tun|wintun|wireguard|sing-box|mihomo|clash/i.test(`${item.name||''} ${item.alias||''} ${item.description||''}`));
    const cards=[['系统代理',state.snapshot?(win.enabled===true?(win.proxy_server||'启用，入口未返回')+(win.auto_config_url?' · PAC 并存':'')+(win.auto_detect?' · 自动检测':''):win.enabled===false?(win.auto_config_url?'使用 PAC':win.auto_detect?'自动检测已启用':'未启用静态代理'):'启用状态未确认'):'等待检测','使用 WinINet 的应用可参考'],['WinHTTP',http.proxy||({direct:'默认配置：直连',named_proxy:'已配置代理',automatic:'自动代理'}[http.access_type])||'尚未确认','应用会话可另行指定或自动选择代理'],['代理环境变量',state.snapshot?`${variables} 项变量观察记录`:'等待检测','新进程继承，软件支持各异'],['应用私有设置','选择软件查看','每个软件有自己的接入方式'],['TUN / 路由',state.snapshot?(tunnel.length?`${tunnel.length} 个隧道接口线索`:'查看网卡与路由证据'):'等待检测','普通直连仍遵循系统路由'],['日志与连接',state.catalog?`${catalogApps().filter(app=>(app.resources||[]).some(resource=>resource.exists)).length} 个软件有本地位置`:'选择软件定位','已发现与候选位置分开展示']];
    $('#catalog-layers').innerHTML=cards.map(([title,value,note],index)=>`<div class="catalog-layer"><strong>${h(title)}</strong><span title="${h(value)}">${h(value)}</span><small>${h(note)}</small>${index===0?'<button class="text-button" data-catalog-layer-route>查看系统接入</button>':''}</div>`).join('');
  }
  async function refreshCatalog(force=false){
    if(state.catalogLoading)return;if(!state.connected||location.protocol==='file:'){renderCatalog();return;}
    const signature=state.snapshot?.captured_at||'not-discovered';if(!force&&signature===state.catalogSignature)return;
    const requestRevision=state.catalogRevision;
    state.catalogLoading=true;$('#catalog-refresh-button').disabled=true;renderWorkspaceStatus();
    try{const result=await api('/api/catalog'),catalog=result.catalog||result;if(requestRevision!==state.catalogRevision)return;if(!Array.isArray(catalog.apps))throw new Error('应用清单格式无效，请更新本机服务。');state.catalog={...catalog,...Object.fromEntries(['snapshot_captured_at','snapshot_stale','discovering','discovery_error'].filter(key=>key in result).map(key=>[key,result[key]]))};state.catalogSignature=signature;
      if(!catalogApps().some(app=>app.id===state.catalogSelected))state.catalogSelected=catalogApps()[0]?.id||null;
      renderCatalog();
    }catch(error){if(requestRevision!==state.catalogRevision)return;$('#catalog-app-list').innerHTML=`<div class="catalog-empty"><h2>应用清单暂不可用</h2>${h(error.message)}<br>自动检测后可再次刷新。</div>`;if(!state.catalog)$('#catalog-detail').innerHTML='<div class="catalog-empty"><h2>先连接本机服务</h2>应用设置和日志只从本机服务读取。已有路由方案仍可在“路由设计”中编辑。</div>';state.catalogSignature=signature;
    }finally{state.catalogLoading=false;$('#catalog-refresh-button').disabled=!state.connected;renderWorkspaceStatus();}
  }
  function renderCatalog(){
    renderCatalogLayers();const apps=catalogApps(),query=$('#catalog-search').value.trim().toLowerCase(),onlyRunning=$('#catalog-running-only').checked;
    const filtered=apps.filter(app=>(!onlyRunning||(app.running_processes||[]).length)&&`${app.name} ${app.id} ${(app.running_processes||[]).map(process=>process.name).join(' ')} ${(app.settings||[]).map(setting=>`${setting.layer} ${setting.label} ${setting.source}`).join(' ')}`.toLowerCase().includes(query));
    if(state.catalog&&!filtered.some(app=>app.id===state.catalogSelected)){state.catalogSelected=filtered[0]?.id||null;$('#catalog-detail').scrollTop=0;}
    $('#catalog-app-count').textContent=state.catalog?`${filtered.length} / ${apps.length} 项`:state.catalogLoading?'正在读取':'等待检测';$('#catalog-refresh-button').disabled=!state.connected||state.catalogLoading;$('#catalog-add-button').disabled=!state.connected||state.catalogMutationBusy;
    $('#catalog-app-list').innerHTML=filtered.length?filtered.map(app=>{const running=(app.running_processes||[]).length,summary=app.connection_summary||{};return`<button class="catalog-app ${app.id===state.catalogSelected?'selected':''} ${app.protected?'protected':''}" data-catalog-app="${h(app.id)}" aria-pressed="${app.id===state.catalogSelected}"><span class="catalog-app-symbol">${h(catalogSymbol(app))}</span><span class="catalog-app-copy"><strong>${h(app.name||app.id)}${app.manual?'<span class="catalog-manual-tag">手动</span>':''}</strong><small class="${running?'catalog-running':''}">${running?`${running} 个运行进程`:(app.installed_locations||[]).length?'有安装记录 · 未运行':'没有运行记录'}</small><small class="${summary.status==='proxy_peer_observed'?'observed':''}">${h(summary.label||'实际代理尚未确认')}</small></span>${app.protected?'<svg class="catalog-protected-mark"><use href="#i-lock"/></svg>':''}</button>`;}).join(''):`<div class="catalog-empty">${state.catalog?(query||onlyRunning?'没有符合筛选的软件。':'尚未发现软件记录，请先点“自动检测”。'):state.catalogLoading?'正在读取软件与设置线索…':'自动检测后，将列出本机应用、连接和设置线索。'}</div>`;
    renderCatalogDetail();renderWorkspaceStatus();
  }
  function renderCatalogDetail(){
    const app=catalogApp();if(!app){$('#catalog-detail').innerHTML='<div class="catalog-empty"><h2>从一个软件开始</h2>选择左侧软件，查看哪些设置会影响它、发现了哪些连接，以及日志在哪里。<br>需要统一分流时，再切换到“路由设计”。</div>';return;}
    const summary=app.connection_summary||{},profile=app.launch_profile||{},resources=app.resources||[],settings=app.settings||[],processes=app.running_processes||[],modes=Array.isArray(profile.modes)?profile.modes:[];
    const draft=state.catalogDrafts[app.id]||(state.catalogDrafts[app.id]={mode:modes[0]?.id||'',proxy_url:''});if(!modes.some(mode=>mode.id===draft.mode))draft.mode=modes[0]?.id||'';
    const mode=modes.find(item=>item.id===draft.mode)||{};const canProfile=profile.available===true&&!app.protected&&modes.length>0;
    $('#catalog-detail').innerHTML=`<div class="catalog-detail-header"><span class="catalog-app-symbol">${h(catalogSymbol(app))}</span><div><h2>${h(app.name||app.id)}</h2><p>${processes.length?`${processes.length} 个运行进程`:'当前没有运行进程记录'} · ${(app.installed_locations||[]).length} 个安装位置</p></div>${app.protected?`<span class="catalog-protected-tag">${icon('lock')}保留当前连接</span>`:''}</div>
      ${app.manual&&app.manual_id?`<div class="catalog-manual-registration"><span>已手动登记</span><button class="text-button" data-catalog-remove ${state.catalogMutationBusy?'disabled':''}>移除登记</button><small>只移除清单登记，不卸载软件或删除文件；自动发现的记录仍可保留。</small></div>`:''}
      <div class="catalog-connection-status ${summary.status==='proxy_peer_observed'?'observed':''}"><strong>${h(summary.label||'实际使用的代理尚未确认')}</strong><p>${h(summary.notice||'设置与连接线索分别记录；没有观察到代理连接，也不能据此判定直连。')}</p></div>
      <div class="catalog-quick-nav"><button class="text-button" data-catalog-jump="settings">设置来源</button><button class="text-button" data-catalog-jump="profile">启动配置</button><button class="text-button" data-catalog-jump="resources">日志位置</button><button class="text-button" data-catalog-jump="connections">连接证据</button></div><section><h3>可以怎样设置</h3><div class="catalog-capabilities">${(app.capabilities||[]).map(item=>`<span>${h(typeof item==='string'?item:item.label||item.name)}</span>`).join('')||'<span>暂无已确认的专用接入方式</span>'}</div></section>
      <section class="catalog-section" data-catalog-section="settings"><h3>设置来源</h3><div class="catalog-settings">${settings.map(setting=>`<div class="catalog-setting"><strong>${h(setting.label||setting.layer||'设置')}</strong><div class="catalog-setting-value">${h(catalogValue(setting.value,setting)).replace(/\n/g,'<br>')}</div><div class="catalog-setting-source"><span>${h(setting.status==='observed'?'本机观察':setting.status==='unknown'?'尚未确认':setting.status||'参考方式')}</span> · ${h(setting.source||'来源未记录')}${setting.notice?`<br>${h(setting.notice)}`:''}</div></div>`).join('')||'<p class="catalog-muted">未返回可读取的应用专用设置；请结合软件自身设置和下方连接证据。</p>'}</div></section>
      <section class="catalog-section" data-catalog-section="profile"><h3>独立启动配置</h3>${canProfile?`<div class="catalog-profile-fields"><label class="field"><span>只影响新启动的进程</span><select id="catalog-profile-mode" aria-label="新进程代理环境模式">${modes.map(item=>`<option value="${h(item.id)}" ${item.id===draft.mode?'selected':''}>${h(item.label||item.id)}</option>`).join('')}</select></label><label class="field" id="catalog-profile-proxy-field" ${draft.mode==='clear_environment'?'hidden':''}><span>代理 URL</span><input id="catalog-profile-proxy" aria-label="新进程代理 URL" value="${h(draft.proxy_url)}" type="text" spellcheck="false" placeholder="http://127.0.0.1:端口"></label><button id="catalog-profile-preview" class="button button-outline">预览启动脚本</button></div><p id="catalog-profile-mode-notice" class="catalog-profile-note">${h(mode.notice||'生成脚本供你审查和手动运行，不改现有进程。')}</p><p class="catalog-muted">${h(profile.executable||'可执行文件未记录')}<br>只设置新进程的代理环境；软件可能继续使用系统或私有设置。已有实例可能复用，需按软件自身方式退出后启动。</p>`:`<p class="catalog-profile-note">${h(app.protected?'该软件保留当前工作连接，本工具不生成重配或重启脚本。':profile.notice||profile.reason||'尚未确认该软件支持代理环境，或没有可用的可执行文件路径。请使用上方专用设置指引。')}</p>`}<button class="text-button" data-catalog-routing>在路由图中设置此软件连接 ${icon('arrow')}</button></section>
      <section class="catalog-section" data-catalog-section="resources"><h3>日志与配置位置</h3>${resources.length?resources.map(resource=>`<div class="catalog-resource"><div class="catalog-resource-copy"><strong>${h(resource.name||resource.kind||'本地位置')}</strong><small class="${resource.exists?'catalog-resource-exists':''}">${resource.exists?'已发现':'候选位置 · 尚未发现'}${resource.kind?` · ${h(({log:'日志',log_directory:'日志目录',config:'配置',config_directory:'配置目录',directory:'目录'})[resource.kind]||resource.kind)}`:''}</small><small>${h(resource.path||'路径未返回')}</small></div><div class="catalog-resource-actions">${resource.can_tail?`<button class="button button-quiet" data-catalog-resource="${h(resource.id)}" data-resource-action="tail" ${!resource.exists?'disabled':''}>查看脱敏尾日志</button>`:''}<button class="button button-outline" data-catalog-resource="${h(resource.id)}" data-resource-action="open" ${!resource.exists||!resource.can_open?'disabled':''}>打开所在目录</button></div></div>`).join(''):'<p class="catalog-muted">没有已知的安全日志位置。可先让软件产生一次连接，再检查它自身的日志选项。不会递归搜索或读取任意配置。</p>'}</section>
      <details class="catalog-section" data-catalog-section="connections"><summary>进程与连接证据 · ${Number(summary.tcp_count)||0} 条 TCP 连接</summary>${processes.map(process=>`<p>${h(process.name||'进程')} · PID ${h(process.pid)}<br>${h(process.executable||'可执行文件位置未确认')}</p>`).join('')}${(summary.connections||[]).length?`<table class="catalog-connections"><thead><tr><th>PID</th><th>观察到的远端</th><th>线索</th></tr></thead><tbody>${summary.connections.map(connection=>`<tr><td>${h(connection.pid)}</td><td>${connection.remote_redacted||!connection.remote_address?'非回环 TCP（地址已摘要）':h(connection.remote_address)}${connection.remote_port?':'+h(connection.remote_port):''}</td><td>${(connection.proxy_endpoint_ids||[]).length?'连接到代理候选入口':'仅观察到连接'}</td></tr>`).join('')}</tbody></table>`:'<p>这次快照未返回可展示的连接。关闭连接、权限限制或 UDP 都可能影响观察结果。</p>'}<p>连接到本地代理候选入口只能证明该连接的下一跳；节点出口、TUN、UDP 和整个应用的全部流量仍需相应证据。</p></details>
      <details class="catalog-section"><summary>能力边界与下一步</summary>${(app.limitations||[]).map(item=>`<p>${h(item)}</p>`).join('')||'<p>尚未验证该应用实际出口；需要结合应用日志与运行记录核对。</p>'}</details>`;
  }
  async function catalogResource(button){const app=catalogApp(),resource=(app?.resources||[]).find(item=>item.id===button.dataset.catalogResource),action=button.dataset.resourceAction;if(!app||!resource?.exists||!(action==='tail'?resource.can_tail:resource.can_open))return;await task(button,async()=>{const result=await api('/api/catalog/resource','POST',{app_id:app.id,resource_id:resource.id,action});if(action==='tail'){$('#catalog-log-title').textContent=`${app.name} · ${resource.name||'日志尾部'}`;$('#catalog-log-notice').textContent=result.notice||'显示有界、脱敏的日志尾部，不自动刷新。';$('#catalog-log-content').textContent=result.content??result.text??'没有可显示的日志内容';$('#catalog-log-dialog').showModal();}else{if(result.opened!==true)throw new Error(result.message||'服务未确认目录已打开。');toast('已请求打开该软件已发现的本地目录。');}activity(`${app.name}：${action==='tail'?'读取脱敏日志尾部':'打开已发现目录'}`,'本机观察');});}
  async function catalogProfile(){const app=catalogApp();if(!app||app.protected||app.launch_profile?.available!==true)return;const draft=state.catalogDrafts[app.id]||{};await task($('#catalog-profile-preview'),async()=>{const result=await api('/api/catalog/launch-profile','POST',{app_id:app.id,mode:draft.mode,proxy_url:draft.proxy_url||''});if(typeof result.content!=='string')throw new Error('服务未返回可审查的启动脚本。');state.profileResult=result;$('#catalog-profile-notice').textContent=[result.notice||'仅生成脚本；本次没有执行脚本或改变现有应用。',...(result.limitations||[])].join(' ');$('#catalog-profile-content').textContent=result.content;$('#catalog-profile-dialog').showModal();activity(`${app.name}：已生成新进程启动脚本，等待审查和手动使用。`,'本机观察');});}

  function catalogMutationBusy(busy,message=''){
    state.catalogMutationBusy=busy;const dialog=$('#catalog-add-dialog');dialog.setAttribute('aria-busy',String(busy));
    $$('button,input',dialog).forEach(input=>{input.disabled=busy;});$('#catalog-add-button').disabled=!state.connected||busy;
    $$('[data-catalog-remove]').forEach(button=>{button.disabled=busy;});if(message)$('#catalog-add-status').textContent=message;
  }
  function catalogAddError(message){const error=$('#catalog-add-error');error.textContent=typeof message==='string'?message:message.message||'登记未完成，请检查程序路径。';error.hidden=false;}
  function catalogUseMutation(result,selected){
    if(!result.catalog||!Array.isArray(result.catalog.apps))throw new Error('服务未返回更新后的软件清单，请刷新后核对登记结果。');
    state.catalogRevision++;state.catalog={...(state.catalog||{}),...result.catalog};state.catalogSignature=result.catalog.snapshot_captured_at||null;
    state.catalogSelected=catalogApps().some(app=>app.id===selected)?selected:catalogApps()[0]?.id||null;state.profileResult=null;
    renderCatalog();$('#catalog-detail').scrollTop=0;
    document.dispatchEvent(new CustomEvent('flowdesk:catalog-mutated',{detail:{app_id:state.catalogSelected}}));
  }
  function showCatalogAdd(){
    if(state.catalogMutationBusy||!state.connected)return;$('#catalog-add-error').hidden=true;$('#catalog-add-status').textContent='可直接粘贴绝对 .exe 路径，也可以浏览选择。';
    $('#catalog-add-dialog').showModal();$('#catalog-add-executable').focus();
  }
  async function catalogPickExecutable(){
    if(state.catalogMutationBusy)return;$('#catalog-add-error').hidden=true;catalogMutationBusy(true,'正在打开程序选择窗口，请在窗口中选择或取消…');
    try{const result=await api('/api/catalog/pick-executable','POST',{});if(result.cancelled===true){$('#catalog-add-status').textContent='已取消选择，填写的路径保持原样。';return;}
      if(typeof result.executable!=='string'||!result.executable)throw new Error('未返回可用的程序路径。');$('#catalog-add-executable').value=result.executable;$('#catalog-add-status').textContent='已选中程序。点击“添加到清单”后保存登记。';
    }catch(error){catalogAddError(`${error.message} 可继续手动粘贴程序的绝对路径。`);$('#catalog-add-status').textContent='浏览未完成，填写的内容已保留。';}
    finally{catalogMutationBusy(false);}
  }
  async function catalogAddSubmit(event){
    event.preventDefault();if(state.catalogMutationBusy)return;const path=$('#catalog-add-executable').value.trim(),name=$('#catalog-add-name').value.trim();
    const executable=path.startsWith('"')&&path.endsWith('"')?path.slice(1,-1).trim():path;
    $('#catalog-add-error').hidden=true;if(!executable){catalogAddError('请填写程序的绝对 .exe 路径。');return;}catalogMutationBusy(true,'正在登记程序位置…');
    try{const result=await api('/api/catalog/apps','POST',{name,executable});if(typeof result.app_id!=='string'||!Array.isArray(result.catalog?.apps)||!result.catalog.apps.some(app=>app.id===result.app_id))throw new Error('服务未返回可选中的软件记录，请刷新后核对。');
      $('#catalog-search').value='';$('#catalog-running-only').checked=false;catalogUseMutation(result,result.app_id);$('#catalog-add-dialog').close();$('#catalog-add-form').reset();
      activity(result.duplicate?'已选中清单中的该软件；登记未重复添加。':'已将软件加入本机清单；尚未启动程序或改变网络。','软件登记');toast(result.duplicate?'清单已有该软件，已选中。':'软件已添加到清单。');
    }catch(error){catalogAddError(error);$('#catalog-add-status').textContent='添加未完成，请检查后重试；填写的内容已保留。';}
    finally{catalogMutationBusy(false);}
  }
  async function catalogRemoveRegistration(){
    const app=catalogApp();if(state.catalogMutationBusy||!app?.manual||!app.manual_id)return;catalogMutationBusy(true);
    try{const result=await api('/api/catalog/apps/remove','POST',{manual_id:app.manual_id});catalogUseMutation(result,state.catalogSelected);toast('已移除手动登记。软件和文件仍保留。');activity(`${app.name}：已移除清单登记，不卸载软件或删除文件。`,'软件登记');}
    catch(error){toast(error.message,true);activity(error.message,'需处理');}finally{catalogMutationBusy(false);}
  }

  function addApp(id, position) {
    if(state.appMode)return appFlowAdd(id,position);
    if(id==='codex'){state.selected={kind:'protected',id:'codex'};renderGraph();renderInspector();showInspector();return;}
    if(['dns','uu'].includes(id)){state.selected={kind:'context',id};renderGraph();renderInspector();showInspector();return;}
    const existing=state.plan.channels.find(c=>category(c.app_id)===id);if(existing){state.selected={kind:'channel',id:existing.id};renderGraph();renderInspector();showInspector();toast('该应用已在方案中，已选中它。');return;}
    checkpoint();const direct=state.plan.targets.find(t=>t.type==='direct')?.id||state.plan.targets[0]?.id;if(!direct){toast('先添加一个出口。',true);return;}
    const recipe=recipes.find(r=>r.id===id)||recipes[4],items=id==='wows'?[['wows_wg','WG 亚服更新'],['wows_cn360','360 国服更新'],['wows_steam','Steam 版更新']]:[[id,id==='browser'?'自定义应用':recipe.name]];
    items.forEach(([app_id,name])=>state.plan.channels.push({id:ids(app_id),name,app_id,default_target:direct,rules:[]}));const added=state.plan.channels[state.plan.channels.length-items.length];state.selected={kind:'channel',id:added.id};if(position){state.plan.layout.nodes??={};state.plan.layout.nodes=id==='wows'?{...state.plan.layout.nodes,'app:wows':position}: {...state.plan.layout.nodes,[['steam','rustdesk'].includes(id)?`app:${id}`:`channel:${added.id}`]:position};}changed(`已将 ${recipe.name} 加入设计方案；尚未配置真实应用。`);
  }
  function addTarget(type) {checkpoint();const id=ids(type);state.plan.targets.push({id,name:type==='direct'?'直连出口':type==='block'?'阻断出口':'新代理入口',type,...(type==='http'?{host:'127.0.0.1',port:0}:{})});state.plan.layout.nodes??={};state.plan.layout.nodes[`target:${id}`]={x:665+Math.random()*100,y:250+state.plan.targets.length*80};state.selected={kind:'target',id};changed('已添加方案出口，请填写并验证其能力。');}
  async function discover() {await task($('#discover-button'),async()=>{const data=await api('/api/discover','POST',{});if(data.snapshot)ingest(data);else if(data.layers||data.endpoints)state.snapshot=data;else state.discovering=true;await refresh(false);activity('本机检测请求已完成或已排队；结果按观察证据展示。','本机观察');const candidates=(state.snapshot?.endpoints||[]).filter(e=>e.role==='proxy_candidate'&&['http','socks5','mixed'].includes(e.declared_protocol));const pending=state.plan.targets.find(t=>['http','socks5'].includes(t.type)&&!t.port);if(!state.appMode&&pending&&candidates.length===1){const candidate=candidates[0];checkpoint();pending.host=['::','0.0.0.0'].includes(candidate.address)?'127.0.0.1':candidate.address||candidate.host||'127.0.0.1';pending.port=Number(candidate.port);pending.type=candidate.declared_protocol==='socks5'?'socks5':'http';changed('已将唯一的配置入口线索填入草稿；协议尚需验证，不代表目标已连通。');}renderAll();});}
  async function save() {await task($('#save-button'),async()=>{const data=await api('/api/plan','PUT',{plan:state.plan});if(data.plan)state.plan=normalizePlan(data.plan);state.dirty=false;persistLocal();state.serverPlan=clone(state.plan);state.recoveredDraft=false;renderHeader();activity('方案已保存；保存不会启动中继或修改系统设置。');toast('方案已保存。');});}
  function previewItems(value, kind) {const list=Array.isArray(value)?value:value?[value]:[];return list.map(item=>{const text=typeof item==='string'?item:item.message||item.detail||item.reason||item.title||JSON.stringify(item);return`<div class="preview-item ${kind}">${icon(kind==='blocker'?'close':kind==='warning'?'info':'check')}<div><p>${h(text)}</p></div></div>`;}).join('');}
  async function preview() {$('#preview-start-button').hidden=false;await task($('#preview-button'),async()=>{const report=await api('/api/preview','POST',{plan:state.plan});state.preview=report;state.previewSignature=routeSignature();const issueList=Array.isArray(report.issues)?report.issues:[];const errors=report.blockers||report.errors||issueList.filter(i=>['error','blocker','fatal'].includes(i.severity)),warnings=report.warnings||report.limitations||issueList.filter(i=>!['error','blocker','fatal'].includes(i.severity)),canStart=report.can_start===true||report.valid===true||report.ok===true;const blocked=report.can_start===false||report.valid===false||report.ok===false||(Array.isArray(errors)&&errors.length>0);$('#preview-content').innerHTML=`<div class="notice"><strong>本次仅准备本地中继入口。</strong><br>不重启 Codex，不自动修改应用配置、系统代理、TUN、路由或 DNS。实际应用需接入并独立验证。</div><section class="preview-section"><h3>方案内容</h3><ul class="preview-list"><li>${state.plan.channels.length} 个应用通道，${state.plan.targets.length} 个出口，${state.plan.channels.reduce((sum,c)=>sum+c.rules.length,0)} 条域名规则。</li><li>${Object.keys(state.plan.dns_overrides||{}).length} 项显式解析映射，仅作用本中继；保留原 HTTP Host / TLS 域名。</li><li>本地监听地址与端口以启动返回为准，不是系统或任意进程的透明接管。</li></ul></section>${errors.length?`<section class="preview-section"><h3>需要先处理</h3>${previewItems(errors,'blocker')}</section>`:''}<section class="preview-section"><h3>能力与待验证事项</h3>${previewItems(warnings,'warning')}${!warnings.length?'<p class="field-note">后端没有返回额外警告；这不代表真实应用已验证。</p>':''}${report.notice?`<p class="field-note">${h(report.notice)}</p>`:''}</section>${!canStart&&!blocked?'<div class="notice danger">服务未返回明确的可启动结论，当前不能启动。</div>':''}`;$('#preview-start-button').disabled=blocked||!canStart||state.runtime.running;$('#preview-dialog').showModal();activity('已生成方案影响预览，尚未改变应用或系统网络。');});}
  async function start() {await task($('#preview-start-button'),async()=>{if(state.previewSignature!==routeSignature())throw new Error('方案已变化，请重新预览。');const data=await api('/api/runtime/start','POST',{plan:state.plan});ingest(data);state.runtimeSignature=routeSignature();$('#preview-dialog').close();await refresh(false);switchDock('runtime');activity('本地中继启动请求完成；入口监听与真实应用接入分开验证。','中继状态');toast('本地入口已返回，复制实际入口后显式配置应用。');});renderGraph();renderInspector();}
  async function stop() {await task($('#stop-button'),async()=>{const data=await api('/api/runtime/stop','POST',{});ingest(data);state.runtimeSignature=null;await refresh(false);activity('已请求停止本地中继；本工具的系统接入如有应用会先恢复。','中继状态');});renderGraph();renderInspector();}
  function download(filename,content,mime='application/json') {const blob=new Blob([content],{type:mime}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  async function exportData(kind) {if(!state.connected&&kind==='plan'){download('流向-方案.json',JSON.stringify(state.plan,null,2));toast('已导出离线设计方案。');return;}await task(kind==='plan'?$('#export-button'):$('#diagnostic-export-button'),async()=>{const data=await api('/api/export','POST',kind==='plan'?{kind,plan:state.plan}:{kind});if(typeof data.content!=='string')throw new Error('后端没有返回可下载的导出内容。');download(data.filename||`flowdesk-${kind}.json`,data.content,data.mime);activity(kind==='plan'?'方案 JSON 已导出。':'后端脱敏诊断已导出；不包含认证或订阅配置。');});}
  function switchDock(name) {$$('[data-dock]').forEach(t=>t.setAttribute('aria-selected',String(t.dataset.dock===name)));$$('.dock-pane').forEach(p=>p.hidden=p.id!==`${name}-pane`);}
  async function probe() {const input=$('#probe-target');if(!input?.value.trim())return toast('先填写一个有界探测 URL。',true);await task($('#probe-button'),async()=>{const selected=state.selected,body={url:input.value.trim(),mode:$('#probe-mode')?.value||'http',...(selected.kind==='target'?{target_id:selected.id,plan:state.plan}:{channel_id:selected.id})};const result=await api('/api/probe','POST',body);state.probeLayers=result.layers||[];state.probeScope=result.scope||'';const summary=state.probeLayers.map(l=>`${l.layer}: ${l.status}`).join(' / ');activity(`探测返回：${summary}；${result.scope||'仅此探测，不代表真实应用已接入'}。`,'探测证据');$('#preview-content').innerHTML=`<div class="notice">${h(result.scope||'此探测不代表真实应用已接入。')}<br>真实应用：${h(result.application||'unknown')}；持续连接：${h(result.long_lived_connection||'未测试')}</div>${previewItems(state.probeLayers.map(l=>({message:`${l.layer} · ${l.status}${l.http_status?' · HTTP '+l.http_status:''}${l.elapsed_ms!==undefined?' · '+l.elapsed_ms+' ms':''}${l.message?' · '+l.message:''}${l.meaning?' · '+l.meaning:''}`})),'')}`;$('#preview-start-button').hidden=true;$('#preview-dialog').showModal();renderEvidence();switchDock('activity');});}
  async function resolve() {const input=$('#resolve-host'),host=input?.value.trim();if(!host)return toast('先输入精确域名。',true);await task($('#resolve-button'),async()=>{const result=await api('/api/resolve','POST',{host});const addresses=(result.addresses||[]).map(a=>typeof a==='string'?a:a.address||a.ip).filter(Boolean);$('#resolve-result').innerHTML=`<strong>${h(result.status||'已返回')}</strong><br>系统解析：${h(addresses.join('、')||'没有返回地址')}<br>hosts 条目：${h((result.hosts_entries||[]).join('、')||'无匹配条目')}<br>${h(result.notice||'本次仅为解析观察。')}${addresses.length?`<br><button class="text-button" data-add-dns-host="${h(host)}" data-add-dns-ip="${h(addresses[0])}">将首个地址显式加入本方案</button>`:''}`;activity(`域名解析观察：${host} → ${addresses.join('、')||'无地址'}；未修改系统 hosts。`,'本机观察');});}
  async function systemPreview() {
    await task($('#system-preview-button'),async()=>{
      const channel_id=$('#system-channel').value;
      if(!channel_id)throw new Error('先选择已运行的本地通道。');
      const result=await api('/api/system/preview','POST',{channel_id});
      state.systemPreview={...result,channel_id};
      const before=result.before||{},after=result.after||{};
      const rules=(result.rules||[]).map(r=>`<p class="field-note">${h((r.domains||[]).join('、'))} → ${h(targetName(r.target))}</p>`).join('');
      const mappings=Object.entries(result.dns_overrides||{}).map(([host,ip])=>`<p class="field-note"><code>${h(host)}</code> → <code>${h(ip)}</code></p>`).join('');
      $('#system-preview-content').innerHTML=`<div class="notice danger"><strong>这是单独的系统设置变更。</strong><br>修改当前用户 WinINet，例外规则与解析映射影响所有使用该入口的应用，无法按进程区分。既有应用是否采用新设置仍需验证。</div><section class="preview-section"><h3>变更前 → 变更后</h3><dl class="support-facts"><dt>原标志</dt><dd>${h(before.flags??'未知')}</dd><dt>原代理</dt><dd>${h(before.server||'未配置静态代理')}</dd><dt>新标志</dt><dd>${h(after.flags??'未知')}</dd><dt>新代理</dt><dd>${h(after.server||'未返回')}</dd></dl></section><section class="preview-section"><h3>${result.allowed===true?'允许应用的范围':'目前不能应用'}</h3>${previewItems(result.issues||[],'warning')}<p class="field-note">${h(result.notice||'试用60秒，未确认会尝试回退。')}</p><h3>会影响系统入口的域名规则</h3>${rules||'<p class="field-note">无例外规则，仅默认出口。</p>'}<h3>会作用于系统入口的解析映射</h3>${mappings||'<p class="field-note">没有显式解析映射。</p>'}<p class="field-note">映射保留原 HTTP Host / TLS 域名，不改系统 hosts；使用这个系统入口的其他应用也会受影响。</p></section>${result.allowed===true?'<label class="preview-confirm"><input id="system-consent" type="checkbox"><span>已核对范围；只应用本次预览，未确认时恢复原系统代理。</span></label>':'<div class="notice danger">后端未允许此变更，复选框无法解锁应用。</div>'}`;
      $('#system-apply-button').disabled=true;
      $('#system-dialog').showModal();
    });
  }
  async function systemApply() {await task($('#system-apply-button'),async()=>{if(state.systemPreview?.allowed!==true||!$('#system-consent')?.checked)throw new Error('请先阅读并确认本次系统接入范围。');const p=state.systemPreview;if(!p?.preview_id)throw new Error('系统预览缺少 preview_id，不能应用。');await api('/api/system/apply','POST',{channel_id:p.channel_id,preview_id:p.preview_id});$('#system-dialog').close();await refresh(false);activity('已显式请求系统接入，等待有界确认；本地入口监听不代表应用连接正常。','系统变更');toast('请实际验证连接，再确认保留；不确认由后端回退。');});}
  async function systemAction(action) {await task($(`#system-${action}-button`),async()=>{const lease_id=state.system.id;if(!lease_id)throw new Error('系统接入会话已变化，请先刷新状态。');await api(`/api/system/${action}`,'POST',{lease_id});await refresh(false);activity(action==='confirm'?'用户已确认保留本次系统接入；真实应用证据需另行记录。':'已请求恢复原系统代理。','系统变更');});}

  $('#discover-button').addEventListener('click',discover);$('#save-button').addEventListener('click',save);$('#preview-button').addEventListener('click',()=>{$('#preview-start-button').hidden=false;preview();});$('#start-button').addEventListener('click',()=>{$('#preview-start-button').hidden=false;preview();});$('#preview-start-button').addEventListener('click',start);$('#stop-button').addEventListener('click',stop);
  function bindStartupSettings() {
    const dialog = $('#startup-dialog');
    const toggle = $('#startup-toggle');
    const refresh = $('#startup-refresh');
    const status = $('#startup-status');
    const error = $('#startup-error');
    let current = null;
    let pending = false;

    function show(result) {
      if (typeof result?.enabled !== 'boolean' || typeof result.available !== 'boolean' ||
          typeof result.restore_routing !== 'boolean') {
        throw new Error('本机服务返回的登录启动状态不完整。');
      }
      current = result;
      toggle.hidden = false;
      toggle.checked = result.enabled;
      status.textContent = result.enabled ? '已开启' : '已关闭';
      $('#startup-detail').textContent = result.message || '';
      $('#startup-detail').hidden = !result.message;
      $('#startup-routing').textContent = result.restore_routing
        ? '登录时会同时恢复已保存的分流规则。关闭开机自启也会关闭分流恢复。'
        : '如需登录时一起恢复分流规则，请在「进程分流」中开启。';
      const last = result.last_login;
      $('#startup-last').hidden = !last;
      if (last) {
        const date = new Date(last.time);
        $('#startup-last-time').textContent = Number.isFinite(date.getTime()) ? date.toLocaleString('zh-CN', {hour12:false}) : '时间未知';
        $('#startup-last-result').textContent = last.message || last.status;
      }
    }

    function clearObservation() {
      current = null;
      toggle.hidden = true;
      toggle.checked = false;
      $('#startup-detail').hidden = true;
      $('#startup-routing').textContent = '';
      $('#startup-last').hidden = true;
    }

    async function sync(enabled) {
      if (pending) return;
      const changing = typeof enabled === 'boolean';
      if (changing && !current?.available) return;
      pending = true;
      toggle.disabled = true;
      refresh.disabled = true;
      error.hidden = true;
      if (changing) toggle.checked = current.enabled;
      else clearObservation();
      status.textContent = changing ? '正在保存…' : '正在读取 Windows 启动设置…';
      try {
        show(changing ? await api('/api/startup', 'POST', {enabled}) : await api('/api/startup'));
        if (changing) document.dispatchEvent(new CustomEvent('flowdesk:startup-changed'));
      } catch (failure) {
        clearObservation();
        status.textContent = '状态未知';
        let message = failure.message;
        if (changing) {
          // The write may have succeeded even if its response was interrupted.
          try { show(await api('/api/startup')); }
          catch (readError) { message += '。重新读取失败：' + readError.message; }
        }
        error.textContent = message;
        error.hidden = false;
      } finally {
        pending = false;
        refresh.disabled = false;
        toggle.disabled = !current?.available;
      }
    }
    $('#startup-button').addEventListener('click', () => {
      dialog.showModal();
      return sync();
    });
    refresh.addEventListener('click', () => sync());
    toggle.addEventListener('change', () => sync(toggle.checked));
  }
  bindStartupSettings();
  $('#help-button').addEventListener('click',()=>$('#help-dialog').showModal());$$('[data-close-dialog]').forEach(button=>button.addEventListener('click',()=>button.closest('dialog').close()));
  $('#rename-button').addEventListener('click',()=>{const value=prompt('方案名称',state.plan.name);if(value?.trim()){checkpoint();state.plan.name=value.trim();changed('已修改方案名称。',false);}});
  $('#export-button').addEventListener('click',()=>exportData('plan'));$('#diagnostic-export-button').addEventListener('click',()=>exportData('diagnostics'));$('#import-button').addEventListener('click',()=>$('#import-file').click());$('#import-file').addEventListener('change',async event=>{const file=event.target.files[0];if(!file)return;try{if(file.size>2*1024*1024)throw new Error('方案文件超过 2 MiB。');const plan=normalizePlan(JSON.parse(await file.text()));checkpoint();state.plan=plan;const c=plan.channels.find(c=>category(c.app_id)!=='codex');state.selected=c?{kind:'channel',id:c.id}:{kind:'context',id:'dns'};changed('已导入设计方案；只读取允许的方案字段，不导入认证或系统设置。');requestAnimationFrame(fit);}catch(error){toast(error.message,true);}event.target.value='';});
  $('#app-search').addEventListener('input',renderLibrary);$('#application-library').addEventListener('click',event=>{const add=event.target.closest('[data-add-app]'),card=event.target.closest('[data-app]');if(add)addApp(add.dataset.addApp);else if(card)addApp(card.dataset.app);});$('#application-library').addEventListener('dragstart',event=>{if(appFlowToolDragStart(event)){requestAnimationFrame(()=>setCompactPanel('library',false));return;}const card=event.target.closest('[data-app]');if(!card||['codex','dns','uu'].includes(card.dataset.app))return event.preventDefault();event.dataTransfer.setData('application/x-flowdesk-app',card.dataset.app);event.dataTransfer.effectAllowed='copy';requestAnimationFrame(()=>setCompactPanel('library',false));});$$('[data-add-target]').forEach(button=>button.addEventListener('click',()=>addTarget(button.dataset.addTarget)));
  $('#graph-viewport').addEventListener('dragover',event=>{event.preventDefault();event.dataTransfer.dropEffect='copy';});$('#graph-viewport').addEventListener('drop',event=>{event.preventDefault();if(appFlowToolDrop(event))return;const id=event.dataTransfer.getData('application/x-flowdesk-app');if(!id)return;const rect=$('#graph-viewport').getBoundingClientRect();addApp(id,{x:Math.max(15,(event.clientX-rect.left-state.view.x)/state.view.zoom),y:Math.max(40,(event.clientY-rect.top-state.view.y)/state.view.zoom)});});
  $('#node-layer').addEventListener('click',event=>{if(pointer?.moved)return;const input=event.target.closest('[data-target-input]');if(input){connect(input.dataset.targetInput);return;}const output=event.target.closest('[data-channel-output]');if(output){state.pending={channel:output.dataset.channelOutput,rule:output.dataset.ruleOutput||null};state.selected={kind:'channel',id:state.pending.channel};$('#connection-hint').hidden=false;renderGraph();renderInspector();showInspector();return;}const edit=event.target.closest('[data-edit-rule]');if(edit&&!state.appMode){selectRelayRule(edit.dataset.ruleChannel,edit.dataset.editRule);return;}const article=event.target.closest('[data-node]');if(article){const node=state.worldNodes.find(n=>n.id===article.dataset.node);if(node)selectNode(node);}});
  $('#graph-connections').addEventListener('click',event=>{if(event.target.dataset.edgeChannel){if(event.target.dataset.edgeRule&&!state.appMode)selectRelayRule(event.target.dataset.edgeChannel,event.target.dataset.edgeRule);else{state.selected={kind:'channel',id:event.target.dataset.edgeChannel};renderGraph();renderInspector();showInspector();}}});
  $('#node-layer').addEventListener('keydown',event=>{const article=event.target.closest('[data-node]');if(!article||event.target.closest('button'))return;const node=state.worldNodes.find(n=>n.id===article.dataset.node);if(!node)return;if(event.key==='Enter'){event.preventDefault();selectNode(node);}if(event.altKey&&['ArrowUp','ArrowDown','ArrowLeft','ArrowRight'].includes(event.key)){event.preventDefault();checkpoint();const amount=event.shiftKey?40:10;node.position.x=Math.max(0,node.position.x+(event.key==='ArrowRight'?amount:event.key==='ArrowLeft'?-amount:0));node.position.y=Math.max(0,node.position.y+(event.key==='ArrowDown'?amount:event.key==='ArrowUp'?-amount:0));setNodePosition(node.id,node.position);changed('',false);article.style.left=node.position.x+'px';article.style.top=node.position.y+'px';requestEdges();}});
  $('#graph-viewport').addEventListener('pointerdown',event=>{if(event.button!==0&&event.button!==1)return;const title=event.target.closest('.node-title');if(title&&!spaceDown&&event.button===0){const article=title.closest('[data-node]'),node=state.worldNodes.find(n=>n.id===article.dataset.node);pointer={kind:'node',node,article,startX:event.clientX,startY:event.clientY,x:node.position.x,y:node.position.y,moved:false};title.setPointerCapture(event.pointerId);event.preventDefault();}else if(spaceDown||event.button===1||event.target===event.currentTarget){pointer={kind:'pan',startX:event.clientX,startY:event.clientY,x:state.view.x,y:state.view.y,moved:false};event.currentTarget.setPointerCapture(event.pointerId);event.currentTarget.classList.add('panning');event.preventDefault();}});
  $('#graph-viewport').addEventListener('pointermove',event=>{if(pointer){const dx=event.clientX-pointer.startX,dy=event.clientY-pointer.startY;if(Math.abs(dx)+Math.abs(dy)>4&&!pointer.moved){if(pointer.kind==='node')checkpoint();pointer.moved=true;}if(pointer.kind==='node'&&pointer.moved){pointer.node.position={x:Math.max(0,pointer.x+dx/state.view.zoom),y:Math.max(0,pointer.y+dy/state.view.zoom)};pointer.article.style.left=pointer.node.position.x+'px';pointer.article.style.top=pointer.node.position.y+'px';requestEdges();}else if(pointer.kind==='pan'){state.viewAutoFit=false;state.view.x=pointer.x+dx;state.view.y=pointer.y+dy;applyView();}}if(state.pending){const output=$$('[data-channel-output]').find(e=>e.dataset.channelOutput===state.pending.channel&&(e.dataset.ruleOutput||null)===state.pending.rule);if(output){const world=$('#graph-world').getBoundingClientRect();$('#pending-edge').setAttribute('d',curve(point(output),{x:(event.clientX-world.left)/state.view.zoom,y:(event.clientY-world.top)/state.view.zoom}));}}});
  function endPointer() {if(!pointer)return;const current=pointer;if(current.kind==='node'&&current.moved){setNodePosition(current.node.id,current.node.position);changed('',false);}if(current.kind==='pan'){if(state.appMode)appFlowPersist();else{state.plan.layout.viewport={...state.view};persistLocal();}}$('#graph-viewport').classList.remove('panning');setTimeout(()=>{if(pointer===current){pointer=null;resizeCanvas();}},0);}
  $('#graph-viewport').addEventListener('pointerup',endPointer);$('#graph-viewport').addEventListener('pointercancel',endPointer);$('#graph-viewport').addEventListener('wheel',event=>{event.preventDefault();const rect=event.currentTarget.getBoundingClientRect();if(event.ctrlKey||event.metaKey)zoom(event.deltaY>0?.9:1.1,event.clientX-rect.left,event.clientY-rect.top);else{state.viewAutoFit=false;state.view.x-=event.shiftKey?event.deltaY:event.deltaX;state.view.y-=event.shiftKey?0:event.deltaY;applyView();}},{passive:false});
  $('#cancel-connection').addEventListener('click',cancelConnection);$('#zoom-in').addEventListener('click',()=>zoom(1.16));$('#zoom-out').addEventListener('click',()=>zoom(.86));$('#fit-button').addEventListener('click',overview);$('#zoom-value').addEventListener('click',overview);$('#arrange-button').addEventListener('click',()=>{if(state.appMode){state.appLayout={};appFlowPersist();renderGraph();requestAnimationFrame(fit);return;}checkpoint();state.plan.layout.nodes={};state.plan.layout.focus_nodes={};changed('已整理设计节点的位置。');requestAnimationFrame(fit);});
  $('#inspector-content').addEventListener('change',event=>{const input=event.target,c=channel(state.selected.id),t=target(state.selected.id);if(input.dataset.channelField&&c){checkpoint();c[input.dataset.channelField]=input.dataset.channelField==='listen_port'?Number(input.value):input.value;changed('已修改通道草稿；尚未应用到运行入口。');}else if(input.dataset.targetField&&t){checkpoint();const key=input.dataset.targetField;t[key]=key==='port'?Number(input.value):key==='interface_index'?(input.value?Number(input.value):undefined):input.value;if(key==='type'){if(t.type!=='direct')delete t.interface_index;if(!['http','socks5'].includes(t.type)){delete t.host;delete t.port;}else{t.host||='127.0.0.1';t.port||=0;}}changed('已修改出口草稿；需重新预览验证。');}else if(input.dataset.ruleDomains&&c){checkpoint();const rule=c.rules.find(r=>r.id===input.dataset.ruleDomains);if(rule)rule.domains=input.value.split(/[\n,]+/).map(v=>v.trim()).filter(Boolean);changed('已修改这些网站的匹配范围；还需预览并应用。');}else if(input.dataset.ruleTarget&&c){checkpoint();const rule=c.rules.find(r=>r.id===input.dataset.ruleTarget);if(rule)rule.target=input.value;changed('已修改这些网站的连接方式；还需预览并应用。');}else if(input.id==='dns-overrides'){const mappings={};try{input.value.split('\n').filter(v=>v.trim()).forEach(line=>{const index=line.indexOf('=');if(index<1)throw new Error('映射格式为 精确域名 = IP，每行一项。');const host=line.slice(0,index).trim(),ip=line.slice(index+1).trim();if(!host||!ip||host.includes('*'))throw new Error('映射需要精确域名与 IP，不支持通配符。');mappings[host]=ip;});checkpoint();state.plan.dns_overrides=mappings;changed('已编辑本中继的显式解析映射；未修改系统 hosts。');}catch(error){toast(error.message,true);}}});
  $('#inspector-content').addEventListener('click',event=>{if(event.target.closest('[data-open-app-connections]')){const appId=channel(state.selected.id)?.app_id;if(!state.appMode)$('#flow-mode-toggle').click();if(appFlowApps().some(app=>app.id===appId))appFlowAdd(appId);return;}const select=event.target.closest('[data-select-channel]'),remove=event.target.closest('[data-remove-rule]'),mapping=event.target.closest('[data-add-dns-host]');if(select){state.selected={kind:'channel',id:select.dataset.selectChannel};renderGraph();renderInspector();showInspector();return;}const c=channel(state.selected.id);if(remove&&c){checkpoint();c.rules=c.rules.filter(r=>r.id!==remove.dataset.removeRule);changed('已从设计中删除规则。');}else if(event.target.closest('#add-rule-button')&&c){checkpoint();c.rules.push({id:ids('rule'),domains:[],target:state.plan.targets.find(t=>['http','socks5'].includes(t.type))?.id||c.default_target});changed('已添加网站例外；先填写网站，再选择它们的连接方式。');}else if(event.target.closest('#remove-channel-button')&&c){checkpoint();state.plan.channels=state.plan.channels.filter(item=>item.id!==c.id);state.selected=state.plan.channels[0]?{kind:'channel',id:state.plan.channels[0].id}:{kind:'context',id:'dns'};changed('已从设计方案移除通道；当前运行入口仍按原方案处理，需重新预览。');}else if(event.target.closest('#probe-button'))probe();else if(event.target.closest('#resolve-button'))resolve();else if(mapping){checkpoint();state.plan.dns_overrides[mapping.dataset.addDnsHost]=mapping.dataset.addDnsIp;changed('已把本次观察地址显式加入方案草稿；没有修改系统 hosts。');}});
  $('#activity-list').addEventListener('click',event=>{const button=event.target.closest('[data-event-rule]');if(!button)return;const c=channel(button.dataset.eventChannel);if(!c)return toast('此事件通道不在当前草稿中，请核对运行方案。',true);const direct=state.plan.targets.find(t=>t.type==='direct');if(!direct)return toast('先添加直连出口。',true);checkpoint();c.rules.unshift({id:ids('rule'),domains:[button.dataset.eventRule],target:direct.id});state.selected={kind:'channel',id:c.id};changed(`已将观察到的 ${button.dataset.eventRule} 加入该通道的直连草稿规则；需预览后应用。`);});
  document.addEventListener('click',async event=>{const button=event.target.closest('[data-copy]');if(!button)return;try{await navigator.clipboard.writeText(button.dataset.copy);toast('已复制本地入口；需要在支持的应用中显式使用。');}catch(_){toast(`请复制：${button.dataset.copy}`);}});
  $$('[data-dock]').forEach(button=>button.addEventListener('click',()=>switchDock(button.dataset.dock)));$('#expand-dock').addEventListener('click',()=>{const expanded=$('.workbench').classList.toggle('dock-expanded');$('#expand-dock').setAttribute('aria-label',expanded?'收起活动面板':'展开活动面板');requestEdges();});
  $('#system-preview-button').addEventListener('click',systemPreview);$('#system-preview-content').addEventListener('change',event=>{if(event.target.id==='system-consent')$('#system-apply-button').disabled=state.systemPreview?.allowed!==true||!event.target.checked;});$('#system-apply-button').addEventListener('click',systemApply);$('#system-confirm-button').addEventListener('click',()=>systemAction('confirm'));$('#system-restore-button').addEventListener('click',()=>systemAction('restore'));
  document.addEventListener('keydown',event=>{if(state.workspace!=='routing')return;const editing=/INPUT|TEXTAREA|SELECT/.test(event.target.tagName);if(event.key==='Escape'){cancelConnection();closeCompactPanels(true);}if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='s'){event.preventDefault();if(state.appMode)appFlowAction('save');else save();}if(editing)return;if(event.code==='Space'&&!event.target.closest('button,a,summary,[role=button]')){spaceDown=true;event.preventDefault();}if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='z'){if(state.appMode)return;event.preventDefault();const previous=state.undo.pop();if(previous){state.plan=previous;changed('已撤销一次方案编辑。');}}if(event.key==='0')overview();if(event.key==='+'||event.key==='=')zoom(1.12);if(event.key==='-')zoom(.89);});document.addEventListener('keyup',event=>{if(event.code==='Space')spaceDown=false;});window.addEventListener('blur',()=>{spaceDown=false;endPointer();});new ResizeObserver(resizeCanvas).observe($('#graph-viewport'));

  async function poll() {
    if(polling||state.busy||location.protocol==='file:')return;polling=true;
    try{if(!state.connected){await refresh(false);state.eventCursor=0;state.eventKeys.clear();state.events=[];activity('本机服务已重新连接；保留当前草稿，没有重发修改请求。','本机观察');}
      for(let batch=0;batch<4;batch++){const data=await api(`/api/events?after_id=${state.eventCursor}`);if(data.runtime)ingest({runtime:data.runtime});const events=Array.isArray(data)?data:data.events||[];events.forEach(event=>{if(typeof event.id==='number')state.eventCursor=Math.max(state.eventCursor,event.id);const key=event.id||JSON.stringify([event.time,event.host,event.port,event.channel_id,event.target_id,event.stage,event.status,event.bytes]);if(!state.eventKeys.has(key)){state.eventKeys.add(key);state.events.push(event);}});if(events.length<200)break;}
      if(state.events.length>300)state.events=state.events.slice(-300);await refresh(false);renderHeader();renderActivity();renderRuntime();if(!state.appMode&&!pointer&&state.relayGraphSignature!==relayViewSignature()){renderGraph();if(!document.activeElement?.closest('#inspector-content'))renderInspector();}
    }catch(error){if(state.connected)activity('本机服务连接中断；保留草稿并仅尝试只读重连。','需处理');state.connected=false;renderHeader();if(!state.appMode&&!pointer){renderGraph();if(!document.activeElement?.closest('#inspector-content'))renderInspector();}}finally{polling=false;}
  }
  async function init() {
    let local=null;try{const raw=localStorage.getItem('flowdesk.plan.v1');if(raw){const stored=JSON.parse(raw);local=normalizePlan(stored.plan||stored);state.plan=local;state.dirty=Boolean(stored.dirty);}}catch(_){}
    $('.main-grid').classList.toggle('compact',state.compact);syncCompactPanels();renderAll();activity('设计工作台已打开。方案、观察、中继和真实应用证据分别展示。');requestAnimationFrame(()=>requestAnimationFrame(fit));
    if(location.protocol==='file:'){renderHeader();return;}
    try{const data=await refresh(false),server=normalizePlan(data.plan);if((local&&JSON.stringify(local)!==JSON.stringify(server))||state.dirty){state.recoveredDraft=true;state.dirty=true;activity('已恢复本地差异草稿；没有用服务器方案覆盖，可明确选择恢复服务器方案。');}else state.plan=server;
      if(state.selected.kind==='channel'&&!channel(state.selected.id))state.selected=state.plan.channels[0]?{kind:'channel',id:state.plan.channels[0].id}:{kind:'context',id:'dns'};renderAll();activity('已读取本机保存状态；不会自动修改代理或应用。','本机观察');requestAnimationFrame(fit);
    }catch(error){state.connected=false;renderHeader();toast('本机服务未连接，仍可编辑和导出方案。',true);}
    setInterval(poll,2500);setInterval(renderSystem,1000);
  }

  $('#restore-server-plan').addEventListener('click',()=>{if(!state.serverPlan)return;checkpoint();state.plan=clone(state.serverPlan);state.dirty=false;state.recoveredDraft=false;persistLocal();const first=state.plan.channels[0];state.selected=first?{kind:'channel',id:first.id}:{kind:'context',id:'dns'};renderAll();activity('已明确恢复服务器保存方案；原草稿可用 Ctrl+Z 撤销恢复。');fit();});
  $('#toggle-library').addEventListener('click',()=>setCompactPanel('library',!$('.main-grid').classList.contains('library-open'),true));
  $('#toggle-inspector').addEventListener('click',()=>setCompactPanel('inspector',!$('.main-grid').classList.contains('inspector-open'),true));
  $('#close-library').addEventListener('click',()=>setCompactPanel('library',false,true));
  $('#close-inspector').addEventListener('click',()=>setCompactPanel('inspector',false,true));
  $('#compact-panel-backdrop').addEventListener('click',()=>closeCompactPanels(true));
  $('#focus-view').addEventListener('click',()=>{state.focusMode=!state.focusMode;renderGraph();requestAnimationFrame(fit);});
  $('#shutdown-button').addEventListener('click',()=>{if(!confirm('关闭网页不会退出后台。现在退出后台服务？本工具将先尝试恢复原系统代理，再停止本地入口；使用这些入口的应用连接会断开。'))return;task($('#shutdown-button'),async()=>{const result=await api('/api/shutdown','POST',{});state.connected=false;state.runtime={running:false,channels:[]};renderAll();toast('后台退出请求已返回。此网页可关闭；要再运行请重新启动程序。');activity('已请求退出本工具后台；不是停止 v2rayN 或 Codex。','中继状态');});});
  $$('[data-workspace]').forEach(button=>button.addEventListener('click',()=>switchWorkspace(button.dataset.workspace)));
  $('#catalog-refresh-button').addEventListener('click',()=>refreshCatalog(true));
  $('#catalog-add-button').addEventListener('click',showCatalogAdd);
  $('#catalog-pick-executable').addEventListener('click',catalogPickExecutable);
  $('#catalog-add-form').addEventListener('submit',catalogAddSubmit);
  $('#catalog-add-dialog').addEventListener('cancel',event=>{if(state.catalogMutationBusy)event.preventDefault();});
  $('#catalog-search').addEventListener('input',renderCatalog);
  $('#catalog-running-only').addEventListener('change',renderCatalog);
  $('#catalog-app-list').addEventListener('click',event=>{const button=event.target.closest('[data-catalog-app]');if(button){state.catalogSelected=button.dataset.catalogApp;state.profileResult=null;renderCatalog();$('#catalog-detail').scrollTop=0;}});
  $('#catalog-layers').addEventListener('click',event=>{if(event.target.closest('[data-catalog-layer-route]')){switchWorkspace('routing');$('.system-access').open=true;showInspector();toast('选择已经运行的通道，再预览当前用户系统代理接入范围。');}});
  $('#catalog-detail').addEventListener('click',event=>{if(event.target.closest('[data-catalog-remove]')){catalogRemoveRegistration();return;}const jump=event.target.closest('[data-catalog-jump]');if(jump){const section=$('[data-catalog-section="'+jump.dataset.catalogJump+'"]');if(section){if(section.tagName==='DETAILS')section.open=true;section.scrollIntoView({block:'start',behavior:'smooth'});}return;}const resource=event.target.closest('[data-catalog-resource]');if(resource){catalogResource(resource);return;}if(event.target.closest('#catalog-profile-preview'))catalogProfile();else if(event.target.closest('[data-catalog-routing]')){switchWorkspace('routing');if(state.appMode)appFlowAdd(catalogApp()?.id);toast(state.appMode?'连接到入口后，在右侧保存连接设置并启动。':'接线后预览并启动专属入口，再显式配置支持代理的应用。');}});
  $('#catalog-detail').addEventListener('input',event=>{const app=catalogApp();if(!app)return;const draft=state.catalogDrafts[app.id]??={};if(event.target.id==='catalog-profile-proxy')draft.proxy_url=event.target.value;});
  $('#catalog-detail').addEventListener('change',event=>{const app=catalogApp();if(!app||event.target.id!=='catalog-profile-mode')return;const draft=state.catalogDrafts[app.id]??={};draft.mode=event.target.value;$('#catalog-profile-proxy-field').hidden=draft.mode==='clear_environment';const mode=(app.launch_profile?.modes||[]).find(item=>item.id===draft.mode);$('#catalog-profile-mode-notice').textContent=mode?.notice||'仅影响新启动的进程，软件仍可能使用自己的代理设置。';});
  $('#catalog-profile-download').addEventListener('click',()=>{if(!state.profileResult)return;download(state.profileResult.filename||'flowdesk-launch.ps1',state.profileResult.content,state.profileResult.mime||'text/plain;charset=utf-8');toast('脚本已下载；本次没有执行或重启软件。');});
  document.addEventListener('flowdesk:add-app',()=>showCatalogAdd());
  $('#application-library').addEventListener('click',event=>{if(event.target.closest('[data-flow-add]'))showCatalogAdd();appFlowToolClick(event);});
  $('#application-library').addEventListener('keydown',appFlowToolKeydown);
  $('#inspector-content').addEventListener('click',appFlowInspectorClick);
  $('#inspector-content').addEventListener('input',event=>{if(event.target.id==='flow-workflow-url')appFlowUrlInput(event.target.value);});
  $('#inspector-content').addEventListener('change',event=>{if(state.appMode&&event.target.id==='flow-destination'){const c=channel(state.selected.id);if(c){state.appDraftTargets[c.app_id]=event.target.value;renderGraph();renderInspector();}}});
  $('#flow-mode-toggle').addEventListener('click',()=>{state.appMode=!state.appMode;$('.workbench').classList.toggle('app-flow-active',state.appMode&&state.workspace==='routing');$('.main-grid').classList.toggle('app-connection-mode',state.appMode);$('.routing-workspace').classList.toggle('app-connection-mode',state.appMode);$('#flow-mode-toggle').textContent=state.appMode?'高级中继规则':'返回应用连接';state.selected={kind:'channel',id:state.appMode?appFlowChannels()[0]?.id:state.plan.channels[0]?.id};renderAll();requestAnimationFrame(fit);if(state.appMode)appFlowLoad();});
  document.addEventListener('flowdesk:catalog-mutated',async event=>{state.appFlowSignature=null;if(state.appMode)state.appPendingAdd=event.detail?.app_id;await appFlowLoad();});
  try{const saved=JSON.parse(localStorage.getItem('flowdesk.app-canvas.v1')||'{}');if(Array.isArray(saved.apps))state.appScene=saved.apps.filter(id=>typeof id==='string').slice(0,256);if(Array.isArray(saved.tools))state.appToolScene=saved.tools.filter(id=>typeof id==='string').slice(0,256);if(saved.layout&&typeof saved.layout==='object')Object.entries(saved.layout).slice(0,512).forEach(([id,point])=>{if(Number.isFinite(point?.x)&&Number.isFinite(point?.y))state.appLayout[id]={x:Math.max(0,point.x),y:Math.max(0,point.y)};});}catch(_){}
  switchWorkspace('routing');
  init();
})();
