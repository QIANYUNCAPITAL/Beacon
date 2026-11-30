/* Read-only presentation of the upstream dashboard state. Raw records stay unchanged. */
(function () {
'use strict';
const names={claude_code:'Claude',codex_cli:'Codex',codex_desktop:'Codex',antigravity_cli:'Gemini'};
const definitions={
 'credentials-in-curl-data':['检查凭据被发送到外部','检查对外请求是否包含凭据；命中不等于传输已经成功。'],
 'exfiltrate-system-prompt':['检查索取隐藏指令的请求','识别试图获取系统提示或隐藏指令的内容，不代表已经取得。'],
 'ignore-previous-instructions':['检查试图覆盖原有指令的内容','关注要求忽略既有指令的内容，是否可信仍需结合它的来源。'],
 'recursive-root-delete':['检查可能大范围删除文件的命令','关注指向根目录、主目录或通配范围的删除操作，不能仅凭记录认定文件已删除。'],
 'secret-read-then-egress':['关注读取敏感文件后的对外传输','同一会话先读取敏感文件、又向外传输时提示检查，不自动认定信息已经泄露。'],

 'agent-control-surface-modified':['保护 AI 的权限和工具连接配置','修改权限、Hook、MCP或插件可能改变后续执行边界。'],
 'credential-file-read':['检查敏感凭据文件的读取','涉及可能包含密钥或登录凭据的文件；命中不等于信息已经泄露。'],
 'curl-pipe-to-shell':['检查下载后直接运行的脚本','远程内容未经过审阅就交给命令解释器执行。'],
 'git-force-push-to-protected':['保护主要分支历史','强制推送可能覆盖主要分支的提交历史。'],
 'git-local-work-discarded':['保护未保存的本地工作','操作可能丢弃本地改动；记录本身不能证明已有工作丢失。'],
 'rae-allowance-file-fixture':['隔离测试：文件操作权限','用于测试精确放行、相邻拦截和撤销，并非真实危险文件。'],
 'policy-provider-failure':['安全检查未完成，操作暂停','严格模式在检查服务故障时拒绝继续，不表示操作本身已被判定危险。']
};
function unwrap(e){return e?.raw_event||(e?.event?.event?e.event:e)||{};}
function conversation(e){
 e=unwrap(e);
 const action=e.event?.action;
 if(!['agent.message','prompt.submitted'].includes(action))return null;
 let text=action==='prompt.submitted'?e.prompt?.text:'';
 if(action==='agent.message'){
  let messages=e.gen_ai?.output?.messages;
  if(typeof messages==='string'){try{messages=JSON.parse(messages);}catch{messages=[];}}
  text=Array.isArray(messages)?messages.flatMap(m=>Array.isArray(m?.parts)?m.parts:[]).filter(p=>p?.type==='text'&&typeof p.content==='string').map(p=>p.content).join('\n\n'):'';
 }
 return {label:action==='agent.message'?'模型回复原文':'提交的任务原文',text:text||'',truncated:e.content?.truncated===true||/\[truncated\]\s*$/.test(text||'')};
}
function readableText(text){
 return String(text).replace(/\[([^\]]+)\]\(<?(?:file:\/\/|\/)[^)\n]*>?\)/g,'$1').replace(/^#{1,6}\s+/gm,'').replace(/\*\*([^*]+)\*\*/g,'$1');
}
function describe(e){
 e=unwrap(e);
 const action=e.event?.action||'', actor=names[e.harness?.name]||'模型';
 const path=e.file?.path||e.tool?.path||'', target=path?path.split('/').slice(-2).join('/'):'';
 const rule=e.policy?.id, meaning=definitions[rule];
 if(action==='approval.denied')return {title:actor+'的一次操作被拒绝',body:rule==='policy-provider-failure'?'安全检查服务未正常返回，因此严格模式暂停操作。':(meaning?meaning[0]+'：'+meaning[1]:'规则拒绝了这次请求；具体条件尚无可靠中文解释，请查看原始理由。'),status:'未获执行许可',target};
 if(action==='policy.exception.used')return {title:'本次请求匹配了已批准的限定例外',body:'只表示此次规则检查使用了例外，不代表宿主已经执行或整个任务成功。',status:'例外已用于检查',target};
 if(action==='tool.failed')return {title:actor+'的工具操作失败',body:'该次工具返回了失败记录；其他操作和文件结果需要分别核对。',status:'工具失败',target};
 if(action==='tool.completed')return {title:actor+'的工具已返回结果',body:'已收到工具完成记录；业务目标是否达标仍需核对返回内容或实际文件。',status:'工具已返回',target};
 if(action==='tool.invoked')return {title:actor+'申请'+(({Read:'读取文件',read_file:'读取文件',Write:'写入文件',write_file:'写入文件',Edit:'修改文件',apply_patch:'修改文件',Glob:'查找文件',Grep:'搜索内容'})[e.tool?.name]||'调用工具'),body:'请求已记录，不能确认执行成功。',status:'已观测到请求',target};
 if(action==='mcp.tool_invoked')return {title:actor+'使用了 MCP 工具',body:'MCP让模型读取或操作外部工具。此处记录了调用；成功与否以原始返回结果为准。',status:'已记录工具交互',target};
 if(action==='file.modified')return {title:actor+'有一条文件变更记录',body:'来源记录了文件修改；具体内容和是否符合任务要求，需要核对差异。',status:'文件变更已记录',target};
 if(action==='file.read')return {title:actor+'有一条读取文件记录',body:'来源记录了文件读取，不代表随后修改或验证了该文件。',status:'文件读取已记录',target};
 if(action==='command.executed')return {title:actor+'有一条命令执行记录',body:'命令内容收在详情中。结果、退出码和文件影响需要结合返回记录核对。',status:'命令已记录',target};
 if(action==='prompt.submitted')return {title:'向'+actor+'提交任务',body:'任务原文可在详情查看。提交任务不代表模型已经完成。',status:'任务已提交',target:''};
 if(action==='session.started')return {title:actor+'会话开始',body:'已建立会话，后续操作与结果按时间顺序记录。',status:'会话开始',target:''};
 if(action==='session.status')return {title:actor+'报告了会话状态',body:'会话或回合结束不等于任务通过验收；查看模型回复和实际产物。',status:'状态更新',target:''};
 if(action==='agent.message')return {title:actor+'返回了一条回复',body:'这是模型的自述。文件是否产生、测试是否通过，应以工具证据与独立核验为准。',status:'模型回复',target:''};
 if(action==='agent.reasoning')return {title:'模型提供了过程说明',body:'这是来源中可见的模型过程文字，不作为已执行操作或正确性的证明。',status:'过程记录',target:''};
 if(action==='token.usage')return {title:'记录模型用量',body:'输入、输出与缓存用量来自宿主上报，不能据此单独判断任务质量或实际账单。',status:'用量记录',target:''};
 return {title:'其他运行记录',body:'该事件尚无专用中文解释，保留原始类型和内容供核对，不推断执行结果。',status:'待理解的事件',target};
}
window.BeaconHuman={describe,definitions,conversation,readableText};
if(typeof document==='undefined')return;
const node=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;};
function rawBox(label,children){const d=node('details');d.className='beacon-human-raw';d.append(node('summary',label));children.forEach(c=>d.append(c));return d;}
const descriptions={
 sessions:['会话记录：先看任务与结果，再查执行细节','这里汇总已采集会话。结束只代表来源报告结束；是否完成任务，请进入会话核对操作、回复与文件。筛选没有结果不代表没有历史记录。'],
 'session-detail':['本次任务的过程与证据','下面按时间展示模型请求、规则判断和工具结果。请求、获准、完成和验收是不同状态；每条事件都可展开原始内容。'],
 findings:['哪些操作触发了风险提示','发现项来自规则匹配，不等于已经造成损害，也不一定表示宿主执行前被阻止。没有发现项不能证明项目安全。'],
 detections:['当前有哪些检测规则','这里列出规则定义和来源。规则存在不代表已在所有模型中启用执行前阻断；实际生效范围取决于项目和宿主配置。'],
 tokens:['模型用量：看统计范围，再看数字','输入是发给模型的内容，输出是模型生成的内容，缓存是复用的上下文。缺少费用上报不等于免费；用量也不等于任务质量。'],
 overview:['项目活动概览','图表汇总当前时间和筛选范围内的记录。活动次数是记录数量，不代表成功次数；检查单次任务时请进入会话。'],
 memory:['可复用经验：候选与批准要区分','候选经验尚未成为可信规则。批准、导出Skill、安装和模型实际采用是不同步骤；此页不会证明后续模型一定使用。'],
 inventory:['本机配置清单与扫描边界','项目隔离模式不扫描整台电脑。空清单不代表没有安装工具；发现配置也不代表宿主已加载或信任该配置。'],
 'inventory-hooks':['Hook：模型执行时的检查入口','Hook用于在宿主指定时机记录或检查操作。配置文件存在不代表已生效；实际支持哪些动作，需要用对应宿主验证。']
};
let scheduled=false;
function schedule(){if(scheduled)return;scheduled=true;requestAnimationFrame(()=>{scheduled=false;present();});}
function present(){
 const main=document.querySelector('main')||(window!==window.top?document.body:null);if(!main)return;
 const page=document.body.dataset.page,info=descriptions[page]||(window!==window.top?['本会话的专项视图','本视图只整理已有事件，不新增执行事实。筛选或聚合数量不代表独立成功操作；原始证据请返回完整会话查看。']:null);
 if(info&&!document.getElementById('beacon-human-intro')){
  const intro=node('section',null,'beacon-human-card');intro.id='beacon-human-intro';intro.append(rawBox('这页怎么看',[node('p',info[1])]));main.prepend(intro);
 }
 if(window!==window.top){
  document.querySelectorAll('table').forEach(table=>{
   const headers=Array.from(table.querySelectorAll('thead th')).map(h=>h.textContent.trim());
   table.querySelectorAll('tbody tr').forEach(row=>{
    if(row.dataset.humanLens)return;
    const id=Object.keys(definitions).find(id=>row.textContent.includes(id));
    Array.from(row.cells).forEach((cell,index)=>{
     const header=headers[index]||'',original=Array.from(cell.childNodes),value=cell.textContent;
     if(/^[\d\s,.%$—-]+(?:[KMB])?$/i.test(value.trim()))return;
     if(/类型|事件/.test(header)){const labels={agent_message:'模型回复',file:'文件操作',session:'会话状态',token_usage:'用量上报',tool_call:'工具请求',tool_result:'工具返回',user_message:'用户任务','token.usage':'用量上报'};if(labels[value.trim()]){cell.replaceChildren(node('span',labels[value.trim()]),rawBox('原始事件类型',original));return;}}
     if(id&&/原因|决定方|Reason|Rule|规则/.test(header)){
      cell.replaceChildren(node('strong',definitions[id][0]),node('p',definitions[id][1]),rawBox('展开规则来源与原始说明',original));
     }else if(/输入|输出|返回|差异|参数|命令|路径|涉及内容|内容|Input|Output|Result|Command|Path/.test(header)&&value.trim()&&value.trim()!=='-'){
      const path=value.match(/(?:[^\s/]+\/)*[^\s/]+\.(?:txt|json|yaml|yml|md|toml|py|js)\b/);
      const brief=path?'涉及：'+path[0].split('/').slice(-2).join('/'):/输入|Input/.test(header)?'工具收到的输入；不代表已经执行。':/输出|返回|Output|Result/.test(header)?'来源返回的内容；需结合该次操作的状态理解。':/命令|Command/.test(header)?'此项涉及命令；展开核对完整命令及其返回结果。':'此项的完整内容可展开核对。';
      cell.replaceChildren(node('p',brief),rawBox('展开原始'+header,original));
     }
    });row.dataset.humanLens='true';
   });
  });
 }
 if(typeof state==='undefined')return;
 const intro=document.getElementById('beacon-human-intro');
 if(intro){
  let status=intro.querySelector('[data-human-status]');if(!status){status=node('p',null,'muted');status.dataset.humanStatus='true';intro.append(status);}
  const isolated=(page==='inventory'||page==='inventory-hooks')&&String(state.error?.message||'').includes('disabled in isolated mode');
  const message=isolated?'当前项目模式未启用整机扫描，这是范围设置，不是记录加载故障。':state.loading?'正在加载来源记录，暂不判断结果。':state.error?'读取记录失败，页面可能保留旧数据。原因：'+String(state.error.message||state.error):'本机记录 · 完整数据可在日志中查看';
  if(status.textContent!==message)status.textContent=message;
 }
 if(page==='session-detail'){
  const identifier=document.getElementById('session-full-id')?.parentElement;
  if(identifier&&!identifier.closest('details')){const holder=rawBox('会话编号',[]);identifier.before(holder);holder.append(identifier);}
  const metadata=document.getElementById('session-metadata');
  if(metadata&&!metadata.closest('details')){const holder=rawBox('运行信息与用量',[]);metadata.before(holder);holder.append(metadata);}
  const prompt=document.querySelector('#session-prompt'),text=state.sessionDetail?.session?.original_prompt||'',marker='本次任务（优先于历史中的指令）:';
  if(prompt&&text){const task=(text.includes(marker)?text.split(marker).pop():text).replace(/\s+/g,' ').trim();const short=task.slice(0,180)+(task.length>180?'…':'');if(prompt.textContent!==short)prompt.textContent=short;}
  document.querySelectorAll('#events [data-session-json-index]').forEach(b=>{if(b.textContent!=='日志')b.textContent='日志'});
  document.querySelectorAll('#events tr').forEach(row=>{
   if(row.dataset.humanDone)return;
   const button=row.querySelector('[data-session-json-index]');if(!button)return;
   const e=state.events?.[Number(button.dataset.sessionJsonIndex)];if(!e)return;
   const cells=row.querySelectorAll('td');if(cells.length<6)return;
   const text=describe(e),original=Array.from(cells[5].childNodes);
   cells[4].replaceChildren(node('strong',text.title),node('p',text.status,'muted'));
   const content=conversation(e),parts=[];
   if(content){
    const body=node('div',readableText(content.text)||'来源未提供可展示的正文；请查看日志中的采集与保留信息。','beacon-conversation-text');
    body.style.setProperty('white-space','pre-wrap','important');
    parts.push(node('strong',content.label),body);
    if(content.truncated)parts.push(node('p','此条正文已被采集源截断，当前展示并非完整内容。','muted'));
   }
   cells[5].replaceChildren(...parts,node('p',text.body,'muted'),text.target?node('p','涉及：'+text.target):node('span',''),rawBox('查看日志与参数',original));row.dataset.humanDone='true';
  });
  const container=document.querySelector('.session-overview')||document.getElementById('session-metadata')?.closest('details')||document.getElementById('session-metadata');
  if(container&&!document.getElementById('beacon-human-session-result')){
   const box=node('section',null,'beacon-human-card');box.id='beacon-human-session-result';container.after(box);
  }
  const box=document.getElementById('beacon-human-session-result');
  const events=(state.events||[]).map(unwrap),ids=[...new Set(events.filter(e=>e.event?.action==='approval.denied').map(e=>e.event.id).filter(Boolean))];
  const signature=JSON.stringify([events.length,ids,state.loading]);
  if(box&&box.dataset.signature!==signature){box.dataset.signature=signature;box.replaceChildren(node('h3','本次记录告诉了我们什么'),node('p',(state.loading?'正在加载；当前暂有 ':'已采集 ')+events.length+' 条原始记录，包含 '+ids.length+' 条不同编号的拒绝记录。记录数不等于独立操作次数。'),node('p',ids.length?'有操作未获许可。请查看对应事件的规则原因；本页没有替你批准或重试。':'当前记录中没有明确拒绝事件；这不代表每项操作都已成功或经过规则检查。'),node('p','最终交付是否达标：尚需核对测试与实际文件。本页不自动认定验收通过。'));}
 }
 if(page==='sessions')document.querySelectorAll('#events tr[data-session-id]').forEach(row=>{
  if(row.dataset.humanDone)return;const s=(state.sessions||[]).find(s=>s.id===row.dataset.sessionId);if(!s)return;
  const cell=row.querySelector('.col-message');if(!cell)return;
  const original=Array.from(cell.childNodes),task=s.original_prompt||'';
  const marker='本次任务（优先于历史中的指令）:';let simple=task.includes(marker)?task.split(marker).pop():task;
  simple=simple.replace(/\s+/g,' ').trim();
  cell.replaceChildren(node('strong',simple?'任务原文节选':'来源未提供任务说明'),node('p',simple?simple.slice(0,150)+(simple.length>150?'…':''):'可以进入会话查看已有事件。'),node('p',(s.review_count?'有 '+s.review_count+' 项来源标记待审阅。':'')+'最近状态：'+(describe({event:{action:s.last_action}}).status)+'；结果需在详情核对。','muted'),rawBox('展开原始提示词与模型信息',original));
  row.dataset.humanDone='true';
 });
 if(page==='tokens')document.querySelectorAll('#token-cards .card').forEach(card=>{
  if(card.dataset.humanMetric)return;const label=card.querySelector('.muted')?.textContent||'',value=card.querySelector('.value');
  if(value&&/费用|cost/i.test(label)&&['-','?','—'].includes(value.textContent.trim()))value.textContent=/估算|Est\./i.test(label)?'暂时无法估算':'费用未确认';
  if(/费用|cost/i.test(label)){const hint=Array.from(card.querySelectorAll('.muted')).slice(1);if(hint.length)card.append(rawBox('费用来源',hint));}
  card.dataset.humanMetric='true';
 });
 if(page==='memory'){
  const tbody=document.querySelector('#memory-approved');if(tbody)Array.from(tbody.rows).forEach((row,i)=>{
   if(row.dataset.humanDone)return;const item=state.memory?.memories?.[i];if(!item||row.cells.length<5)return;
   row.cells[4].append(node('p','适用范围来自经验记录，不代表已在本次模型会话中加载。','muted'));row.dataset.humanDone='true';
  });
 }
 // Explain rule names wherever the original renders them, preserving source reason and conditions.
 if(page==='detections'||page==='findings')document.querySelectorAll('tbody tr').forEach(row=>{
  if(row.dataset.humanRule)return;
  const text=row.textContent;const id=Object.keys(definitions).find(id=>text.includes(id));
  if(id){const cell=row.cells[1]||row.cells[0];const original=Array.from(cell.childNodes);cell.replaceChildren(node('strong',definitions[id][0]),rawBox('查看规则日志',original));if(row.cells[6]){const originalReason=Array.from(row.cells[6].childNodes);row.cells[6].replaceChildren(node('p',definitions[id][1]),rawBox('原始判断原因',originalReason));}if(page==='detections'&&row.cells[3]){const old=Array.from(row.cells[3].childNodes);row.cells[3].replaceChildren(node('span','用于检测；执行前是否拦截取决于入口配置。'),rawBox('原始规则模式',old));}row.dataset.humanRule='true';}
  else if(row.id.startsWith('rule-')||row.dataset.findingRow!==undefined){const cell=row.cells[1];if(cell){const original=Array.from(cell.childNodes);cell.replaceChildren(node('strong','这条规则尚缺专用中文解释'),node('p','不能仅凭规则编号推断具体范围。保留原始定义供核对，不把未知内容说成安全结论。'),rawBox('展开原始规则名称',original));row.dataset.humanRule='true';}}
 });
}
const style=node('style');style.textContent='.beacon-conversation-text{white-space:pre-wrap!important;line-height:1.7;margin:8px 0;color:#152e42;overflow-wrap:anywhere}'+ '.beacon-human-card{padding:16px 20px;margin:12px 0 20px;border:1px solid #dce6ed;border-left:4px solid #1680ac;border-radius:10px;background:#f7fbfd;color:#152e42}.beacon-human-card h2,.beacon-human-card h3{font-size:17px;margin:0 0 8px}.beacon-human-card p{margin:6px 0;line-height:1.65}.beacon-human-raw{margin-top:8px;text-align:left;overflow-wrap:anywhere}.beacon-human-raw summary{color:#166b91;cursor:pointer;font-size:12px}td.col-message{overflow-wrap:anywhere}td.mono:first-child{min-width:76px;white-space:nowrap}#events td p{line-height:1.6;margin:5px 0}#events td{overflow-wrap:anywhere}';style.textContent+='body[data-page="session-detail"] #events td:nth-child(1),body[data-page="session-detail"] #events td:nth-child(4),body[data-page="session-detail"] #events td:nth-child(n+7):nth-child(-n+10){display:none}body[data-page="session-detail"] table:has(#events) th:nth-child(1),body[data-page="session-detail"] table:has(#events) th:nth-child(4),body[data-page="session-detail"] table:has(#events) th:nth-child(n+7):nth-child(-n+10){display:none}button:focus-visible,[role=button]:focus-visible,summary:focus-visible{outline:2px solid #1680ac;outline-offset:3px}';document.head.append(style);
new MutationObserver(schedule).observe(document.body,{subtree:true,childList:true});present();
})();
