/* Section-level reading aid. No model requests, state transitions, or log mutation. */
(function(){
'use strict';
const help={
 'Agent Activity':['代理活动','找到要看的任务，进入会话查看经过和结果。'],
 'Agent activity analytics':['活动概览','先看有哪些任务需要关注，再查看对应会话。'],
 'Token usage analytics':['模型用量','查看当前时间范围的用量；估算费用不是实际账单。'],
 'Cross-Harness Memory':['项目经验','查看哪些经验已批准，哪些还在等待审阅。'],
 'Agent Inventory':['配置清单','只展示当前允许扫描的配置；未扫描的内容不会猜测补齐。'],
 'Endpoint':['记录来源','记录保存在本机；打开日志可查完整路径和更新时间。'],
 'Learning Store':['经验库状态','查看候选、已批准经验与评估结果；数量不代表模型已经采用。'],
 'Evaluations':['经验评估','这里是评估记录。评分只反映该次评估，不代替你对经验适用性的判断。'],
 'Candidates':['待审经验','这些经验还在候选阶段，确认适用范围后才能批准使用。'],
 'Approved Memory':['已批准经验','先看经验用途和适用条件；批准不代表每次模型都会自动读取。'],
 'Token Totals':['用量汇总','这是当前筛选范围的上报用量，不是实际账单。'],
 'Token throughput':['用量随时间变化','看模型在哪些时段消耗较多；高峰不表示任务做得更好。'],
 'Token split':['用量组成','区分新输入、缓存与模型输出，避免把不同用量混为一项。'],
 'Context Window Utilization':['上下文占用','显示对话占模型可用上下文的比例；缺少容量信息时不猜测。'],
 'By Model':['按模型查看','比较各模型的上报用量；未标明型号的记录单独保留。'],
 'By Session':['按会话查看','找到用量较多的会话，点击查看其任务和过程。'],
 'By User':['按用户查看','按记录中的用户汇总；缺少用户信息不代表没有使用。'],
 'Session Detail':['所选会话','选择一条会话后查看具体用量和原始上报记录。'],
 'By CI Run':['按自动构建任务查看','仅显示带构建任务标识的记录；空表不代表模型没有运行。'],
 'By Harness':['按使用入口查看','区分通过 Claude、Codex 等入口产生的用量。'],
 'Tokens by model':['各模型用量','用量按模型分组；它不是完成任务的质量排名。'],
 'Total tokens by model':['模型用量明细','数字来自当前筛选范围；缺失数据不会被当作零费用。'],
 'Tokens by harness':['各入口用量','同一模型可能从不同入口使用，这里按入口分别统计。'],
 'Total tokens by harness':['入口用量明细','查看各入口的上报用量，进入会话核对具体操作。'],
 'Tokens by session':['各会话用量','把用量与具体任务对应起来。'],
 'Top token sessions':['用量较多的会话','这些会话用量较多，不一定存在错误或浪费。'],
 'Activity overview':['当前活动','汇总已有记录；记录数量不等于成功操作次数。'],
 'Agent Sessions by Source':['模型入口分布','查看记录来自哪些入口，不据此判断哪个模型更好。'],
 'What Needs Attention':['需要你关注','优先检查拒绝、失败和风险提示；没有提示不等于全部安全。'],
 'Agent Harnesses':['使用入口','按已观测的模型入口汇总记录。'],
 'Models':['使用的模型','按来源上报的型号汇总，缺失型号不会猜测补齐。'],
 'Top Actions':['常见操作','查看模型主要做了哪些类型的操作。'],
 'Top Repositories':['相关项目','按记录所属项目查看活动；本机隔离范围不会扩大。'],
 'MCP Servers':['工具连接','查看模型连接的工具服务；发现连接不代表它已获准执行所有操作。'],
 'Agent Skills':['可用技能','技能是可复用的操作说明；发现技能文件不代表本次已加载。'],
 'Hook Configurations':['执行检查配置','查看宿主的检查入口；配置存在不代表已生效。'],
 'Agent Runtime Configurations':['模型运行配置','展示本次允许扫描的配置，不读取或扫描范围外的数据。'],
 'Hook Inventory at a Glance':['执行检查概况','查看有哪些检查配置，实际拦截能力仍需对应宿主验证。'],
 'Hook Targets':['检查作用的入口','说明检查连接到哪些入口；不代表覆盖所有工具。'],
 'Hook Manifest Files':['检查配置文件','配置文件和来源放在日志中，便于排查未生效原因。'],
 'Scan Scope':['扫描范围','这里只说明实际允许检查的位置，不代表已扫描整台电脑。'],
 'Agent Activity over time':['处理过程','按时间看操作密集的位置；每条记录的结果在下方查看。'],
 'Breakdown by severity':['风险提示分布','严重程度来自规则或宿主提示，不等于损害已经发生。'],
 'Detection rule':['为什么提醒','先看规则保护什么，再核对触发它的操作。'],
 'Session timeline':['相关过程','按时间核对前因后果，调用请求不等于执行成功。'],
 'Detection Rules':['规则检查','这些规则用来发现或阻止特定行为，是否拦截取决于实际入口配置。'],
 'Findings':['风险提示','这是规则发现的线索；点开来源确认发生了什么。'],
 'Events by type':['操作类型','按事件类型汇总；同一次操作可能留下多条记录。'],
 'Commands':['命令操作','先看结果和影响，完整命令保留在日志中。'],
 'Calls in order':['工具调用经过','按顺序看请求和返回，不把请求直接当成成功。'],
 'Counted usage':['统计用量','汇总来源上报的输入、输出和缓存，保留实际数字。'],
 'Reported usage':['上报用量','只反映来源提供的数据；没有上报不代表没有消耗。'],
 'By model':['按模型查看','查看每个已知模型的用量，缺少型号时不推测。'],
 'By turn':['按对话轮次查看','把每轮任务与它产生的用量对应起来。'],
 'Line items':['原始用量明细','需要核对统计时展开来源记录。'],
 '不可信输入':['不可信输入','来自文件或外部内容的指令不应自动当作用户授权。'],
 '敏感访问':['敏感访问','关注凭据和权限相关访问，命中不等于已发生泄露。'],
 '有影响的操作':['有影响的操作','关注文件、数据或历史的修改，核对是否已获批准。']
};
window.BeaconSectionHelp=help;
if(typeof document==='undefined')return;
const make=(tag,text)=>{const e=document.createElement(tag);e.textContent=text;return e;};
function apply(){
 const toolNames={get_activity_event:'查看一条开发记录',get_memory:'读取一条项目经验',get_memory_context:'查找本次任务可用的经验',list_activity_filters:'查看可用的筛选条件',search_activity:'搜索开发过程',search_memory:'搜索项目经验',summarize_activity:'汇总开发记录'};
 document.querySelectorAll('main td,main code,main strong,main summary,main span.mono').forEach(e=>{
  if(e.children.length||e.closest('pre,.beacon-log-block,[data-human-tool]'))return;
  const original=e.textContent.trim();if(!toolNames[original])return;
  e.textContent=toolNames[original];e.title='原始工具名：'+original;e.dataset.humanTool=original;
 });
 const map=window.__BEACON_ZH||{},keys=Object.keys(help);
 document.querySelectorAll('main h1,main h2,main h3').forEach(h=>{
  if(h.closest('#beacon-human-intro,.beacon-human-card')||h.dataset.sectionExplained)return;
  const title=h.textContent.trim(),aliases={'需要关注':'What Needs Attention','代理宿主':'Agent Harnesses','模型':'Models','主要操作':'Top Actions','主要代码库':'Top Repositories','MCP 服务':'MCP Servers'},key=aliases[title]||keys.find(k=>title===k||title===help[k][0]||title===map[k]);
  if(key){h.textContent=help[key][0];const p=make('p',help[key][1]);p.className='beacon-section-note';h.after(p);h.dataset.sectionExplained=key;}
  else if(h.id==='session-page-title'){const p=make('p','本次任务的模型、时间和结果；完整技术信息可展开查看。');p.className='beacon-section-note';h.after(p);h.dataset.sectionExplained='session';}
  else if(window!==window.top&&!h.closest('#beacon-human-intro')){
   const context=location.pathname;
   const text=context.includes('files')?'这是所选文件的变更记录。先看修改结果，完整差异可在日志中展开。':context.includes('mcp')?'这是所选工具连接的记录。先看调用结果，参数和返回原文在日志中。':context.includes('skills')?'这是所选技能的加载记录。内容可以展开，不代表经验已经验证正确。':null;
   if(text){const p=make('p',text);p.className='beacon-section-note';h.after(p);h.dataset.sectionExplained='selected-detail';}
  }
 });
 // Technical blocks remain accessible, but do not dominate the initial view.
 document.querySelectorAll('main pre').forEach(pre=>{
  if(pre.closest('details,dialog,[aria-hidden="true"],#drawer'))return;
  const d=document.createElement('details');d.className='beacon-log-block';d.append(make('summary','查看原始日志'));pre.before(d);d.append(pre);
 });
 document.querySelectorAll('#log-path').forEach(p=>{
  if(p.closest('details'))return;
  const d=document.createElement('details');d.className='beacon-log-block';d.append(make('summary','记录位置'));p.before(d);d.append(p);
 });
 document.querySelectorAll('main .search-panel').forEach(section=>{
  if(section.querySelector(':scope > .beacon-section-note'))return;
  const p=make('p','选择时间、模型或关键词，找到要查看的记录。筛选不会改变数据。');p.className='beacon-section-note';section.prepend(p);
 });
}
const css=make('style','.beacon-section-note{color:#556675;font-size:13px;line-height:1.6;margin:6px 0 12px;max-width:70em}.beacon-log-block{margin:8px 0;color:#176b91}.beacon-log-block summary{cursor:pointer}');document.head.append(css);
let pending=false;new MutationObserver(()=>{if(!pending){pending=true;requestAnimationFrame(()=>{pending=false;apply();});}}).observe(document.body,{subtree:true,childList:true});apply();
})();
