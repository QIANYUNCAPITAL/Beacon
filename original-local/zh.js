(() => {
  'use strict';
  const dictionary = window.__BEACON_ZH || {};
  const protectedSelector = 'script,style,pre,code,textarea,input,[data-raw],#session-prompt,#session-prompt-dialog-content,.session-prompt,.prompt-text,.event-content,.event-message,.inspector-value,.mono,.clip';
  const translate = value => {
    const key = value.trim();
    let replacement = Object.hasOwn(dictionary, key) ? dictionary[key] : undefined;
    if (!replacement && /^\d+ findings across \d+ events$/.test(key)) replacement = key.replace(/(\d+) findings across (\d+) events/, '$2 条事件中的 $1 条发现项');
    if (!replacement && /^\d+ of \d+ events carry usage$/.test(key)) replacement = key.replace(/(\d+) of (\d+) events carry usage/, '$2 条事件中有 $1 条包含用量');
    if (!replacement && /^\d+ active rules$/.test(key)) replacement = key.replace(' active rules',' 条启用规则');
    if (!replacement && /^\d+ local events across top harnesses$/.test(key)) replacement = key.replace(' local events across top harnesses',' 条主要宿主本地事件');
    if (!replacement && key.startsWith('Last event ')) replacement = key.replace('Last event ','最近事件 ');
    if (!replacement && key.startsWith('Scanned ')) replacement = key.replace('Scanned ','扫描时间 ');
    if (!replacement && /^(Configurations|MCP Servers|Agent Skills|Hooks) \(\d+\)$/.test(key)) replacement = key.replace('Configurations','配置').replace('MCP Servers','MCP 服务').replace('Agent Skills','代理技能').replace('Hooks','钩子');
    if (!replacement && /^Reasoning: \d+ tokens \(included in output\)\.$/.test(key)) replacement = key.replace(/Reasoning: (\d+) tokens \(included in output\)\./,'推理：$1 个词元（已计入输出）。');
    if (!replacement && /^list price · catalog [\d-]+ · \d+ unpriced events excluded$/.test(key)) replacement = key.replace('list price · catalog ','标价目录 ').replace(/ · (\d+) unpriced events excluded/,' · 已排除 $1 条无价格事件');
    if (!replacement && /^\d+ evaluations, \d+ candidates, \d+ approved memories$/.test(key)) replacement = key.replace(/(\d+) evaluations, (\d+) candidates, (\d+) approved memories/, '$1 次评估，$2 条候选，$3 条已批准记忆');
    if (!replacement && /^\d+ events captured$/.test(key)) replacement = key.replace(/(\d+) events captured/, '已采集 $1 条事件');
    if (!replacement && /^\d+ (Files|Prompts|Approvals|Other)$/.test(key)) {
      const [count, kind] = key.split(' ');
      replacement = `${count} ${dictionary[kind] || kind}`;
    }
    if (!replacement && /^\d+ events$/.test(key)) replacement = key.replace(' events', ' 条事件');
    if (!replacement && key.startsWith('Inspect raw JSON for ')) replacement = '查看原始 JSON：' + key.slice(21);
    if (!replacement && /^.+ session on .+ from .+ to .+$/.test(key)) replacement = key.replace(' session on ', ' 会话 · ').replace(' from ', ' · ').replace(' to ', ' 至 ').replace("'s ", ' 的 ');
    if (!replacement && /^\S+ session · \d+ events · peak \d+ per interval$/.test(key)) replacement = key.replace(' session · ', ' 会话 · ').replace(' events · peak ', ' 条事件 · 每时段峰值 ').replace(' per interval', '');
    if (!replacement && /^\d+ (?:file|command|tool|prompt|approval|session|other)(?: · \d+ \w+)*$/.test(key)) replacement = key.replace(/\bfile\b/g,'文件').replace(/\bcommand\b/g,'命令').replace(/\btool\b/g,'工具').replace(/\bprompt\b/g,'提示词').replace(/\bapproval\b/g,'审批').replace(/\bsession\b/g,'会话').replace(/\bother\b/g,'其他');
    if (!replacement && key.startsWith('Type: All types · Severity: ')) replacement = key.replace('Type: All types','类型：全部').replace('Severity: All severities','严重程度：全部').replace('Action: All','操作：全部').replace('Runtime: internal hidden','运行时：内部事件已隐藏').replace(/(\d+) of (\d+) events/,'$2 条事件中显示 $1 条');
    if (!replacement && key.includes(' · duration ')) replacement = key.replace(' · duration ', ' · 持续 ');
    if (!replacement && /^\d+ reviews?$/.test(key)) replacement = key.replace(/ reviews?$/, ' 项待审阅');
    if (!replacement && /^\d+ Tools(?: · .*)?$/.test(key)) replacement = key.replace(' Tools', ' 工具');
    if (!replacement && /^[\d,]+ tokens over [\d,]+ usage reports?\.$/.test(key)) replacement = key.replace(/([\d,]+) tokens over ([\d,]+) usage reports?\./, '$2 次用量上报，共 $1 个词元。');
    if (!replacement && /^Remove the .+ lens$/.test(key)) { const title = key.slice(11, -5); replacement = '移除“' + (dictionary[title] || title) + '”视图'; }
    if (!replacement && /^Could not load this trace: /.test(key)) replacement = key.replace('Could not load this trace: ', '无法加载此追踪：');
    if (!replacement && /^Show more \([\d,]+ left\)$/.test(key)) replacement = key.replace(/Show more \(([\d,]+) left\)/, '显示更多（剩余 $1 项）');
    if (!replacement && /^Show all [\d,]+ lines$/.test(key)) replacement = key.replace(/Show all ([\d,]+) lines/, '显示全部 $1 行');
    if (!replacement && /^(No findings|No rule matched) \([\d,]+ rules evaluated\)\.$/.test(key)) replacement = key.replace(/(No findings|No rule matched) \(([\d,]+) rules evaluated\)\./, (_, label, n) => (dictionary[label] || label) + '（已评估 ' + n + ' 条规则）。');
    if (!replacement && /^(No findings|No rule matched|[\d,]+ findings?) across [\d,]+ rules evaluated\.$/.test(key)) replacement = key.replace(/^(.*?) across ([\d,]+) rules evaluated\.$/, (_, label, n) => (dictionary[label] || label.replace(/findings?$/, '项发现')) + '，已评估 ' + n + ' 条规则。');
    if (!replacement && /^Showing [\d,]+ of [\d,]+ events\.$/.test(key)) replacement = key.replace(/Showing ([\d,]+) of ([\d,]+) events\./, '共 $2 条事件，显示 $1 条。');
    if (!replacement && /^Policy \((audit|enforce)\)( · .+)?$/.test(key)) replacement = key.replace(/^Policy \((audit|enforce)\)/, (_, mode) => '策略（' + (mode === 'enforce' ? '执行阻断' : '审计') + '）');
    if (!replacement && /^Loading .+\.\.\.$/.test(key)) { const title = key.slice(8,-3); if (dictionary[title]) replacement = '正在加载' + dictionary[title] + '…'; }
    if (!replacement && /^[\d,]+ events? need review$/.test(key)) replacement = key.replace(/([\d,]+) events? need review/, '$1 条事件待审阅');
    if (!replacement && /^[\d,]+ approval decisions?: /.test(key)) replacement = key.replace(/^([\d,]+) approval decisions?: /,'$1 项审批记录：').replace(/([\d,]+) allowed/g,'$1 项允许').replace(/([\d,]+) denied/g,'$1 项拒绝').replace(/([\d,]+) by policy/g,'$1 项由策略作出').replace(/([\d,]+) other/g,'$1 项其他');
    if (!replacement && /^[\d,]+ failures?: /.test(key)) replacement = key.replace(/^([\d,]+) failures?: /,'$1 项失败记录：').replace(/([\d,]+) commands?/g,'$1 项命令调用').replace(/([\d,]+) MCP calls?/g,'$1 项 MCP 调用').replace(/([\d,]+) tool calls?/g,'$1 项工具调用').replace(/([\d,]+) errors?/g,'$1 项错误');
    if (!replacement && /^Of [\d,]+ failed calls?, /.test(key)) replacement = key.replace(/^Of ([\d,]+) failed calls?, /,'$1 项失败调用中，').replace(/([\d,]+) had no later identical call/g,'$1 项没有后续相同调用').replace(/later succeeded/g,'后续成功').replace(/later failed/g,'后续仍失败').replace(/still running/g,'仍在运行');
    if (!replacement && /^No files were changed in this trace \([\d,]+ read\)\.$/.test(key)) replacement = key.replace(/No files were changed in this trace \(([\d,]+) read\)\./,'此追踪没有文件变更（读取 $1 次）。');
    if (!replacement && /^[\d,]+ files? changed in [\d,]+ edits? · /.test(key)) replacement = key.replace(/^([\d,]+) files? changed in ([\d,]+) edits?/,'$1 个文件，$2 次编辑').replace(/([\d,]+) read/g,'读取 $1 次').replace('trace truncated, later edits missing','追踪已截断，缺少后续编辑');
    if (!replacement && /^The scan is incomplete: .+ could not be evaluated on some events.* so the verdict there is unknown\.$/.test(key)) replacement = key.replace(/^The scan is incomplete: (.+) could not be evaluated on some events.* so the verdict there is unknown\.$/, '扫描不完整：$1 未能在部分事件中完成评估，因此相关结果未知。');
    if (!replacement && /^[\d,]+ rules? (was|were) skipped because (it needs|they need) a newer Beacon\.$/.test(key)) replacement = key.replace(/^([\d,]+) rules?.*$/, '$1 条规则因需要较新版 Beacon 而被跳过。');
    if (!replacement && /^[\d,]+ decisions? (was|were) inferred by Beacon from an adjacent event rather than reported by the runtime\.$/.test(key)) replacement = key.replace(/^([\d,]+) decisions?.*$/, '$1 项决定由 Beacon 根据相邻事件推断，并非运行时直接上报。');
    if (!replacement && /^Of [\d,]+ failed calls?, /.test(key)) replacement = key.replace(/^Of ([\d,]+) failed calls?, /,'$1 项失败调用中，').replace(/([\d,]+) succeeded on the next identical call/g,'$1 项在下一次相同调用时成功').replace(/([\d,]+) failed again/g,'$1 项再次失败').replace(/([\d,]+) had no later identical call/g,'$1 项没有后续相同调用').replace(/ and /g,'，');
    if (replacement && replacement.includes('succeeded on the next identical call')) replacement = replacement.replace(/([\d,]+) succeeded on the next identical call/g,'$1 项在下一次相同调用时成功').replace(/([\d,]+) failed again/g,'$1 项再次失败').replace(/ and /g,'，');
    if (!replacement && /^[\d,]+ skills? loaded [\d,]+ times? · instructions captured for [\d,]+ of [\d,]+/.test(key)) replacement = key.replace(/^([\d,]+) skills? loaded ([\d,]+) times? · instructions captured for ([\d,]+) of ([\d,]+)/,'$1 项技能加载 $2 次，$4 次加载中有 $3 次保留了技能正文').replace(/, over the first ([\d,]+)(?: of ([\d,]+))? events/,(_,shown,total)=>'，仅含前 '+shown+' 条事件'+(total?'（共 '+total+' 条）':''));
    if (!replacement && /^The runtime also reported [\d,]+ skill activations? over telemetry\. Those events do not carry the skill's name, so they are not listed here\.$/.test(key)) replacement = key.replace(/^The runtime also reported ([\d,]+).*$/, '$1 项技能激活另由遥测上报，但缺少技能名称，因此未列在此处。');
    if (!replacement && /^Load [\d,]+$/.test(key)) replacement = key.replace('Load ','加载记录 ');
    if (!replacement && /^[\d,]+ calls? to [\d,]+ tools? on [\d,]+ servers? · /.test(key)) replacement = key.replace(/^([\d,]+) calls? to ([\d,]+) tools? on ([\d,]+) servers?/,'$3 个服务、$2 个工具、$1 次调用').replace(/([\d,]+) failed/g,'$1 次失败').replace('none failed','没有失败').replace(/, over the first ([\d,]+)(?: of ([\d,]+))? events/,(_,shown,total)=>'，仅含前 '+shown+' 条事件'+(total?'（共 '+total+' 条）':''));
    if (!replacement && /^[\d,]+ failed$/.test(key)) replacement = key.replace(' failed',' 次失败');
    if (!replacement && /^.+ does not expose token usage to Beacon, so no usage here is expected rather than a gap\.$/.test(key)) replacement = key.replace(' does not expose token usage to Beacon, so no usage here is expected rather than a gap.',' 不向 Beacon 提供词元用量，因此此处无用量属于预期行为。');
    if (!replacement && /^.+ reports usage only if it emits OpenTelemetry GenAI usage; totals may be partial\.$/.test(key)) replacement = key.replace(' reports usage only if it emits OpenTelemetry GenAI usage; totals may be partial.',' 仅在发出 OpenTelemetry GenAI 用量遥测时上报，总数可能不完整。');
    if (!replacement && /^.+ is a runtime Beacon reads usage from, but this trace reported none\./.test(key)) replacement = key.replace(' is a runtime Beacon reads usage from, but this trace reported none. Its hooks or telemetry export may not be delivering usage (',' 通常支持向 Beacon 提供用量，但此追踪未上报；可能是钩子或遥测导出没有传递用量（').replace(/\)\.$/,'）。');
    if (!replacement && /^[\d,]+ tokens over [\d,]+ usage reports? · .+ reported by the runtime\.$/.test(key)) replacement = key.replace(/^([\d,]+) tokens over ([\d,]+) usage reports? · (.+) reported by the runtime\.$/,'$2 次用量上报，共 $1 个词元；运行时上报费用 $3。');
    if (!replacement && /^The events below report [\d,]+ tokens in total; Beacon counts [\d,]+\./.test(key)) replacement = key.replace(/^The events below report ([\d,]+) tokens in total; Beacon counts ([\d,]+)\..*$/,'下列事件上报 $1 个词元，Beacon 统计为 $2 个。Beacon 会去除多通道重复用量并将累计计数换算为增量；追踪截断或日志轮替也可能导致差异。');
    if (!replacement && /^(The text was not retained|The text was redacted|Output not retained|Output redacted)( · .*)?\.$/.test(key)) replacement = key.replace(/^(The text was not retained|The text was redacted|Output not retained|Output redacted)/,x=>dictionary[x]).replace('retention ','保留策略 ').replace(/([\d,]+) bytes/g,'$1 字节');
    if (!replacement && /^Event #[\d,]+$/.test(key)) replacement = key.replace('Event #','事件 #');
    return replacement ? value.replace(key, replacement) : value;
  };
  function text(node) {
    if (!node.parentElement) return;
    const protectedNode = node.parentElement.closest(protectedSelector);
    if (protectedNode && !protectedNode.matches('.counts.mono') && !(protectedNode.matches('p.mono') && /^Diff (not retained|redacted)( · .*)?$/.test(node.nodeValue.trim()))) return;
    const next = translate(node.nodeValue);
    if (next !== node.nodeValue) node.nodeValue = next;
  }
  function element(el) {
    if (!(el instanceof Element) || el.closest('script,style,pre,code,textarea,[data-raw],#session-prompt,#session-prompt-dialog-content,.session-prompt,.prompt-text,.event-content,.event-message,.inspector-value,.mono,.clip')) return;
    for (const name of ['placeholder', 'title', 'aria-label']) {
      const before = el.getAttribute(name);
      if (before) {
        const after = translate(before);
        if (after !== before) el.setAttribute(name, after);
      }
    }
  }
  function visit(root) {
    if (root.nodeType === Node.TEXT_NODE) { text(root); return; }
    if (!(root instanceof Element)) return;
    element(root);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      if (node.nodeType === Node.TEXT_NODE) text(node); else element(node);
    }
  }
  document.documentElement.lang = 'zh-CN';
  document.title = 'Beacon（官方原版·本地中文化）';
  visit(document.body);
  if (window === window.top) {
    const note = document.createElement('div');
    note.id = 'beacon-local-translation-note';
    note.textContent = '基于官方原版 v1.3.67 · 本地适配与中文展示 · 未连接 Beacon Cloud · 事件原文保留';
    note.style.cssText = 'padding:8px 18px;background:#e8f4ee;color:#20543c;font:13px system-ui;border-bottom:1px solid #bcd9c8';
    document.body.prepend(note);
  }
  const observer = new MutationObserver(records => {
    observer.disconnect();
    for (const r of records) {
      if (r.type === 'characterData') text(r.target);
      else if (r.type === 'attributes') element(r.target);
      else for (const node of r.addedNodes) visit(node);
    }
    observe();
  });
  function observe() {
    observer.observe(document.body, {subtree:true,childList:true,characterData:true,
      attributes:true,attributeFilter:['placeholder','title','aria-label']});
  }
  observe();
})();
