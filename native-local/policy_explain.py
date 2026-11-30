"""Read-only Chinese explanations. Never changes a proposal, rule, or approval decision."""
import hashlib
import json
import os
import stat
from pathlib import Path

# General purposes of the bundled rules, not an interpretation of arbitrary CEL changes.
RULES = {
 'agent-control-surface-modified':('保护 AI 的权限与运行配置','防止模型自行修改权限、Hook、MCP连接或插件配置，从而改变后续执行边界。'),
 'credential-file-read':('保护可能包含密钥的文件','识别读取密钥、凭据或真实环境变量文件的操作，降低敏感信息被访问的风险。'),
 'curl-pipe-to-shell':('检查下载后直接执行的脚本','识别把下载内容直接交给命令解释器执行的操作，避免未经审阅运行远程代码。'),
 'git-force-push-to-protected':('保护主要分支的提交历史','识别向受保护分支强制推送的操作，降低覆盖他人提交或改写主要历史的风险。'),
 'git-local-work-discarded':('保护尚未保存的本地工作','识别丢弃本地修改、清理文件或清空暂存记录的命令；命中不代表已经发生数据丢失。'),
 'rae-allowance-file-fixture':('隔离演示：测试指定文件的拦截与放行','这是 RAE 合成验收规则，用来检查指定测试文件是否按批准范围允许或拒绝，不代表该文件本身有危险。'),
 'policy-provider-failure':('安全检查未能完成，严格模式暂停操作','规则检查服务出错或未及时返回时，严格模式拒绝继续；这不代表请求的操作已经被判断为危险。'),
}

def source_of(proposal):
    try:
        source=json.loads(proposal.get('source_event',''))
        return source if isinstance(source,dict) else {}
    except (TypeError,ValueError):return {}

def events_for(config):
    """Bounded project log snapshot; no model call, private discovery, or external service."""
    result={}
    try:
        fd=os.open(config['log'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>20*1024*1024:return result
            data=f.read(st.st_size)
    except OSError:return result
    for line in data.splitlines():
        try:
            event=json.loads(line)
            if event.get('session',{}).get('working_directory')==config['project'] and event.get('policy',{}).get('decision')=='deny':
                result[event['event']['id']]=event
        except (ValueError,TypeError,KeyError,AttributeError):continue
    return result

def explain(proposal, config, events, changes=None):
    source=source_of(proposal);rule=source.get('rule_id');event=events.get(source.get('event_id'));verified=False
    if event and source.get('project')==config['project']:
        digest=hashlib.sha256(json.dumps(event,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        verified=source.get('record_sha256')==digest and event.get('policy',{}).get('id')==rule
    if not verified:event=None
    title,purpose=RULES.get(rule,('这条规则需要补充可读说明','尚无经过核对的中文规则解释，不能仅凭编号推断它会拦截什么。请展开原始理由与规则差异核对。'))
    file_data=(event or {}).get('file')
    target=(file_data.get('path') if isinstance(file_data,dict) else None) or source.get('file')
    if not isinstance(target,str):target=None
    if target:
        prefix=config['project'].rstrip('/')+'/'
        target=target[len(prefix):] if target.startswith(prefix) else target
    actor={'claude_code':'Claude','codex_cli':'Codex','codex_desktop':'Codex','antigravity_cli':'Gemini'}.get((event or {}).get('harness',{}).get('name'),'模型')
    action=(event or {}).get('event',{}).get('action')
    if verified and action=='approval.denied':
        happened=actor+'的一次操作被执行前检查拒绝。该记录证明未获此次执行许可，不单独证明文件内容或整个任务的最终结果。'
    elif verified:happened='本地记录显示一次规则拒绝；该事件不足以证明宿主最终是否执行了操作。'
    else:happened='提案记录引用了一次拒绝事件，但当前日志中无法核对完全一致的原始记录；操作主体和最终结果暂不能确认。'
    if not verified:
        title='待核对来源：'+title
        if target:target='来源声称（未核对）：'+target
    if rule=='policy-provider-failure' and verified:happened=actor+'请求操作时，安全检查服务未正常完成，严格模式因此拒绝继续。不能据此认定该操作本身危险。'
    decision=proposal.get('decision')
    effect={'keep-block':'批准后会记录“继续保持拦截”的审阅决定，不改变规则，也不会重跑刚才被拒绝的操作。',
      'allow-branch':'这是放行特定分支的候选。批准将发布候选规则；必须核对实际差异及正反例，不能只凭“部分放行”这个名称判断范围。不会自动重跑之前的操作。',
      'allow-class':'这是放行一类行为的候选。批准将发布候选规则，可能影响之后的同类操作；实际范围取决于规则差异与验证结果，不会自动重跑之前的操作。'}.get(decision,'此提案的决定类型未知，不能推断批准后的影响。')
    if decision=='keep-block':
        if changes is None:effect='这是保留拦截的建议。是否包含规则改动仍需核对实际差异，不能仅凭标签认定规则不变；不会自动重跑操作。'
        elif any(changes.get(k) for k in ('added','removed','modified')):effect='本提案虽然标为保持拦截，但包含规则文件变化。确认后会发布这些变化，不能当作只记一次审阅；不会自动重跑操作。'
    if not rule and proposal.get('reason'):
        title='规则调整建议（来源尚未核实）'
        purpose='提出者说明：'+str(proposal['reason'])
    if changes is not None:
        count=sum(len(changes.get(k,[])) for k in ('added','removed','modified'))
        effect+=' 当前候选涉及 '+str(count)+' 个规则文件的新增、修改或删除。'
    warnings=[]
    if proposal.get('base_is_current') is False:warnings.append('该提案依据的旧规则版本已经变化，当前不能批准；需要基于现行规则重新审阅。')
    if rule in RULES and rule not in ('rae-allowance-file-fixture','policy-provider-failure'):warnings.append('以上是内置规则的一般用途说明；本提案的精确匹配范围，以对应版本的规则差异和测试为准。')
    next_step='如果仍需保护这类操作，确认保持拦截；如果业务确有需要，另建明确范围的例外或规则候选并验证。驳回本提案不会解除原规则。'
    if rule=='policy-provider-failure':next_step='先检查并恢复规则检查服务，再重新发起需要的任务。驳回这条提案不会修复服务故障，也不会自动重试；不应通过放宽业务规则处理检查故障。'
    form=None
    if verified and rule!='policy-provider-failure' and isinstance(event.get('file'),dict) and event['file'].get('path'):
        platform={'claude_code':'claude','codex_cli':'codex','codex_desktop':'codex','antigravity_cli':'antigravity'}.get(event.get('harness',{}).get('name'))
        tool=event.get('tool',{}).get('name')
        operation=event['file'].get('operation')
        action='file.read' if operation=='read' else 'file.modified' if operation in ('create','modify','write','delete') else None
        if platform and tool and action:form=dict(platform=platform,tool=tool,action=action,target=event['file']['path'],rule_id=rule,source_event=event['event']['id'])
    return dict(title=title,purpose=purpose,happened=happened,target=target or '来源没有提供具体文件；请查看原始事件中的命令或工具参数。',
      effect=effect,next=next_step,
      evidence='已与本项目原始事件及内容摘要核对' if verified else '仅有提案来源说明，原始事件尚未核对',warnings=warnings,
      rule_id=rule,verified_event=verified,exception_form=form)
