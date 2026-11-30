"""Behavior checks for human-readable explanations; synthetic data, no approvals or model calls."""
import hashlib,json,subprocess,unittest
from pathlib import Path
from policy_explain import explain

class ExplanationTests(unittest.TestCase):
    def setUp(self):
        self.c={'project':'/RAE/project'}
        self.e={'event':{'id':'e1','action':'approval.denied'},'policy':{'id':'agent-control-surface-modified','decision':'deny'},'file':{'path':'/RAE/project/.mcp.json'},'harness':{'name':'codex_cli'}}
        self.source={'project':self.c['project'],'event_id':'e1','rule_id':self.e['policy']['id'],'record_sha256':hashlib.sha256(json.dumps(self.e,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest(),'file':'/RAE/project/.mcp.json'}
    def result(self,**overrides):
        p=dict(decision='keep-block',source_event=json.dumps(self.source),base_is_current=True);p.update(overrides)
        return explain(p,self.c,{'e1':self.e},{'added':[],'removed':[],'modified':[]})
    def test_verified_uses_real_event(self):
        r=self.result();self.assertTrue(r['verified_event']);self.assertEqual(r['target'],'.mcp.json');self.assertIn('未获此次执行许可',r['happened'])
    def test_rule_id_mismatch_not_verified(self):
        self.source['rule_id']='credential-file-read';self.assertFalse(self.result()['verified_event'])
    def test_changed_event_not_verified(self):
        self.e['file']['path']='/RAE/project/other.txt';self.assertFalse(self.result()['verified_event'])
    def test_unverified_target_is_labelled(self):
        self.source['record_sha256']='wrong';self.assertIn('未核对',self.result()['target'])
    def test_malformed_source_does_not_crash(self):
        self.assertFalse(self.result(source_event='untrusted text')['verified_event'])
    def test_keep_block_no_rule_change_or_replay(self):
        r=self.result();self.assertIn('不改变规则',r['effect']);self.assertIn('不会重跑',r['effect']);self.assertIn('驳回本提案不会解除原规则',r['next'])
    def test_allow_requires_actual_scope(self):
        r=self.result(decision='allow-branch');self.assertIn('实际差异',r['effect']);self.assertIn('不会自动重跑',r['effect'])
    def test_stale_cannot_approve(self):
        self.assertTrue(any('不能批准' in w for w in self.result(base_is_current=False)['warnings']))
    def test_gemini_prefill_uses_allowance_platform(self):
        self.e['harness']['name']='antigravity_cli';self.e['file']['operation']='modify';self.e['tool']={'name':'write_file'}
        self.source['record_sha256']=hashlib.sha256(json.dumps(self.e,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        self.assertEqual(self.result()['exception_form']['platform'],'antigravity')
    def test_unverified_has_no_prefill(self):
        self.source['record_sha256']='bad';self.assertIsNone(self.result()['exception_form'])
    def test_provider_failure_offers_repair_not_exception(self):
        self.e['policy']['id']='policy-provider-failure';self.e['file']['operation']='modify';self.e['tool']={'name':'apply_patch'}
        self.source['rule_id']='policy-provider-failure';self.source['record_sha256']=hashlib.sha256(json.dumps(self.e,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        r=self.result();self.assertIsNone(r['exception_form']);self.assertIn('不应通过放宽',r['next'])
    def test_keep_block_with_changed_files_is_not_described_as_unchanged(self):
        p={'decision':'keep-block','source_event':json.dumps(self.source)}
        r=explain(p,self.c,{'e1':self.e},{'added':['test.rule.yaml'],'removed':[],'modified':[]})
        self.assertIn('包含规则文件变化',r['effect']);self.assertNotIn('不改变规则',r['effect'])
    def test_conversation_text_is_visible_data_not_generic_message(self):
        code="""global.window={};require('./dashboard_explain.js');const c=window.BeaconHuman.conversation;const r=window.BeaconHuman.readableText('[甲](file:///a) 中间 [乙](file:///b)');if(r!=='甲 中间 乙')throw Error('link cleanup lost text');
        const e={event:{action:'agent.message'},message:'generic title',gen_ai:{output:{messages:[{parts:[{type:'text',content:'实际回复\\n下一行'},{type:'reasoning',content:'do not merge'}]}]}},content:{truncated:true}};
        for(const item of [e,{event:e},{raw_event:e}]){const r=c(item);if(r.text!=='实际回复\\n下一行'||!r.truncated)throw Error('reply lost');}
        e.gen_ai.output.messages=JSON.stringify(e.gen_ai.output.messages);if(!c(e).text.includes('实际回复'))throw Error('string messages');
        if(c({event:{action:'agent.message'}}).text!=='')throw Error('invented content');
        if(c({event:{action:'prompt.submitted'},prompt:{text:'任务原文'}}).text!=='任务原文')throw Error('prompt lost');
        if(c({event:{action:'tool.invoked'}})!==null)throw Error('parameters mixed into conversation');"""
        q=subprocess.run(['node','-e',code],capture_output=True,text=True);self.assertEqual(q.returncode,0,q.stderr)
    def test_event_js_raw_and_wrapped(self):
        code="""global.window={};require('./dashboard_explain.js');const d=window.BeaconHuman.describe;
        const e={event:{action:'approval.denied'},policy:{id:'policy-provider-failure'},harness:{name:'codex_cli'}};
        for(const item of [e,{event:e},{raw_event:e}]){const r=d(item);if(!r.body.includes('检查服务'))throw Error('wrapped event lost');}
        const r=d({event:{action:'tool.invoked'},tool:{name:'Write'}});if(!r.body.includes('不能确认执行成功'))throw Error('false success');
        for(const action of ['tool.completed','tool.failed','policy.exception.used','agent.message','session.status','unknown']){const r=d({event:{action}});if(!r.title||!r.status||!r.body)throw Error(action);}
        console.log('raw/wrapped and outcome semantics PASS');"""
        q=subprocess.run(['node','-e',code],capture_output=True,text=True);self.assertEqual(q.returncode,0,q.stderr)

if __name__=='__main__':unittest.main(verbosity=2)
