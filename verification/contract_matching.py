"""Independent conservative-baseline contracts using synthetic local results."""
import copy, dataclasses, json, pathlib, sys, unittest
SOURCE=pathlib.Path(sys.argv.pop(1)).resolve()
sys.path.insert(0,str(SOURCE/'cli/src'))
from semgrep.result_matching.model import FindingRecord, SourceRange, MatchResult, MatchOutcome
from semgrep.result_matching.normalization import normalize_snippet, rule_semantic_digest, scan_config_digest
from semgrep.result_matching.service import match_against_baseline
from semgrep.result_matching.sarif_baseline import annotate_sarif
from semgrep.result_matching.exceptions import BaselineAuthorizationError, BaselineValidationError

ROOT=pathlib.Path(__file__).parent/'local-inputs'
ROOT.mkdir(exist_ok=True)
for name in ['app.py','old.py','new.py','copy.py']:
    (ROOT/name).write_text('def replacement(input):\n    return eval(input)\n',encoding='utf8')
CONFIG={'configs':['local-rule.yaml'],'timeout':30}
RULE={'id':'eval-rule','languages':['python'],'severity':'ERROR','message':'local fixture','pattern':'eval($X)'}
EVIDENCE={}

def finding(ident, path='app.py', line=2, col=5, context='def replacement(input):', rule=None):
    text='eval(input)'
    return FindingRecord(finding_id=ident,rule_id='eval-rule',rule_semantic_digest=rule_semantic_digest(rule or RULE),path=path,range=SourceRange(path,line,line,col,col+11),snippet=text,normalized_snippet=normalize_snippet(text),context=context,scan_config_digest=scan_config_digest(CONFIG),raw={'rule':rule or RULE})

def baseline(record, mappings=()):
    return {'format_version':'1.0','repository_id':'local-demo-repository','scan_config':CONFIG,
            'findings':[{'finding_id':record.finding_id,'rule_id':record.rule_id,'rule':record.raw['rule'],'path':record.path,'start':{'line':record.range.start_line,'col':record.range.start_col},'end':{'line':record.range.end_line,'col':record.range.end_col},'snippet':record.snippet,'context':record.context}],
            'source_mappings':list(mappings)}

def match(current, doc):
    return match_against_baseline(current,doc,repository_id='local-demo-repository',repo_root=ROOT,current_scan_config=CONFIG)

class Contracts(unittest.TestCase):
    def test_explicit_rename_is_unchanged(self):
        old=finding('old','old.py',2);new=finding('new','new.py',20)
        mapping={'kind':'rename','baseline':{'path':'old.py','start':{'line':2,'col':5},'end':{'line':2,'col':16}},'current':{'path':'new.py','start':{'line':20,'col':5},'end':{'line':20,'col':16}}}
        report=match([new],baseline(old,[mapping]))
        self.assertEqual(report.results[0].outcome,MatchOutcome.UNCHANGED)

    def test_other_repository_is_rejected(self):
        old=finding('old');doc=baseline(old);doc['repository_id']='other-repository'
        with self.assertRaises(BaselineAuthorizationError):match([finding('new')],doc)

    def test_missing_rule_data_is_rejected(self):
        doc=baseline(finding('old'));del doc['findings'][0]['rule']
        with self.assertRaises(BaselineValidationError):match([finding('new')],doc)

    def test_changed_rule_does_not_suppress(self):
        changed={**RULE,'pattern':'exec($X)'}
        report=match([finding('new',rule=changed)],baseline(finding('old')))
        self.assertNotEqual(report.results[0].outcome,MatchOutcome.UNCHANGED)

    def test_cross_file_copy_without_mapping_is_new(self):
        report=match([finding('new','copy.py')],baseline(finding('old')))
        self.assertEqual(report.results[0].outcome,MatchOutcome.NEW)

    def test_one_old_finding_cannot_consume_two_new(self):
        report=match([finding('retained'),finding('copy','copy.py')],baseline(finding('old')))
        self.assertEqual(sum(r.outcome==MatchOutcome.UNCHANGED for r in report.results),1)
        self.assertTrue(report.conserves(2,1))

    def test_replaced_context_without_mapping_is_not_proven(self):
        old=finding('old','app.py',10,context='def legacy(request):')
        current=finding('new','app.py',42,context='def unrelated_admin(input):')
        report=match([current],baseline(old))
        r=report.results[0]
        EVIDENCE['unmapped_replacement']={'baseline_context':old.context,'current_context':current.context,'baseline_line':10,'current_line':42,'source_mappings':[],'outcome':r.outcome.value,'reasons':list(r.reasons)}
        self.assertNotEqual(r.outcome,MatchOutcome.UNCHANGED,'same text in a different function has no proved source correspondence')

    def test_sarif_preserves_separate_states_on_same_line(self):
        first=finding('first',line=2,col=5);second=finding('second',line=2,col=25)
        second=dataclasses.replace(second,snippet='eval(other)',normalized_snippet=normalize_snippet('eval(other)'))
        report=match([first,second],baseline(finding('old',line=2,col=5)))
        decisions=report.results
        self.assertEqual([r.outcome for r in decisions],[MatchOutcome.UNCHANGED,MatchOutcome.NEW])
        def result(f):
            return {'ruleId':f.rule_id,'message':{'text':f.finding_id},'locations':[{'physicalLocation':{'artifactLocation':{'uri':f.path},'region':{'startLine':f.range.start_line,'startColumn':f.range.start_col,'endLine':f.range.end_line,'endColumn':f.range.end_col}}}]}
        raw={'version':'2.1.0','runs':[{'results':[result(first),result(second)]}]}
        output=json.loads(annotate_sarif(json.dumps(raw),decisions))
        results=output['runs'][0]['results'];states=[r.get('baselineState') for r in results]
        EVIDENCE['same_line_sarif']={'input_decisions':[r.outcome.value for r in decisions],'input_snippets':[first.snippet,second.snippet],'columns':[5,25],'output_states':states,'result_count':len(results),'decisions_from_actual_matcher':True}
        self.assertEqual(len(results),2)
        self.assertEqual(states,['unchanged','new'])

if __name__=='__main__':
    program=unittest.main(exit=False,verbosity=2)
    pathlib.Path('contract-observations.json').write_text(json.dumps(EVIDENCE,ensure_ascii=False,indent=2),encoding='utf8')
    sys.exit(not program.result.wasSuccessful())
