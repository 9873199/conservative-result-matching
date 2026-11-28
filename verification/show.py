import json,pathlib,re,subprocess,sys
d=pathlib.Path(__file__).parent
q=subprocess.run([sys.executable,'-B',str(d/'contract_matching.py'),str(d/'replay-source')],cwd=d,capture_output=True,text=True)
labels={'test_changed_rule_does_not_suppress':'Changed rule stays visible','test_cross_file_copy_without_mapping_is_new':'Unmapped cross-file copy is new','test_explicit_rename_is_unchanged':'Explicit rename preserves baseline state','test_missing_rule_data_is_rejected':'Incomplete baseline rejected','test_one_old_finding_cannot_consume_two_new':'One-to-one matching count','test_other_repository_is_rejected':'Different repository rejected','test_replaced_context_without_mapping_is_not_proven':'Unmapped replacement stays visible','test_sarif_preserves_separate_states_on_same_line':'Same-line SARIF keeps separate states'}
rows=[]
for line in q.stderr.splitlines():
 m=re.match(r'(test_\w+) \(.*\) \.\.\. (ok|FAIL|ERROR)$',line)
 if m:rows.append((m[1],m[2]))
print('Local baseline matching checks\nSynthetic scan results; no cloud connection.\n')
for name,state in rows:print(('PASS  ' if state=='ok' else 'FAIL  ')+labels[name])
if len(rows)!=8:print(q.stderr);raise SystemExit(2)
w=json.loads((d/'contract-observations.json').read_text())
print('\nMatcher states:',w['same_line_sarif']['input_decisions'])
print('SARIF states:  ',w['same_line_sarif']['output_states'])
print('Unmapped context replacement:',w['unmapped_replacement']['outcome'])
print('Passed:',sum(s=='ok' for _,s in rows),' Failed:',sum(s!='ok' for _,s in rows))
raise SystemExit(q.returncode)
