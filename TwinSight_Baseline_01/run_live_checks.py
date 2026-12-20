"""Live Batfish checks. No LLM, deployment or access to the working prototype.
python run_live_checks.py builtins
python run_live_checks.py baseline
"""
import argparse,json,os,sys
from pathlib import Path
ROOT=Path(__file__).parent

def main():
 ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['builtins','baseline']);args=ap.parse_args()
 from pybatfish.client.session import Session
 from pybatfish.datamodel import HeaderConstraints,PathConstraints
 bf=Session(host=os.getenv('BATFISH_HOST','localhost'));bf.set_network('twinsight_baseline_01_checks')
 results=[];problems=[]
 def load(path,name):
  bf.init_snapshot(str(path),name=name,overwrite=True);bf.set_snapshot(name)
  for q in ('fileParseStatus','parseWarning','initIssues','userProvidedLayer1Edges'):
   f=getattr(bf.q,q)().answer().frame();print('\n'+name+' '+q+'\n'+f.to_string(index=False));results.append({'snapshot':name,'question':q,'rows':f.to_dict(orient='records')})
  # A packet result cannot validate a config whose policy was discarded.
  warnings = bf.q.parseWarning().answer().frame()
  issues = bf.q.initIssues().answer().frame()
  bad = []
  for _, row in warnings.iterrows():
   text = str(row.get('Text', '')).strip()
   comment = str(row.get('Comment', ''))
   known = text == 'set schedule "always"' and 'syntax is unrecognized' in comment.lower()
   if not known:
    bad.append({'text': text, 'details': comment})
  for _, row in issues.iterrows():
   text = str(row.get('Line_Text', '')).strip()
   details = str(row.get('Details', ''))
   known = text == 'set schedule "always"' and 'syntax is unrecognized' in details.lower()
   if not known:
    bad.append({'text': text, 'details': details})
  results.append({'snapshot': name, 'validation_gate': 'passed' if not bad else 'blocked', 'unexpected_issues': bad})
  if bad:
   (ROOT / ('live_' + args.mode + '_results.json')).write_text(json.dumps({'mode': args.mode, 'validation_status': 'blocked', 'results': results}, indent=2, default=str))
   raise RuntimeError('Snapshot validation blocked: unexpected parsing/conversion issues. Review warnings; no traffic PASS can validate an ignored policy.')
  return name
 def check(name,src,dst,start,proto,port,expected,scope='exact modeled endpoint flow'):
  kw={'srcIps':src,'dstIps':dst,'ipProtocols':[proto]}
  if port is not None:kw['dstPorts']=str(port)
  ans=bf.q.reachability(pathConstraints=PathConstraints(startLocation=start),headers=HeaderConstraints(**kw),actions='success,failure').answer()
  if not hasattr(ans,'frame'):raise RuntimeError('No result table: '+str(ans))
  f=ans.frame();ds=set();traces=[]
  for _,row in f.iterrows():
   for t in row['Traces']:ds.add(str(t.disposition));traces.append(str(t))
  # Any empty result or unexpected/mixed disposition is not a pass.
  ok=bool(ds) and (ds=={'ACCEPTED'} if expected=='allow' else ds=={'DENIED_OUT'})
  label=f'{name}: {src} -> {dst} {proto}/{port or "-"}'
  print(label,sorted(ds),'PASS' if ok else 'FAIL / REVIEW')
  results.append({'label':label,'coverage':scope,'expected':expected,'dispositions':sorted(ds),'passed':ok,'traces':traces})
  if not ok:problems.append(label)
 if args.mode=='builtins':
  for variant,expected in [('allow','allow'),('deny','deny')]:
   name=load(ROOT/'checks'/('s8_builtin_'+variant),'builtin-'+variant)
   for proto,port in [('TCP',22),('TCP',443),('UDP',53),('ICMP',None)]:check(name,'10.10.10.10','10.10.20.10','it-pc',proto,port,expected,'four protocol/port probes; not exhaustive')
  print('Explicit all/ALL definitions tested; only policy 5 differs between copies. Results cover these probes, not all IPv4 traffic.')
 else:
  name=load(ROOT/'package/network','full-baseline')
  endpoints={'ext-pc':'203.0.113.10','it-pc':'10.10.10.10','hr-pc':'10.10.20.10','app-s':'10.10.30.10','db-s':'10.10.40.10','web-s':'10.10.50.10'}
  flows=[('ext-pc','web-s',443,'allow'),('it-pc','web-s',443,'allow'),('hr-pc','web-s',443,'allow'),('web-s','app-s',8443,'allow'),('app-s','db-s',1433,'allow'),('it-pc','app-s',22,'allow'),('hr-pc','app-s',22,'deny'),('it-pc','ext-pc',443,'allow'),('hr-pc','ext-pc',443,'allow')]
  for s,d,port,out in flows:check(name,endpoints[s],endpoints[d],s,'TCP',port,out)
  pairs=[('it-pc','db-s'),('hr-pc','db-s'),('ext-pc','app-s'),('ext-pc','db-s'),('ext-pc','it-pc'),('ext-pc','hr-pc'),('web-s','db-s'),('web-s','it-pc'),('web-s','hr-pc'),('app-s','ext-pc'),('db-s','ext-pc'),('hr-pc','it-pc')]
  for s,d in pairs:
   for proto,port in [('TCP',22),('TCP',443),('TCP',1433),('UDP',53),('ICMP',None)]:check(name,endpoints[s],endpoints[d],s,proto,port,'deny','sample only: selected hosts/protocols/ports')
  for s in ('ext-pc','it-pc','hr-pc'):check(name,endpoints[s],endpoints['web-s'],s,'TCP',22,'deny')
  check(name,endpoints['web-s'],endpoints['app-s'],'web-s','TCP',22,'deny')
  for ip in ('10.10.10.21','10.10.10.50','10.10.10.200'):
   check(name,ip,endpoints['app-s'],'@enter(i-fw[vlan10])','TCP',22,'deny','sample of other IT addresses; starts at firewall ingress')
  print('Baseline checks are forward-flow checks. They do NOT validate sessions, full subnet coverage, all IP traffic, or service health.')
 out=ROOT/('live_'+args.mode+'_results.json');out.write_text(json.dumps({'mode':args.mode,'results':results,'failed_checks':problems},indent=2,default=str))
 print('Saved',out)
 return 1 if problems else 0
if __name__=='__main__':
 try:sys.exit(main())
 except Exception as e:print('CHECK INCOMPLETE:',type(e).__name__,str(e));sys.exit(2)
