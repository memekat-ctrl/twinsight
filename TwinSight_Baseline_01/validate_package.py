"""Local consistency checks only; does not replace Batfish validation."""
from pathlib import Path
import json,re,ipaddress
p=Path(__file__).parent/'package'
def load(f):return json.loads((p/f).read_text())
a=load('assets.json')['assets'];by={x['id']:x for x in a}
assert len(by)==len(a)==12
for x in a:
 t=(p/x['config_file']).read_text();match=re.search(r'(?:hostname |set hostname ")([^"\s]+)',t)
 assert match and match.group(1).lower()==x['batfish_node']
 if 'ip' in x:
  ipaddress.ip_interface(x['ip']+'/24');assert x['interfaces']==['GigabitEthernet0/0']
edges=load('network/batfish/layer1_topology.json')['edges'];assert len(edges)==11
used=set()
for e in edges:
 for end in e.values():
  n=end['hostname'];port=end['interfaceName'];assert n in by and port in by[n]['interfaces'],(n,port)
  assert (n,port) not in used,(n,port);used.add((n,port))
r=load('requirements.json');assert len(r['access'])==17
for q in r['access']:
 assert all(s in r['scopes'] for s in q['sources']+q['destinations'])
for kind in ('services','interfaces'):
 for q in r[kind]:assert q['asset_id'] in by
 for rec in load('evidence/'+kind+'.json')['records']:
  assert rec['asset_id'] in by and rec['synthetic'] is True and rec['observed_at']
  if kind=='interfaces':assert rec['interface'] in by[rec['asset_id']]['interfaces']
assert r['scopes']['other_it']['exclude_ips']==['10.10.10.10']
print('PASS: 12 configs, 11 cables, 17 access requirements, and evidence references are internally consistent.')
print('This does not prove parsing, modeled reachability, or live service behavior.')
