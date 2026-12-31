import json, pathlib, subprocess, os, sys
root=pathlib.Path.cwd()
passnum=int(sys.argv[1])
targets=[('heimdall','app','http://127.0.0.1:14870/dashboard'),('heimdall','page','http://127.0.0.1:18080/heimdall/docs/'),('mnemosyne','app','http://127.0.0.1:18477/ui/'),('mnemosyne','page','http://127.0.0.1:18080/mnemosyne/docs/'),('portunus','app','http://127.0.0.1:17781/'),('portunus','page','http://127.0.0.1:18080/portunus-page/')]
for repo,surface,url in targets:
 if os.environ.get('REVIEW_TARGETS') and repo+'-'+surface not in os.environ['REVIEW_TARGETS'].split(','): continue
 d=root/repo/'docs'/'ariadne'/'2026-12-30'/(os.environ.get('REVIEW_PASS_DIR') or f'pass-{passnum}')/surface
 d.mkdir(parents=True,exist_ok=True)
 cfg={'target':repo+'-'+surface,'startUrl':url,'role':{'name':'isolated-local'},'outDir':str(d/'runs'),'budget':{'maxStates':1,'maxDepth':0,'timeLimitSec':60},'politeness':{'actionDelayMs':250,'settleTimeoutMs':1500},'contrast':{'maxStates':1,'uiLaws':True},'motion':{'enabled':True,'observeCrawl':True}}
 config=d/'config.json'; config.write_text(json.dumps(cfg,indent=2)+'\n')
 env={**os.environ,'ARIADNE_HOME':str(root/'audit-ariadne-home')}
 def run(args, log):
  p=subprocess.run(['node',str(root/'ariadne/bin/ariadne.js'),*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  (d/log).write_text(p.stdout)
  if p.returncode: print(p.stdout,flush=True); raise RuntimeError(args)
 run(['crawl','--config',str(config),'--viewports','390x844,1280x900'], 'crawl.log')
 for graph in sorted((d/'runs').glob('*/graph.json')):
  run(['contrast','--config',str(config),str(graph)],graph.parent.name+'-contrast.log')
  run(['digest','--config',str(config),str(graph.parent)],graph.parent.name+'-digest.log')
  run(['check',str(graph.parent)],graph.parent.name+'-check.log')
 print('Finished',passnum,repo,surface,flush=True)
