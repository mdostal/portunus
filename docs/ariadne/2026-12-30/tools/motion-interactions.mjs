import {chromium} from './ariadne/node_modules/playwright/index.mjs';
import {mkdir,writeFile} from 'node:fs/promises';
const targets=[['heimdall','http://127.0.0.1:14870/dashboard','.viewnav a[data-view-link="fleet"]'],['mnemosyne','http://127.0.0.1:18477/ui/','#jump-chips a[href="/ui/search#search"]'],['portunus','http://127.0.0.1:17781/','.tab-btn:has-text("Requests")']];
const b=await chromium.launch();
try{for(const [repo,url,selector] of targets){if(process.env.REVIEW_REPO && process.env.REVIEW_REPO!==repo)continue;const out=`${repo}/docs/ariadne/2026-12-30/${process.env.REVIEW_MOTION_DIR||'motion-interactions'}`;await mkdir(out,{recursive:true});const rows=[];
for(const width of [390,1280])for(const colorScheme of ['light','dark'])for(const reducedMotion of ['no-preference','reduce']){
 const c=await b.newContext({viewport:{width,height:900},colorScheme,reducedMotion});const p=await c.newPage();await p.goto(url);await p.waitForTimeout(500);await p.locator(selector).click();
 const samples=[];for(const delay of [0,80,350]){if(delay)await p.waitForTimeout(delay);samples.push({afterWaitMs:delay,animations:await p.evaluate(()=>document.getAnimations().map(a=>({name:a.animationName||a.transitionProperty,state:a.playState,duration:a.effect?.getComputedTiming().duration,iterations:a.effect?.getComputedTiming().iterations})))})}
 rows.push({width,colorScheme,reducedMotion,url:p.url(),samples});await c.close();
}await writeFile(`${out}/results.json`,JSON.stringify(rows,null,2)+'\n');console.log(repo,rows.length,'transition probes', 'reduced motion active',rows.filter(r=>r.reducedMotion==='reduce').flatMap(r=>r.samples).flatMap(s=>s.animations).filter(a=>a.state==='running').length);
}}finally{await b.close()}
