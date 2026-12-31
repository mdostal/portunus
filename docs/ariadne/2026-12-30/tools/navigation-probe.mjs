import {chromium} from './ariadne/node_modules/playwright/index.mjs';
import {writeFile,mkdir} from 'node:fs/promises';
const targets=[['heimdall','http://127.0.0.1:14870',['/dashboard','/dashboard/fleet','/dashboard/models','/dashboard/routing','/dashboard/settings']],['mnemosyne','http://127.0.0.1:18477',['/ui/','/ui/search','/ui/graph','/ui/personas','/ui/memory-levels','/ui/lanes']],['portunus','http://127.0.0.1:17781',['/','/?tab=requests','/?tab=map','/?tab=project','/?tab=inventory','/?tab=search','/?tab=settings','/?tab=about']]];
const b=await chromium.launch();
try {for(const [repo,origin,paths] of targets){
 if(process.env.REVIEW_REPO && process.env.REVIEW_REPO!==repo)continue;
 const out=`${repo}/docs/ariadne/2026-12-30/${process.env.REVIEW_NAV_DIR||'navigation'}`;await mkdir(out,{recursive:true});const rows=[];
 for(const width of [390,1280]) for(const colorScheme of ['light','dark']) {
  const c=await b.newContext({viewport:{width,height:900},colorScheme,reducedMotion:'reduce'});
  await c.route('**/*',r=> ['GET','HEAD','OPTIONS'].includes(r.request().method())?r.continue():r.abort());
  const p=await c.newPage();
  for(const [i,path] of paths.entries()){
   const errors=[];const listener=e=>errors.push(e.message);p.on('pageerror',listener);
   await p.goto(origin+path);await p.waitForTimeout(800);
   if(repo==='portunus')await p.locator('.skeleton').waitFor({state:'hidden',timeout:10000}).catch(()=>{});
   const d=await p.evaluate(()=>({overflow:document.documentElement.scrollWidth-innerWidth,title:document.title,heading:document.querySelector('main h1,main h2,.page-title')?.textContent?.trim(),visibleText:document.querySelector('main')?.innerText.slice(0,300),reducedAnimations:document.getAnimations().filter(a=>a.playState==='running').length}));
   await p.screenshot({path:`${out}/${i}-${width}-${colorScheme}.png`});rows.push({path,width,colorScheme,...d,errors});p.off('pageerror',listener);
  }await c.close();
 }
 await writeFile(`${out}/results.json`,JSON.stringify(rows,null,2)+'\n');console.log(repo,rows.length,'routes/themes/widths',rows.filter(x=>x.overflow||x.errors.length||x.reducedAnimations));
}
// The repaired navigation must hit the real controls, including at phone width.
const rows=[];
for(const width of [390,1280]){
 const p=await b.newPage({viewport:{width,height:900},reducedMotion:'reduce'});await p.goto('http://127.0.0.1:18080/mnemosyne/docs/');
 const buttons=await p.locator('.nav-actions > *').evaluateAll(es=>es.map(e=>{const r=e.getBoundingClientRect(); const hit=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);return {label:e.textContent.trim(),width:r.width,height:r.height,receivesPointer:e===hit||e.contains(hit)}}));
 await p.locator('[data-theme-btn]').click();rows.push({width,buttons,theme:await p.locator('html').getAttribute('data-theme')});await p.close();
}
await writeFile('mnemosyne/docs/ariadne/2026-12-30/navigation-hit-test.json',JSON.stringify(rows,null,2)+'\n');
}finally{await b.close()}
