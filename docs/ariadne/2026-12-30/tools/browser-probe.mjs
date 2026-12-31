import {chromium} from './ariadne/node_modules/playwright/index.mjs';
import {mkdir,writeFile} from 'node:fs/promises';
const pass=process.argv[2];
const targets=[['heimdall','app','http://127.0.0.1:14870/dashboard'],['heimdall','page','http://127.0.0.1:18080/heimdall/docs/'],['mnemosyne','app','http://127.0.0.1:18477/ui/'],['mnemosyne','page','http://127.0.0.1:18080/mnemosyne/docs/'],['portunus','app','http://127.0.0.1:17781/'],['portunus','page','http://127.0.0.1:18080/portunus-page/']];
const browser=await chromium.launch();
try {
for (const [repo,surface,url] of targets) {
if(process.env.REVIEW_REPO && process.env.REVIEW_REPO!==repo)continue;
const out=`${repo}/docs/ariadne/2026-12-30/pass-${pass}/${surface}`;await mkdir(out,{recursive:true});
const records=[];
for(const width of [390,1280]) for(const colorScheme of ['light','dark']) for(const reducedMotion of ['no-preference','reduce']) {
 const context=await browser.newContext({viewport:{width,height:900},colorScheme,reducedMotion}); const page=await context.newPage();
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(url);await page.waitForTimeout(800);
 const before=await page.evaluate(()=>document.getAnimations().map(a=>({name:a.animationName||a.transitionProperty,state:a.playState,duration:a.effect?.getComputedTiming().duration,iterations:a.effect?.getComputedTiming().iterations})));
 const button=page.locator('button:visible').first(); if(await button.count()) {await button.hover({timeout:3000}).catch(()=>{});await button.focus();}
 await page.waitForTimeout(100);
 const details=await page.evaluate(()=>({background:getComputedStyle(document.body).backgroundColor,scheme:getComputedStyle(document.documentElement).colorScheme,scrollWidth:document.documentElement.scrollWidth,viewport:innerWidth,overflow:[...document.querySelectorAll('body *')].filter(e=>{const r=e.getBoundingClientRect();return r.width && (r.right>innerWidth+1||r.left < -1)&&getComputedStyle(e).position!=='fixed'}).slice(0,12).map(e=>({tag:e.tagName,cls:e.className,text:e.textContent.slice(0,60)})),animations:document.getAnimations().map(a=>({name:a.animationName||a.transitionProperty,state:a.playState,duration:a.effect?.getComputedTiming().duration,iterations:a.effect?.getComputedTiming().iterations})),focusVisible:document.activeElement?.matches(':focus-visible')}));
 if(reducedMotion==='reduce') await page.screenshot({path:`${out}/${width}-${colorScheme}.png`,fullPage:true});
 records.push({width,colorScheme,reducedMotion,before,...details,errors}); await context.close();
}
await writeFile(`${out}/browser-probes.json`,JSON.stringify(records,null,2)+'\n');
console.log(repo,surface,records.map(r=>`${r.width}/${r.colorScheme}/${r.reducedMotion}:overflow=${r.scrollWidth-r.viewport},animations=${r.animations.length},errors=${r.errors.length}`).join(' '));
}
} finally {await browser.close()}
