const {chromium}=require('playwright-core');
const path=require('path');
const fs=require('fs');
const assert=require('node:assert/strict');
const axePath=require.resolve("axe-core/axe.min.js");
const root=path.resolve(process.argv[2]||'site');
const live=process.argv.includes('--live');
const base='https://getzilla.app';
const screens=[320,360,375,390,409,600,641,768,801,920,981,1024,1150,1280,1440,1920];
const pages=['/','/guides','/templates','/services','/guides/ai-code-refactoring','/services/test-automation','/templates/technical-debt-register','/privacy','/cookies','/terms'];
const issues=new Set();
(async()=>{
 const options={headless:true};
 if(process.env.CHROME_PATH)options.executablePath=process.env.CHROME_PATH;
 else options.channel='chrome';
 const browser=await chromium.launch(options);
 try{
  const ctx=await browser.newContext({reducedMotion:'reduce'});
  await ctx.route('**/*',async r=>{
    const url=new URL(r.request().url());
    if(url.origin!==base)return r.fulfill({contentType:'text/javascript',body:''});
    if(live)return r.continue();
    const file=path.resolve(root,'.'+url.pathname);
    if(!(file===root||file.startsWith(root+path.sep)))return r.abort();
    return r.fulfill({path:path.extname(file)?file:path.join(file,'index.html')});
  });
  const page=await ctx.newPage();
  page.setDefaultTimeout(5000);
  page.on('pageerror',err=>issues.add(err.message));
  page.on('response',resp=>{if(resp.status()>=400)issues.add(resp.url()+' '+resp.status());});
  for(const route of pages){
   await page.goto(base+route,{timeout:25000});
   await page.evaluate(()=>document.fonts.ready);
   for(const width of screens){
    await page.setViewportSize({width,height:860});
    const result=await page.evaluate(()=>{
     const h=document.querySelector('h1'), ls=getComputedStyle(h).lineHeight;
     return [document.documentElement.scrollWidth,innerWidth,Math.round(h.offsetHeight/parseFloat(ls)),document.fonts.check('16px Onest')];
    });
    if(result[0]!==width||result[1]!==width||!result[3]||(route==='/'&&result[2]!==2))issues.add([route,width,result].join(' '));
   }
   if(!live||route==='/'){
    await page.addScriptTag({path:axePath});
    for(const width of [390,1280]){
      await page.setViewportSize({width,height:900});
      const violations=await page.evaluate(async()=>(await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}})).violations.map(v=>[v.id,v.nodes.length,v.nodes[0].target,v.nodes[0].failureSummary]));
      violations.forEach(v=>issues.add(route+' '+width+' '+JSON.stringify(v)));
    }
   }
   if(route==='/'){
    await page.setViewportSize({width:1280,height:840});
    await page.locator('.desktop summary').click();
    assert(await page.locator('.desktop .popover').isVisible());
    await page.keyboard.press('Escape');
    assert(await page.locator('.desktop .popover').isHidden());
    await page.locator('.hero .btn').first().click();
    assert(page.url().endsWith('#how'));
    for(const which of ['docs-report','pr-report','api-report']){
      await page.locator('[data-choice="'+which+'"]').click();
      assert.equal(await page.locator('.report:visible').count(),1);
      assert(await page.locator('#'+which).isVisible());
    }
    await page.locator('[data-os="win"]').click();
    assert.equal(await page.locator('.command:visible code').textContent(),'py -3 scripts/getzilla_demo.py --open');
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.copiedText=text;}}}));
    await page.locator('.copy').click();
    assert.equal(await page.evaluate(()=>window.copiedText),'py -3 scripts/getzilla_demo.py --open');
    await page.locator('[data-os="unix"]').click();
    assert.equal(await page.locator('.command:visible code').textContent(),'python3 scripts/getzilla_demo.py --open');
    await page.setViewportSize({width:375,height:835});
    await page.locator('.mobile summary').click();
    await page.locator('.mobile a[href="#enterprise"]').click();
    assert(page.url().endsWith('#enterprise'));
    assert(await page.locator('.mobile .popover').isHidden());
   }
   if(['/templates','/guides'].includes(route)){
     await page.locator('input[type="search"]').fill('FastAPI');
     assert.equal(await page.locator('#lib-results li:visible').count(),1);
     await page.locator('select').selectOption({label:'Refactoring'});
     assert(await page.locator('.lib-empty').isVisible());
     await page.locator('.lib-reset').click();
     assert.equal(await page.locator('#lib-results li:visible').count(),route==='/guides'?81:89);
   }
   if(route==='/guides/ai-code-refactoring'){
     await page.locator('.lib-jump').click();assert(page.url().endsWith('#working-sheet'));
     assert.equal(await page.locator('.toc details').count(),1);
     assert.equal(await page.locator('a[download]').count(),1);
   }
  }
  if(!live){
    const noJS=await browser.newContext({javaScriptEnabled:false});
    await noJS.route('**/*',r=>{
      const u=new URL(r.request().url());
      if(u.origin!==base)return r.abort();
      const f=path.resolve(root,'.'+u.pathname);
      return r.fulfill({path:path.extname(f)?f:path.join(f,'index.html')});
    });
    const simple=await noJS.newPage();
    await simple.goto(base+'/');
    assert.equal(await simple.locator('.report:visible').count(),3);
    assert.equal(await simple.locator('.command:visible').count(),2);
    await simple.goto(base+'/guides');
    assert.equal(await simple.locator('#lib-results li:visible').count(),81);
    await noJS.close();
  }
  console.log({live,pages:pages.length,layouts:pages.length*screens.length,issues:[...issues]});
  if(issues.size)process.exitCode=1;
 }finally{await browser.close()}
})().catch(err=>{console.error(err,[...issues]);process.exitCode=1});
