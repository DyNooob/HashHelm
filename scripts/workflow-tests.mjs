import {Window} from '../tests/browser/node_modules/happy-dom/lib/index.js';
import fs from 'node:fs';import assert from 'node:assert/strict';
const w=new Window({url:'https://hashhelm.test'}),messages=[];
w.ipc={postMessage:s=>messages.push(JSON.parse(s))};w.HTMLElement.prototype.scrollIntoView=function(){};w.scrollTo=()=>{};w.confirm=()=>true;w.TextDecoder=TextDecoder;
const html=fs.readFileSync('ui/index.html','utf8').replace('<!-- LICENSE -->',fs.readFileSync('LICENSE','utf8').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'));
w.document.write(html.replace(/<script>[\s\S]*?<\/script>/,'').replace('/* STYLES */',fs.readFileSync('ui/style.css','utf8')));
for(const file of ['core','i18n','workbench','updates','tools','hashes','app'])w.eval(fs.readFileSync('ui/'+file+'.js','utf8'));
const $=id=>w.document.getElementById(id),click=id=>$(id).click(),last=op=>messages.filter(m=>m.op===op).at(-1);
const dicts=[['chinese10k','zh.txt',10000],['common10k','common.txt',10001],['chinese100k','large.txt',100000],['hanzi','hanzi.txt',7776],['pinyin','pinyin.txt',7744]].map(([id,f,count])=>({id,label:id,count,path:'D:/app/assets/wordlists/'+f}));
const jobs=[];
function job(spec){const j={spec,state:'queued',stages:spec.stages.map(()=>({state:'pending'})),exclusive:true,deviceKeys:[],fileKeys:[],queuedAt:Date.now(),finishedAt:null,waitReason:''};jobs.push(j);return j;}
function publish(){w.receive({type:'queue_state',queue:{jobs:structuredClone(jobs),paused:false,maxParallel:2,activeCount:jobs.filter(j=>j.state==='running').length}});}
function event(j,stage,event){w.receive({type:'queue_event',id:j.spec.id,stage,event});}
function importFile(path,mode,format='ZIP'){click('homeRecover');w.receive({type:'picked',field:'target',path});const m=last('import');w.receive({type:'imported',id:m.id,source:path,hashPath:path+'.hash',format,mode,note:'read-only',members:[]});return m;}
w.receive({type:'init',engine:'D:/app/hashcat/hashcat.exe',engineExists:true,data:'D:/app/workspace',resources:'D:/app',config:null,dictionaries:dicts,inputStats:{words:{},rules:{'D:/app/assets/rules/light.rule':{count:'16'}}},queue:{jobs:[],paused:false,maxParallel:2,activeCount:0}});
assert.equal($('environmentText').textContent,'引擎文件已找到');click('homeRecover');assert.equal(last('pick').field,'target');
w.receive({type:'picked',field:'target',path:'D:/有 空格/photos.zip'});const imp=last('import');assert.equal($('wizardNext').disabled,true);
w.receive({type:'imported',id:imp.id-1,source:'stale',hashPath:'stale',format:'ZIP',members:[]});assert.equal($('target').value,'');
w.receive({type:'imported',id:imp.id,source:imp.path,hashPath:'D:/app/workspace/target.hash',format:'ZIP · ZipCrypto',mode:17200,note:'read-only',members:[{index:0,name:'<img src=x>',size:12}],selected:0});
assert.equal($('zipMember').querySelector('img'),null);click('wizardNext');w.document.querySelector('[data-kind=profile]').click();click('fillJenny');click('wizardNext');
const pr=last('profile');assert.equal(pr.profile.names,'Jenny');w.receive({type:'profile_done',id:pr.id-1,generation:{path:'bad'}});assert.equal($('wizardNext').disabled,true);
w.receive({type:'profile_done',id:pr.id,generation:{count:2281,path:'D:/app/workspace/profiles/candidates.txt',preview:['Jenny','Jenny20000103!'],truncated:false}});
assert.equal($('attackPlan').children.length,4);assert.ok($('workloadRows').textContent.includes('2,281'));
const before=$('preview').textContent;click('wizardNext');const first=job(last('queue_submit').spec);
assert.ok(before.includes(w.HC.powershell(first.spec.engine,first.spec.stages[0].args)));assert.equal(messages.filter(m=>m.op==='run').length,0);assert.equal(first.spec.stages.length,4);
first.state='running';first.stages[0].state='running';publish();event(first,0,{type:'stage_start'});event(first,0,{type:'started',logPath:'D:/app/workspace/runs/1.log'});
event(first,0,{type:'lines',lines:[
 'Session..........: sample',
 'Status...........: Running',
 'Time.Estimated...: Fri Dec 18 08:16:41 2026 (1 min, 25 secs; Runtime limited: 59 secs)',
 'Speed.#01........: 116 H/s',
 'Progress.........: 0/9862 (0.00%)'
]});
assert.equal($('limitClock').textContent,'00:59');
assert.equal($('etaClock').textContent,'01:25');
assert.equal($('runStatus').textContent,'等待首批检查完成');
assert.equal($('percent').textContent,'0.00%');
event(first,0,{type:'lines',lines:['Restore.Sub......: #01:0/32768']});
assert.equal($('runStatus').textContent,'正在计算首批候选');
assert.equal($('percent').textContent,'0.00%');
assert.equal($('checkedCount').textContent,'0');
event(first,0,{type:'lines',lines:[
 'Session..........: sample',
 'Status...........: Aborted (Runtime)',
 'Time.Estimated...: Fri Dec 18 08:17:39 2026 (1 min, 24 secs; Runtime limit exceeded)',
 'Progress.........: 0/9862 (0.00%)'
]});
assert.equal($('limitClock').textContent,'00:00');
assert.equal($('etaClock').textContent,'—');
assert.ok($('progressContext').textContent.includes('完成 0 次检查'));
$('runStages').children[2].click();
assert.equal($('limitClock').textContent,'—');
click('followStage');
assert.equal($('limitClock').textContent,'00:00');
event(first,0,{type:'lines',lines:['Session..........: first','Speed.#01........: 1.20 MH/s','Progress.........: 5/10 (50.00%)','Candidates.#01...: Jenny -> Jenny!','Hardware.Mon.#01.: Temp: 64c Util: 92%']});
assert.equal($('percent').textContent,'50.00%');assert.equal($('speed').textContent,'1.20 MH/s');assert.ok($('candidateWindows').textContent.includes('Jenny -> Jenny!'));
click('homeRecover');assert.equal(last('pick').field,'target');assert.equal($('prepareFile').disabled,false);w.document.querySelector('[data-page=queue]').click();assert.ok($('queueList').textContent.includes(first.spec.name));
first.stages[0].state='limited';first.stages[1].state='running';publish();event(first,1,{type:'stage_start'});assert.equal($('checkedCount').textContent,'—');
first.state='found';first.stages[1].state='found';first.stages[2].state=first.stages[3].state='skipped';publish();assert.equal(last('results'),undefined,'Finishing off-page must not lock another workflow');assert.equal($('heartbeat').textContent,'该任务已经停止计算。');
[...$('queueList').querySelectorAll('button')].find(b=>b.textContent==='查看任务').click();const query=last('results');assert.ok(query);
w.receive({type:'results',id:query.id-1,entries:[{password_hex:'626164'}]});assert.ok(!$('resultEntries').textContent.includes('bad'));
assert.equal($('stopAux').classList.contains('hidden'),false);click('stopAux');assert.equal(last('stop').op,'stop');w.receive({type:'results_error',id:query.id,message:'结果读取已取消'});assert.equal($('resultNote').textContent,'结果读取已取消');
click('queryResults');w.receive({type:'results',id:last('results').id,entries:[{hash_hex:'68617368',password_hex:Buffer.from('王小明:abc?').toString('hex')}]});assert.ok($('resultEntries').textContent.includes('王小明:abc?'));
console.log('Queue workflow: stale replies/XSS, profile import, exact submitted argv, concurrent preparation, isolated telemetry, cleared stage counters and result cancellation passed.');
importFile('D:/four.hash',0,'哈希文本');click('wizardNext');assert.ok($('flowError').textContent.includes('算法'));$('rawHashMode').value='0';$('rawHashMode').dispatchEvent(new w.Event('input'));click('wizardNext');
w.document.querySelector('[data-kind=pattern]').click();click('letters4');$('planBreadth').value='only';click('wizardNext');assert.equal($('attackPlan').children.length,1);assert.ok($('workloadRows').textContent.includes('7,311,616'));
$('templateName').value='Four letters';click('saveTemplate');assert.equal(last('save').config.features.templates.length,1);$('templateSelect').value=last('save').config.features.templates[0].id;click('exportTemplate');const template=JSON.parse(last('export').text);assert.equal(last('export').kind,'template');assert.equal(template.stages[0].config.target,undefined);assert.equal(template.stages[0].config.engine,undefined);
click('applyTemplate');assert.ok($('preview').textContent.includes('D:/four.hash.hash'));assert.equal($('attackPlan').children.length,1);
click('analyzePlan');const analysis=last('analyze_plan');assert.equal($('stopAux').classList.contains('hidden'),false);w.receive({type:'preflight_done',id:analysis.id-1,stats:{words:{},rules:{}}});assert.equal($('wizardNext').disabled,true);w.receive({type:'preflight_done',id:analysis.id,stats:{words:{},rules:{}}});assert.equal($('wizardNext').disabled,false);
click('enqueuePlan');const second=job(last('queue_submit').spec);publish();assert.ok($('page-queue').classList.contains('active'));assert.ok(second.spec.stages[0].args.includes('?l?u'));assert.ok(!second.spec.stages[0].args.includes('--increment'));
click('pauseQueue');assert.equal(last('queue_control').action,'pause');$('queueParallel').value='1';$('queueParallel').dispatchEvent(new w.Event('change'));assert.equal(last('queue_control').limit,1);
[...$('queueList').querySelectorAll('button')].find(b=>b.textContent==='停止此任务').click();assert.equal(last('queue_control').id,second.spec.id);second.state='stopped';publish();
console.log('Preflight/templates: exact masks, stale statistics guards, target-independent template apply/export, queue pause/limit/cancel passed.');
click('probe');assert.equal(last('diagnose').engine,'D:/app/hashcat/hashcat.exe');assert.equal($('stopAux').classList.contains('hidden'),false);
const report={engine:'D:/app/hashcat/hashcat.exe',checkedAt:Date.now(),raw:'hashcat (v8.0.0)\nFailed to initialize NVIDIA RTC library.',issues:[{code:'cuda_rtc',severity:'warning',title:'CUDA 编译组件未就绪',detail:'已检测到 NVIDIA 驱动，但缺少或无法加载 CUDA Toolkit 的 NVRTC。OpenCL 回退仍可计算；请匹配驱动与 Toolkit 版本后重新检测，再对照测速。'}],devices:[{id:1,name:'GPU A',deviceType:'GPU',backend:'CUDA',memory:'8 GB',physicalKey:'pci:1'},{id:2,name:'GPU A',deviceType:'GPU',backend:'OpenCL',memory:'8 GB',physicalKey:'pci:1'},{id:3,name:'GPU B',deviceType:'GPU',backend:'OpenCL',memory:'8 GB',physicalKey:'pci:2'}]};
w.receive({type:'diagnosed',report});assert.ok($('diagnosticIssues').textContent.includes('CUDA 编译组件未就绪'));assert.equal($('diagnosticDevices').children.length,3);for(const input of $('diagnosticDevices').querySelectorAll('input'))input.checked=true;click('useDevices');assert.equal($('devices').value,'1,3');click('exportDiagnostics');assert.equal(last('export').kind,'diagnostic');assert.equal(JSON.parse(last('export').text).devices.length,3);
click('benchmark');assert.ok(last('run').args.includes('-B'));assert.ok(last('run').args.includes('1,3'));w.receive({type:'lines',lines:['Speed.#01........: 1.20 MH/s','Speed.#03........: 2.30 MH/s','Speed.#*.........: 3.50 MH/s']});w.receive({type:'finished',code:0,stopped:false});assert.equal(last('save').config.features.benchmarks.at(-1).rate,3500000);assert.ok($('benchmarkSummary').textContent.includes('3,500,000'));
console.log('Diagnostics/benchmark: findings, physical-alias selection, report export, pure-kernel/device flags and aggregate speed persistence passed.');
importFile('D:/mixed.zip',17200);click('wizardNext');w.document.querySelector('[data-kind=pattern]').click();$('lengthMin').value='1';$('lengthMax').value='2';$('enumerationCharset').value='01';$('knownPrefix').value='CTF?';$('knownSuffix').value='!';$('planBreadth').value='only';click('wizardNext');assert.equal($('attackPlan').children.length,2);
click('appendStage');w.document.querySelector('[data-kind=pattern]').click();click('wizardNext');assert.ok($('flowError').textContent.includes('无需重复加入'));assert.equal($('attackPlan').children.length,2);
w.document.querySelector('[data-kind=known]').click();$('knownCandidates').value='Jenny!';click('wizardNext');w.receive({type:'candidates',path:'D:/app/workspace/candidates-extra.txt'});assert.equal($('attackPlan').children.length,3);click('wizardNext');const mixed=job(last('queue_submit').spec);assert.equal(mixed.spec.stages[0].args.at(-1),'CTF???1!');mixed.state='running';mixed.stages[0].state='running';publish();event(mixed,0,{type:'stage_start'});
w.document.querySelector('[data-page=help]').click();for(let i=1;i<=25;i++)event(mixed,0,{type:'lines',lines:['Session..........: mixed','Progress.........: '+i+'/100','Candidates.#01...: <img src=x> -> abc']});assert.equal($('candidateWindows').querySelector('img'),null);
mixed.state='stopped';mixed.stages[0].state='stopped';publish();const saved=last('save').config.groups.find(g=>g.queueId===mixed.spec.id);assert.equal(saved.stages[0].telemetry.done,'25');assert.ok(saved.stages[0].snapshots.length<=20);$('runStages').children[1].click();assert.equal($('checkedCount').textContent,'—');$('runStages').children[0].click();assert.equal($('checkedCount').textContent,'25');click('exportProgress');assert.equal(last('export').kind,'progress');
$('composerTarget').value='D:/case/hash file.txt';$('composerMode').value='0';$('composerAttack').value='6';$('composerDictionary').value='D:/words.txt';$('composerMask').value='?d?d';click('composeArgs');assert.deepEqual(JSON.parse($('rawArgs').value).slice(-3),['D:/case/hash file.txt','D:/words.txt','?d?d']);
$('rawArgs').value='["--help","$(whoami)"]';click('rawRun');assert.deepEqual(last('run').args,['--help','$(whoami)']);w.receive({type:'finished',code:0,stopped:false});
assert.equal($('outcomeTitle').textContent,'命令已结束');
click('rawRun');w.receive({type:'lines',lines:[
 'Session..........: raw',
 'Status...........: Running',
 'Progress.........: 0/9862 (0.00%)',
 'Restore.Sub......: #01:0/32768'
]});
assert.equal($('runStatus').textContent,'正在计算首批候选');
w.receive({type:'finished',code:4,stopped:false});
assert.equal($('runStatus').textContent,'时间上限已到');
assert.equal($('limitClock').textContent,'00:00');
assert.ok($('progressContext').textContent.includes('完成 0 次检查'));
const timedOut = last('save').config.groups[0];
assert.equal(timedOut.state,'limited');
assert.equal(timedOut.stages[0].state,'limited');
console.log('Strategies: duplicate append prevention, mixed plans, fixed suffixes, off-page progress, safe snapshots, stage inspection and literal command editor passed.');
const imported={schema:1,name:'Imported template',stages:[{label:'Imported stage',config:JSON.parse('{"attack":3,"runtime":60,"mask":"?d?d","engine":"untrusted.exe","target":"other.hash","outfile":"overwrite.txt","__proto__":{"polluted":true}}')}]};
w.receive({type:'template_file',template:imported});const clean=last('save').config.features.templates.at(-1).stages[0].config;assert.equal(clean.attack,'3');assert.equal(clean.runtime,'60');assert.equal(clean.engine,undefined);assert.equal(clean.target,undefined);assert.equal(clean.outfile,undefined);assert.equal(Object.prototype.polluted,undefined);assert.equal($('queueList').querySelector('img'),null);
console.log('Template import: typed fields, untrusted file/engine overrides removed and no automatic execution passed.');
w.document.querySelector('[data-page=about]').click();assert.ok($('page-about').textContent.includes('Originally developed by DyNooob.'));assert.ok($('page-about').querySelector('.license-text').textContent.includes('HashHelm Attribution License'));$('page-about').querySelector('[data-external=website]').click();assert.equal(last('open_external').link,'website');
w.I18n.setPreferences({language:'en',theme:'dark'},true);w.I18n.apply();assert.equal(w.document.documentElement.lang,'en');assert.equal(w.document.documentElement.dataset.theme,'dark');assert.equal($('page-about').querySelector('h1').textContent,'About');assert.equal(last('save').config.preferences.language,'en');
const untranslated=[],walk=w.document.createTreeWalker(w.document.body,w.NodeFilter.SHOW_TEXT);let item;
while(item=walk.nextNode()){if(item.parentElement.closest('script,style,svg,pre,code,textarea,#profilePreview,#fileName,#filePillName,#reviewTarget,#monitorTitle,#monitorSource,.recent-row strong,.recent-row small,.history-info h2,.history-info p,.queue-info h2,#templateSelect option:not([value=""]),.result-hash,#zipMember'))continue;if(/[\u4e00-\u9fff]/.test(item.nodeValue))untranslated.push(item.nodeValue.trim());}
assert.deepEqual([...new Set(untranslated)].filter(v=>v!=='简体中文'),[]);
w.I18n.setPreferences({language:'zh-CN',theme:'light'},true);w.I18n.apply();assert.equal(w.document.documentElement.dataset.theme,'light');
console.log('Localization/attribution: English inventory, saved light/dark preferences, accessible credits/license and external-link IPC passed.');
// A Hashcat match must remain distinct from actual source-file verification.
importFile('D:/verify.zip',17200);const verifyImport=last('import');
w.receive({type:'imported',id:verifyImport.id,source:'D:/verify.zip',hashPath:'D:/verify.zip.hash',format:'ZIP',mode:17200,note:'read-only',members:[],selected:0,recordPath:'D:/app/workspace/imports/123/source.json'});
click('wizardNext');w.document.querySelector('[data-kind=known]').click();$('knownCandidates').value='sample';$('planBreadth').value='only';click('wizardNext');w.receive({type:'candidates',path:'D:/sample-candidates.txt'});click('wizardNext');
const verifyJob=job(last('queue_submit').spec);verifyJob.state='found';verifyJob.stages[0].state='found';publish();
click('queryResults');const sourceQuery=last('results');w.receive({type:'results',id:sourceQuery.id,entries:[{hash_hex:'68617368',password_hex:'73616d706c65'}]});
const verification=last('verify_file');assert.equal(verification.recordPath,'D:/app/workspace/imports/123/source.json');assert.equal(verification.passwordHex,'73616d706c65');assert.equal($('resultTitle').textContent,'引擎已找到候选密码');assert.equal($('stopAux').classList.contains('hidden'),false);
w.receive({type:'file_verified',id:verification.id-1,receipt:{status:'verified'}});assert.ok($('resultEntries').textContent.includes('正在验证'));
w.receive({type:'file_verify_error',id:verification.id,message:'<img src=x> changed source'});assert.ok($('resultEntries').textContent.includes('未通过验证'));assert.equal($('resultEntries').querySelector('img'),null);assert.ok(![...$('resultEntries').querySelectorAll('button')].some(b=>b.textContent==='导出解密副本…'));
[...$('resultEntries').querySelectorAll('button')].find(b=>b.textContent==='验证原文件').click();
w.receive({type:'file_verified',id:last('verify_file').id,receipt:{status:'verified',sourceSha256:'abc',scope:'所选项',method:'CRC32',bytes:3},reportPath:'D:/report.json'});assert.equal($('resultTitle').textContent,'原文件验证通过');
w.I18n.setPreferences({language:'en',theme:'dark'});w.I18n.apply();assert.equal($('resultTitle').textContent,'Source file verified');assert.ok($('resultEntries').textContent.includes('Export decrypted copy'));assert.ok($('resultEntries').textContent.includes('Verification details'));w.I18n.setPreferences({language:'zh-CN',theme:'light'});w.I18n.apply();
[...$('resultEntries').querySelectorAll('button')].find(b=>b.textContent==='导出解密副本…').click();assert.equal(last('verify_file').export,true);w.receive({type:'file_verify_error',id:last('verify_file').id,message:'导出已取消'});
console.log('Source verification: automatic matching, stale-response guards, error/XSS rendering, verified state and explicit export passed.');
w.document.querySelector('[data-page=logs]').click();click('refreshAppLog');assert.equal(last('application_log').op,'application_log');w.receive({type:'application_log',log:{path:'D:/app/workspace/logs/test.jsonl',text:'<img src=x> app started'},runtime:{source:'bundled',version:'157.0.4341.46'}});assert.equal($('applicationLog').querySelector('img'),null);assert.ok($('runtimeSummary').textContent.includes('157.0.4341.46'));click('exportSupportBundle');assert.equal(last('support_bundle').op,'support_bundle');w.I18n.setPreferences({language:'en',theme:'dark'});w.I18n.apply();assert.equal($('page-logs').querySelector('h1').textContent,'Logs and diagnostics');assert.ok($('runtimeSummary').textContent.includes('Using bundled WebView2'));assert.ok($('applicationLog').textContent.includes('<img src=x>'));console.log('Application diagnostics: log refresh, runtime selection, plain-text rendering, English labels and explicit support export passed.');
await w.happyDOM.close();
