// Local dictionaries and profile candidates, assembled into reviewable stages.
let dictionaries=[],smartGeneration=null,smartPending='',smartWorking=false,smartSnapshot='';
const wordMeta=new Map();
const smartStyle=document.createElement('style');smartStyle.textContent='.smart-fields{display:grid;grid-template-columns:1fr 1fr;gap:14px}.smart-fields textarea{min-height:90px}.smart-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}.smart-preview{font:12px/1.9 Consolas,Microsoft YaHei UI,monospace;max-height:170px;overflow:auto;white-space:pre-wrap;padding:12px;background:#fff;border:1px solid #e1e8f4;border-radius:8px;margin-top:14px}.smart-meta{font-size:12px;line-height:1.9;color:#637798;margin-top:12px}.smart-tag{color:#3867ed;font-size:10px;font-weight:600}';document.head.append(smartStyle);
const profileChoice=document.createElement('button');profileChoice.className='hint-choice';profileChoice.dataset.hint='profile';profileChoice.innerHTML='<span class="tileicon">人</span><div><strong>我知道姓名、生日或常用词 <span class="smart-tag">推荐</span></strong><small>本机生成大小写、日期、中文拼音与符号组合，先预览再尝试。</small></div>';$('workflowChoices').querySelector('.hint-list').prepend(profileChoice);profileChoice.onclick=()=>{selectHint('profile');showStep(2)};
const unknownChoice=document.querySelector('[data-hint=none]');unknownChoice.querySelector('strong').textContent='我没有线索，先试常见密码';unknownChoice.querySelector('small').textContent='从内置中文/通用小字典开始，分阶段扩大；不会自动启动海量 PCFG。';
const dictionaryField=document.createElement('div');dictionaryField.className='field';dictionaryField.innerHTML='<label for="builtinDictionary">内置字典</label><select id="builtinDictionary"><option value="">选择内置字典，或在下方导入自己的字典</option></select><small id="dictionaryNote">字典在本地，无需联网运行。</small><div class="row" style="margin-top:12px"><select id="rulePreset" aria-label="字典变形"><option value="plain">仅尝试词本身</option><option value="light">轻量规则：大小写、常见数字和符号后缀</option></select></div>';$('wordlist').closest('.field').prepend(dictionaryField);
const smartBox=document.createElement('div');smartBox.className='method-builder hidden';smartBox.id='smartBox';smartBox.innerHTML=`
<div class="cardhead"><h3>按线索组合候选</h3><button class="linkbtn" id="fillJenny" style="margin-left:auto">填入 Jenny 示例</button></div>
<div id="profileFields"><div class="smart-fields"><div><label for="profileNames">姓名 / 昵称 / 用户名</label><textarea id="profileNames" placeholder="例如 Jenny，或王小明；多个词可换行"></textarea></div><div><label for="profileBirthdays">生日 / 重要日期</label><textarea id="profileBirthdays" placeholder="例如 2000-01-03；也可只写 2000"></textarea></div></div><div class="field" style="margin-top:14px"><label for="profileWords">其他已知关键词（可选）</label><textarea id="profileWords" rows="2" placeholder="英文别名、拼音读法、城市、公司、常用词根…"></textarea><small>中文姓名自动加入无声调拼音、首字母及部分名字形式；多音字请在这里补充正确读法。</small></div>
<details><summary>自定义组合规则与候选上限</summary><div class="grid2"><div class="field"><label for="profileSuffixes">后缀（逗号分隔）</label><input id="profileSuffixes" value="!,@,#,123,1234,520,1314"></div><div class="field"><label for="profileSeparators">连接符（始终包含直接拼接）</label><input id="profileSeparators" value="_,@,-"></div></div><div class="grid2"><div><label for="profileMin">最短长度（字符）</label><input id="profileMin" type="number" min="1" max="128" value="1"></div><div><label for="profileMax">最长长度（字符）</label><input id="profileMax" type="number" min="1" max="128" value="32"></div></div><div style="margin-top:14px"><label for="profileLimit">候选上限</label><select id="profileLimit"><option value="20000">20,000 · 优先相关组合</option><option value="50000">50,000 · 扩大组合</option><option value="200000">200,000 · 更大范围</option></select></div><label class="checkbox" style="margin-top:12px"><input id="profileExtended" type="checkbox" checked>加入词根重复、前缀与词根之间组合</label><label class="checkbox"><input id="profileLeet" type="checkbox">加入少量字母替换（如 a→@、e→3）</label></details>
<div class="smart-actions"><button id="generateProfile">生成并预览</button><button id="useProfile" disabled>使用这份候选</button><button id="exportProfile" disabled>导出字典</button></div><div id="profileSummary" class="smart-meta">先尝试原始线索，再组合日期，最后加入符号；去重后按此顺序输出，不随机打乱。</div><pre id="profilePreview" class="smart-preview hidden"></pre></div>
<div class="divider"></div><h3>分阶段恢复计划</h3><div class="grid2" style="margin-top:14px"><div><label for="stageBudget">每阶段时间上限</label><select id="stageBudget"><option value="30">30 秒</option><option value="60" selected>60 秒</option><option value="300">5 分钟</option></select></div><div><label for="planBreadth">范围</label><select id="planBreadth"><option value="quick">优先：线索 + 小字典</option><option value="expanded">扩大：再加中文 10 万</option></select></div></div><label class="checkbox" style="margin-top:14px"><input id="includeChineseWords" type="checkbox">再加入中文汉字词语和拼音词表</label><div class="smart-actions"><button id="buildSmartPlan" class="primary">生成分阶段计划 →</button></div><p class="tip">计划会先展示供你检查，再手动开始。某阶段候选耗尽或达到时间上限后进入下一阶段；找到全部目标即停止。时间上限不含引擎初始化。</p>`;
$('searchScope').after(smartBox);
const smartSelect=selectHint;selectHint=function(value){
 const smart=value==='profile'||value==='none';
 if(smart){smartSelect('known');hint=value;$('knownBuilder').classList.add('hidden');$('profileFields').classList.toggle('hidden',value!=='profile');$('fillJenny').classList.toggle('hidden',value!=='profile');$('attack').value='0';if(value==='none')chooseBuiltin('chinese10k');}
 else smartSelect(value);
 smartBox.classList.toggle('hidden',!smart);document.querySelectorAll('.hint-choice').forEach(e=>e.classList.toggle('selected',e.dataset.hint===value));update();
};
function chooseBuiltin(id){const dict=dictionaries.find(d=>d.id===id);if(!dict)return;$('builtinDictionary').value=id;$('wordlist').value=dict.path;wordMeta.set(dict.path,{count:dict.count,label:dict.label});$('dictionaryNote').textContent=dict.note+' · '+dict.count.toLocaleString()+' 条';update();persist();}
$('builtinDictionary').onchange=()=>chooseBuiltin($('builtinDictionary').value);
$('rulePreset').onchange=()=>{$('rules').value=$('rulePreset').value==='light'?smartLightRules:'';update();persist()};
let smartLightRules='';const lightRuleCount=14;
function profileInput(){return {names:$('profileNames').value,birthdays:$('profileBirthdays').value,words:$('profileWords').value,suffixes:$('profileSuffixes').value,separators:$('profileSeparators').value,limit:Number($('profileLimit').value),minLength:Number($('profileMin').value),maxLength:Number($('profileMax').value),extended:$('profileExtended').checked,leet:$('profileLeet').checked}}
function requestProfile(action='preview'){
 if(busy||preparing||smartWorking)return toast('请等待当前操作结束');smartWorking=true;preparing=true;smartPending=action;smartSnapshot=JSON.stringify(profileInput());$('generateProfile').disabled=true;$('buildSmartPlan').disabled=true;$('wizardNext').disabled=true;$('profileSummary').textContent='正在本机生成并去重候选…';send('profile',{profile:profileInput()});
}
$('generateProfile').onclick=()=>requestProfile();
const profileFields=['profileNames','profileBirthdays','profileWords','profileSuffixes','profileSeparators','profileLimit','profileMin','profileMax','profileExtended','profileLeet'];
for(const id of profileFields)$(id).addEventListener('input',()=>{smartGeneration=null;$('useProfile').disabled=true;$('exportProfile').disabled=true;$('profileSummary').textContent='线索已更改，请重新生成候选。'});
$('fillJenny').onclick=()=>{$('profileNames').value='Jenny';$('profileBirthdays').value='2000-01-03';$('profileWords').value='';smartGeneration=null;$('useProfile').disabled=true;$('exportProfile').disabled=true;$('profileSummary').textContent='示例已填入，点击生成并预览。'};
function useGeneration(){if(!smartGeneration)return toast('请先生成候选');$('attack').value='0';$('wordlist').value=smartGeneration.path;$('rules').value='';$('rulePreset').value='plain';wordMeta.set(smartGeneration.path,{count:smartGeneration.count,label:'姓名 / 生日线索组合'});update();persist();}
$('useProfile').onclick=()=>{useGeneration();toast('已应用候选，可点击下一步或生成分阶段计划')};
$('exportProfile').onclick=()=>{if(smartGeneration)send('export_dictionary',{path:smartGeneration.path})};
function stageFor(path,label,count,rules=''){
 const c={...config(),attack:'0',wordlist:path,wordlist2:'',rules,stageLabel:label,wordCount:count,ruleCount:rules?lightRuleCount:1,runtime:$('stageBudget').value,optimized:false,increment:false,customCharset:'',incrementMin:''};validate(c);return c;
}
function makeSmartPlan(){
 if(!dictionaries.length)return toast('未找到内置字典，请完整解压便携包的 assets 目录');
 try{
  const stages=[];if(hint==='profile'&&smartGeneration)stages.push(stageFor(smartGeneration.path,'按姓名 / 生日组合',smartGeneration.count));
  for(const id of ['chinese10k','common10k']){const d=dictionaries.find(d=>d.id===id);if(d)stages.push(stageFor(d.path,d.label,d.count));}
  const chinese=dictionaries.find(d=>d.id==='chinese10k');if(chinese&&smartLightRules)stages.push(stageFor(chinese.path,'中文小字典 + 轻量规则',chinese.count,smartLightRules));
  if($('planBreadth').value==='expanded'){const d=dictionaries.find(d=>d.id==='chinese100k');if(d)stages.push(stageFor(d.path,d.label,d.count));}
  if($('includeChineseWords').checked)for(const id of ['hanzi','pinyin']){const d=dictionaries.find(d=>d.id===id);if(d)stages.push(stageFor(d.path,d.label,d.count));}
  if(!stages.length)throw Error('没有可用阶段');plan=stages;showStep(3);toast('已生成 '+stages.length+' 个阶段，检查后再开始');
 }catch(e){toast(e.message)}
}
$('buildSmartPlan').onclick=()=>{if(hint==='profile'&&!smartGeneration)requestProfile('plan');else makeSmartPlan()};
const smartNext=$('wizardNext').onclick;$('wizardNext').onclick=()=>{if(step===2&&hint==='profile'&&!smartGeneration){requestProfile('use-next');return}if(step===2&&hint==='profile')useGeneration();smartNext()};
const smartConfig=config;config=function(){const c=smartConfig(),meta=wordMeta.get(c.wordlist);if(meta){c.wordCount=meta.count;c.stageLabel=meta.label;c.ruleCount=c.rules===smartLightRules?lightRuleCount:1;}return c};
const smartApply=apply;apply=function(c){if(c?.wordCount)wordMeta.set(c.wordlist,{count:c.wordCount,label:c.stageLabel||'已保存的字典'});smartApply(c)};
const smartScope=scopeDescription;scopeDescription=function(c){if(c.attack==='0'&&c.wordCount)return `${c.stageLabel||'字典'} · ${c.wordCount.toLocaleString()} 条${c.rules?' × '+(c.ruleCount||'?')+' 条规则（可能重复）':''} · 最多运行 ${c.runtime||'不限'} 秒。`;return smartScope(c)};
const smartRender=renderPlan;renderPlan=function(){smartRender();for(let i=0;i<plan.length;i++){if(plan[i].stageLabel){const title=$('attackPlan').children[i]?.querySelector('.plan-title');if(title)title.textContent=(i+1)+'. '+plan[i].stageLabel}}};
const smartReceive=window.receive;window.receive=function(e){
 if(e.type==='profile_done'||e.type==='profile_error'){
  preparing=false;smartWorking=false;$('generateProfile').disabled=false;$('buildSmartPlan').disabled=false;$('wizardNext').disabled=busy;
  if(e.type==='profile_error'){$('profileSummary').textContent=e.message;toast(e.message);smartPending='';return;}
  if(smartSnapshot!==JSON.stringify(profileInput())){smartPending='';$('profileSummary').textContent='线索已改变，旧结果未应用，请重新生成';return;}smartGeneration=e.generation;wordMeta.set(smartGeneration.path,{count:smartGeneration.count,label:'姓名 / 生日线索组合'});$('useProfile').disabled=false;$('exportProfile').disabled=false;$('profilePreview').classList.remove('hidden');$('profilePreview').textContent=smartGeneration.preview.join('\n');$('profileSummary').textContent='已生成 '+smartGeneration.count.toLocaleString()+' 个候选 · '+smartGeneration.tiers.map(t=>t.label+' '+t.count).join(' / ')+(smartGeneration.truncated?'。已达到上限，部分组合未生成；可调整条件或上限。':'。已完成当前模板组合，不代表覆盖所有可能密码。');
  const action=smartPending;smartPending='';if(action==='plan')makeSmartPlan();if(action==='use-next'){useGeneration();smartNext();}return;
 }
 if(e.type==='init'){
  dictionaries=e.dictionaries||[];for(const d of dictionaries)wordMeta.set(d.path,{count:d.count,label:d.label});const select=$('builtinDictionary');for(const d of dictionaries){const option=document.createElement('option');option.value=d.id;option.textContent=d.label+' · '+d.count.toLocaleString();select.append(option)}
  smartLightRules=e.data.replaceAll('\\','/')+'/../assets/rules/light.rule';
 }
 smartReceive(e);
};
