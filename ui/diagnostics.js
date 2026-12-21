// Make the actual search space explicit, and keep diagnostics separate from recovery.
const scopeBox=document.createElement('div');scopeBox.className='notice';scopeBox.id='searchScope';scopeBox.style.marginBottom='18px';settingsCard.querySelector('.cardhead').after(scopeBox);
const quick=document.createElement('button');quick.className='hint-choice';quick.dataset.hint='letters4';quick.innerHTML='<span class="tileicon">Aa</span><div><strong>已知是四位英文字母</strong><small>固定 4 位，覆盖大小写字母。7,311,616 个候选，无需字典。</small></div>';$('workflowChoices').querySelector('.hint-list').prepend(quick);
quick.onclick=()=>{selectHint('letters4');showStep(2)};
function syncPattern(silent=false){
 const min=Number($('lengthMin').value),max=Number($('lengthMax').value);
 const cs=[['charsetDigits','?d'],['charsetLower','?l'],['charsetUpper','?u'],['charsetSymbols','?s']].filter(([id])=>$(id).checked).map(([,v])=>v).join('');
 if(!cs||!Number.isInteger(min)||!Number.isInteger(max)||min<1||max<min||max>32){if(!silent)toast('请选择字符，并设置有效的 1–32 位长度范围');return false;}
 $('mask').value='?1'.repeat(max);$('increment').checked=min!==max;$('mask').dataset.charset=cs;$('mask').dataset.minimum=String(min);return true;
}
$('buildMask').onclick=()=>{if(syncPattern()){update();persist();toast('规律已应用')}};
for(const id of ['lengthMin','lengthMax','charsetDigits','charsetLower','charsetUpper','charsetSymbols'])$(id).addEventListener('input',()=>{if(syncPattern(true)){update();persist()}});
const chooseHint=selectHint;selectHint=function(value){
 if(!value)throw Error('请选择一种密码线索，工作台不会自动启动无限范围搜索');
 if(value==='letters4'){
  chooseHint('pattern');$('lengthMin').value='4';$('lengthMax').value='4';$('charsetDigits').checked=false;$('charsetLower').checked=true;$('charsetUpper').checked=true;$('charsetSymbols').checked=false;syncPattern();
 }else{chooseHint(value);if(value==='pattern')syncPattern(true);}
 if(value==='none'&&!$('runtime').value)$('runtime').value='60';update();
};
const maskSets={l:'abcdefghijklmnopqrstuvwxyz',u:'ABCDEFGHIJKLMNOPQRSTUVWXYZ',d:'0123456789',h:'0123456789abcdef',H:'0123456789ABCDEF',s:' !"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~'};
maskSets.a=maskSets.l+maskSets.u+maskSets.d+maskSets.s;
function maskWidths(mask,c,depth=0){
 if(depth>4)return null;const widths=[];
 for(let i=0;i<mask.length;i++){
  if(mask[i]!=='?'){widths.push(1n);continue;}const key=mask[++i];if(!key)return null;
  if(key==='?'){widths.push(1n);continue;}
  if(key==='1'){
   const custom=c.customCharset;if(!custom)return null;let chars='';
   for(let n=0;n<custom.length;n++){if(custom[n]==='?'){const t=custom[++n];if(!maskSets[t])return null;chars+=maskSets[t]}else chars+=custom[n]}
   widths.push(BigInt(new Set(chars).size));
  }else if(key==='b')widths.push(256n);else if(maskSets[key])widths.push(BigInt(maskSets[key].length));else return null;
 }
 return widths;
}
function searchSize(c){
 if(c.attack!=='3'||c.rules)return null;const widths=maskWidths(c.mask,c);if(!widths)return null;
 let total=0n,product=1n,min=c.increment?Number(c.incrementMin||1):widths.length;
 for(let i=0;i<widths.length;i++){product*=widths[i];if(i+1>=min)total+=product;}return total;
}
function scopeDescription(c){
 const count=searchSize(c);
 if(count!==null)return `明确范围：${c.mask} · ${count.toLocaleString()} 个候选${c.increment?'（包含较短长度）':''}。此策略不需要字典。`;
 if(c.attack==='4')return `PCFG 按概率生成，不是四位穷举，也不是随机猜测。当前未限制长度；默认模型可能包含数以万亿计候选。主机生成候选以避免超大的 GPU 批次，最多运行 ${c.runtime||'未设置'} 秒。`;
 return '范围取决于字典、规则与组合方式。已知长度或字符类型时，优先使用掩码。';
}
const diagnoseUpdate=update;update=function(){diagnoseUpdate();scopeBox.textContent=scopeDescription(config())};
const diagnoseArgs=argv;argv=function(c,path){const a=diagnoseArgs(c,path);if(c.attack==='4'&&!a.includes('-S'))a.splice(a.indexOf('--session'),0,'-S');return a};
const diagnoseValidate=validate;validate=function(c){diagnoseValidate(c);if(c.attack==='4'&&!c.runtime)throw Error('PCFG 需要设置时间上限，例如 60 秒；无限制任务可在完整命令中显式配置')};
const diagnosePlan=renderPlan;renderPlan=function(){diagnosePlan();for(let i=0;i<plan.length;i++){const row=$('attackPlan').children[i];if(row){const description=document.createElement('div');description.className='plan-sub';description.textContent=scopeDescription(plan[i]);row.children[0].append(description)}}};
const diagnosePage=showStep;showStep=function(next){diagnosePage(next);if(next===1)hint=null;};
// No preselected "no clues" branch. Choosing a branch is an explicit workflow step.
hint=null;document.querySelectorAll('.hint-choice').forEach(e=>e.classList.remove('selected'));

function showResults(task){
 if(busy||preparing)return toast('请等待当前任务结束');
 send('results',{engine:task.config.engine||$('engine').value,target:task.config.target,mode:task.config.hashMode});
 $('monitor').classList.add('workflow-monitor');$('runStatus').textContent='正在查询已恢复结果';
}
function continueTask(task){
 if(busy||preparing)return toast('请等待当前任务结束');
 if(task.config.attack==='4'&&!confirm('此任务将沿用原来的 PCFG 模型和搜索范围，继续不代表改为四位字母。建议载入配置并按已知线索新建任务。仍要继续原任务吗？'))return;
 launch([...task.args.filter(a=>a!=='--restore-position'),'--restore-position'],'恢复任务',task);
}
renderHistory=function(){
 const box=$('historyList');box.replaceChildren();if(!history.length){const p=document.createElement('p');p.textContent='还没有任务记录';box.append(p);return;}
 for(const task of history){
  const row=document.createElement('div');row.className='historyitem';const info=document.createElement('div'),title=document.createElement('strong'),sub=document.createElement('small');title.textContent=task.config.session;sub.textContent=task.date+' · '+task.state+' · '+(attackNames[task.config.attack]||'完整命令');info.append(title,sub);
  if(task.logPath){const note=document.createElement('small');note.textContent='独立日志：'+task.logPath;info.append(note)}
  const actions=document.createElement('div');actions.className='row';for(const [label,fn]of [['载入配置',()=>{apply(task.config);page('task')}],['继续原任务',()=>continueTask(task)],['查看已恢复密码',()=>showResults(task)]]){const b=document.createElement('button');b.textContent=label;b.disabled=busy;b.onclick=fn;actions.append(b)}row.append(info,actions);box.append(row);
 }
};
const diagnosticReceive=window.receive;window.receive=function(e){
 if(e.type==='results'||e.type==='results_error'){
  const entries=e.entries||[];$('runStatus').textContent=e.type==='results_error'?'结果查询失败':entries.length?'已恢复 '+entries.length+' 项':'尚未恢复出密码';
  $('console').textContent=e.type==='results_error'?e.message:entries.length?entries.join('\n'):'结果库中没有该目标的密码。继续任务只沿用上次策略；若候选已耗尽，请重新确认长度、字符范围或目标文件。';
  $('monitor').scrollIntoView({block:'nearest'});return;
 }
 if(e.type==='rejected'){toast(e.message);return;}
 if(e.type==='started'&&activeTask&&e.logPath){activeTask.logPath=e.logPath;persist();}
 const task=activeTask;diagnosticReceive(e);
 if((e.type==='finished'||e.type==='error')&&task){task.logPath=e.logPath||task.logPath;task.exitCode=e.code;persist();}
 if(e.type==='lines'){
  for(const line of e.lines){if(line.includes('Falling back to OpenCL'))toast('CUDA Toolkit 不可用，正在使用 OpenCL；显卡仍参与计算');}
 }
};
update();
