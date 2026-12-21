// Local-file preparation, integrated before password hints in the wizard.
let preparing=false,importToken=0,sourcePath='',importReady=false;
const sourceField=document.createElement('div');sourceField.className='field';sourceField.innerHTML=`<label for="sourceFile">原始文件或哈希文本</label><div class="row"><input id="sourceFile" placeholder="ZIP、Word、Excel、PowerPoint、PDF 或哈希文本"><button id="prepareFile">分析文件</button></div><small>只读分析，本机生成恢复任务；不会解压、修改或上传原文件。</small>`;
$('pickTarget').after(sourceField);
const preparation=document.createElement('div');preparation.className='notice';preparation.id='preparation';preparation.style.marginBottom='18px';preparation.textContent='支持 ZIP（ZipCrypto / WinZip AES）、Office 打开密码和 PDF；旧格式按实际加密类型识别。';sourceField.after(preparation);
const memberField=document.createElement('div');memberField.className='field hidden';memberField.innerHTML='<label for="zipMember">ZIP 内的加密项</label><select id="zipMember"></select><small>默认选择较小的加密项。包内文件可能使用不同密码，可切换后分别恢复。</small>';preparation.after(memberField);
$('pickTarget').querySelector('strong').textContent='＋　选择需要恢复密码的文件';$('pickTarget').querySelector('small').textContent='ZIP · Word / Excel / PowerPoint · PDF · 哈希文本';
$('target').placeholder='分析后自动生成 Hashcat 输入文件';$('target').closest('.field').querySelector('label').textContent='Hashcat 输入文件（分析后自动填入，也可手动指定）';
$('page-home').querySelector('.home-foot').textContent='支持本地 ZIP、Office 和 PDF 密码验证信息提取；原始文件保持不变。Hashcat 8.0 · 无需安装 Python 或 John。';$('homeRecover').querySelector('small').innerHTML='选择加密文件，自动识别并配置恢复。<br>也支持导入现有哈希文本。';
subtitles[0]='选择 ZIP、Office 或 PDF，工作台会自动分析并匹配恢复算法。';
function prepare(path,member=null){if(busy||preparing)return toast('请等待当前操作结束');if(!path)return toast('请先选择或填写文件路径');preparing=true;importReady=false;sourcePath=path;const id=++importToken;$('wizardNext').disabled=true;$('sourceFile').disabled=true;$('prepareFile').disabled=true;$('zipMember').disabled=true;$('preparation').textContent='正在本机只读分析文件…';send('import',{id,path,member});}
$('prepareFile').onclick=()=>prepare($('sourceFile').value);$('sourceFile').addEventListener('input',()=>{importReady=false;$('preparation').textContent='路径已更改，请点击分析文件。'});
$('zipMember').onchange=()=>prepare(sourcePath,Number($('zipMember').value));
const importReceive=window.receive;window.receive=e=>{
 if(e.type==='picked'&&e.field==='target'){$('sourceFile').value=e.path;prepare(e.path);return;}
 if(e.type==='imported'||e.type==='import_error'){
  if(e.id!==importToken)return;
  preparing=false;$('sourceFile').disabled=false;$('wizardNext').disabled=busy;$('prepareFile').disabled=false;$('zipMember').disabled=false;
  if(e.type==='import_error'){$('preparation').textContent=e.message;$('target').value='';importReady=false;memberField.classList.add('hidden');toast(e.message);update();return;}
  $('target').value=e.hashPath;if(!e.format.startsWith('哈希文本')){$('hashMode').value=String(e.mode);modes.set(String(e.mode),e.format);}sourcePath=e.source;$('sourceFile').value=e.source;importReady=true;$('preparation').textContent=e.format+' · '+e.note;
  const select=$('zipMember');select.replaceChildren();for(const member of e.members||[]){const option=document.createElement('option');option.value=String(member.index);option.textContent=member.name+' · '+member.size.toLocaleString()+' 字节';select.append(option)}if(e.selected!==null)select.value=String(e.selected);memberField.classList.toggle('hidden',!(e.members?.length));update();persist();return;
 }
 importReceive(e);
 if(e.type==='demo'){$('sourceFile').value='';sourcePath='';importReady=false;}
};
const importNext=$('wizardNext').onclick;$('wizardNext').onclick=()=>{if(preparing)return toast('正在分析文件，请稍候');if(step===0&&$('sourceFile').value&&(!importReady||$('sourceFile').value!==sourcePath)){prepare($('sourceFile').value);return}importNext()};
const importClose=window.requestClose;window.requestClose=()=>{if(preparing){send('stop');toast('正在结束文件分析，完成后可关闭窗口');return}importClose()};

const preparedLaunch=launch;launch=function(...args){if(preparing)return toast('正在分析文件，请稍候');return preparedLaunch(...args)};

const importPicker=$('pickTarget').onclick;$('pickTarget').onclick=()=>{if(preparing||busy)return toast('请等待当前操作结束');importPicker()};

const fileConfig=config;config=function(){return {...fileConfig(),sourceFile:$('sourceFile').value}};
const fileApply=apply;apply=function(c){fileApply(c);$('sourceFile').value=c?.sourceFile||'';sourcePath=c?.sourceFile||'';importReady=Boolean(sourcePath&&c?.target)};
const fileRenderPlan=renderPlan;renderPlan=function(){fileRenderPlan();$('reviewTarget').textContent=$('sourceFile').value||$('target').value};
