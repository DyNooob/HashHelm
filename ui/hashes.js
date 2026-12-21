'use strict';
// Hash Recipe serializes known fields. The engine is the final syntax/format validator.
window.HashTools=(()=>{
 const categories={'Raw Hash':'原始哈希','Raw Hash salted and/or iterated':'带盐或迭代哈希','Raw Hash authenticated':'消息认证 / HMAC','Raw Checksum and Non-Cryptographic Hash':'校验和与非密码学哈希','Full-Disk Encryption (FDE)':'全盘加密 / 容器','Operating System':'操作系统','Network Protocol':'网络协议','Cryptocurrency Wallet':'加密货币钱包','Enterprise Application Software (EAS)':'企业应用','Forums, CMS, E-Commerce':'论坛 / CMS / 电商','Document':'文档','Archive':'压缩包','Generic KDF':'密钥派生 / KDF','Database Server':'数据库服务','Password Manager':'密码管理器','Network Server':'网络服务','Private Key':'私钥','Framework':'开发框架','File-Based Encryption (FBE)':'文件加密','Raw Cipher, Known-plaintext attack':'密码算法 / 已知明文','Messaging and Chat Service':'即时通讯','User-Defined Hash':'自定义哈希','RFID':'RFID','Plaintext':'明文','Application Database':'应用数据库','One-Time Password':'一次性口令'};
 const presets=[
  ['md5','MD5','md5(pass)'],['sha1','SHA-1','sha1(pass)'],['sha256','SHA-256','sha256(pass)'],['sha512','SHA-512','sha512(pass)'],['sm3','SM3','sm3(pass)'],
  ['md5-ps','MD5 · 密码 + 盐','md5(pass . salt)'],['md5-sp','MD5 · 盐 + 密码','md5(salt . pass)'],['sha1-ps','SHA-1 · 密码 + 盐','sha1(pass . salt)'],['sha1-sp','SHA-1 · 盐 + 密码','sha1(salt . pass)'],['sha256-ps','SHA-256 · 密码 + 盐','sha256(pass . salt)'],['sha256-sp','SHA-256 · 盐 + 密码','sha256(salt . pass)'],['sha512-sp','SHA-512 · 盐 + 密码','sha512(salt . pass)'],
  ['md5-double','双重 MD5 · 内层十六进制','md5(md5(pass))'],['md5-binary','双重 MD5 · 内层原始字节','md5(md5_bin(pass))'],['md5-inner-salt','MD5 · 内层加盐','md5(md5(pass . salt))'],['md5-outer-salt','MD5 · 外层加盐','md5(md5(pass) . salt)'],['sha256-double','双重 SHA-256 · 内层十六进制','sha256(sha256(pass))'],['sha256-md5','SHA-256 / MD5 组合','sha256(md5(pass) . salt)'],
  ['hmac-md5','HMAC-MD5 · 盐作密钥','hmac_md5(salt, pass)'],['hmac-sha1','HMAC-SHA1 · 盐作密钥','hmac_sha1(salt, pass)'],['hmac-sha256','HMAC-SHA256 · 盐作密钥','hmac_sha256(salt, pass)'],['pbkdf2','PBKDF2-SHA256 · 32 字节','pbkdf2_sha256(pass, salt, iter, 32)'],
  ['two-salts','SHA-256 · 双盐','sha256(salt . pass . salt2)'],['pepper','SHA-256 · 盐与已知 Pepper','sha256(salt . pass . pepper)'],['account','MD5 · 密码 + 用户名','md5(pass . user)'],['custom','自定义表达式','']
 ];
 const tokens=recipe=>new Set((recipe.match(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b[a-zA-Z_][a-zA-Z_0-9]*\b/g)||[]).filter(s=>!/^['"]/.test(s)));
 function build({recipe,digest,salt='',salt2='',pepper='',user='',iterations=''}){
  if(!recipe.trim()||recipe.length>4096||/[\0\r\n]/.test(recipe))throw Error('请填写有效的单行哈希表达式');
  digest=digest.trim();if(!digest||/[\s*\0]/.test(digest))throw Error('摘要不能为空，且不能包含空格或星号');
  const used=tokens(recipe),fields=[digest];
  if(['salt','salt2','pepper','user','iter'].some(k=>used.has(k)))fields.push(salt);
  for(const [key,value]of [['salt2',salt2],['pepper',pepper],['user',user]])if(used.has(key)){if(value.includes('*'))throw Error('第二份盐、Pepper 和用户名不能包含星号');fields.push(value);}
  if(used.has('iter')){if(!/^[1-9]\d{0,8}$/.test(String(iterations)))throw Error('迭代次数需为 1–999999999');fields.push(String(iterations));}
  if(fields.some(v=>/[\0\r\n]/.test(v)))throw Error('字段不能包含换行或空字符');
  return {text:fields.join('*'),mode:'4000',options:{recipe,username:false,hexSalt:false,separator:''}};
 }
 function expression(id,encoding='text'){
  const row=presets.find(p=>p[0]===id);if(!row)throw Error('请选择组合方式');
  if(id==='custom'||encoding==='text')return row[2];
  if(!['hex','base64'].includes(encoding))throw Error('盐编码无效');
  return row[2].replace(/\bsalt\b/g,encoding==='hex'?'fromhex(salt)':'frombase64(salt)');
 }
 return {presets,categories,tokens,build,expression};
})();

window.createHashTools=api=>{
 const {$,send,node,toast}=api,t=s=>window.I18n.t(s);let id=0,pending=null,rows=[],engine='',offset=0,view='import',identified=null,selected=null;
 const status=message=>$('hashFeedback').textContent=message;
 function input(){return $('hashInputSource').value==='file'?{path:$('hashInputPath').value}:{text:$('hashInputText').value};}
 function options(){return {recipe:$('hashImportRecipe').value.trim(),username:$('hashInputUsername').checked,hexSalt:$('hashInputHexSalt').checked,separator:$('hashInputSeparator').value};}
 function request(op,payload={}){
  if(api.guarded())return;
  if(!api.read().engine)return status(t('请先选择 Hashcat 引擎'));
  if(engine!==api.read().engine){engine=api.read().engine;rows=[];identified=null;}
  pending={id:++id,op};api.setLock('hash');$('hashFields').disabled=true;
  status(t(op==='hash_catalog'?'正在读取引擎算法库…':op==='hash_identify'?'正在识别哈希格式…':'正在校验哈希格式…'));
  send(op,{id,engine,...payload});
 }
 function switchView(next){view=next;for(const key of ['import','catalog','recipe'])$('hash-'+key).classList.toggle('hidden',key!==next);document.querySelectorAll('[data-hash-view]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.hashView===next)));if(next==='catalog'&&!rows.length&&!pending)load();}
 function load(){request('hash_catalog');}
 function filtered(){const q=$('hashSearch').value.trim().toLowerCase(),category=$('hashCategory').value;return rows.filter(r=>(!category||r.category===category)&&(!identified||identified.includes(r.mode))&&(!q||[r.mode,r.name,r.category,HashTools.categories[r.category]].join(' ').toLowerCase().includes(q)));}
 function render(){
  const matches=filtered(),body=$('hashRows');body.replaceChildren();offset=Math.max(0,Math.min(offset,Math.max(0,Math.ceil(matches.length/40)-1)*40));
  const visibleRows = matches.slice(offset, offset + 40);
  if (selected) {
   const current = visibleRows.find(row => row.mode === selected.mode);
   if (current) {
    showDetail(current);
   } else {
    selected = null;
    $('hashDetail').classList.add('hidden');
   }
  }
  for(const row of visibleRows){
   const tr=node('tr'),name=node('td');name.append(node('strong',row.name));const small=node('small',[row.is_salted?t('带盐'):t('无外部盐'),row.slow_hash?t('慢哈希'):null,row.is_deprecated?t('已弃用'):null].filter(Boolean).join(' · '));name.append(small);name.className='hash-mode-name';
   const actions=node('td'),detail=node('button',t('详情')),use=node('button',t('采用'));detail.onclick=()=>showDetail(row);use.onclick=()=>choose(row.mode);actions.append(detail,use);actions.className='hash-row-actions';tr.append(node('td',String(row.mode)),name,node('td',t(HashTools.categories[row.category]||row.category)),actions);body.append(tr);
  }
  $('hashCatalogCount').textContent=window.I18n.locale==='en'?`${matches.length} matches · ${rows.length} engine modes`:`匹配 ${matches.length} 项 · 引擎共 ${rows.length} 种模式`;
  $('hashPagination').textContent=matches.length?`${offset+1}–${Math.min(offset+40,matches.length)} / ${matches.length}`:'0 / 0';$('hashPrev').disabled=offset===0;$('hashNext').disabled=offset+40>=matches.length;
  $('hashClearIdentify').classList.toggle('hidden',!identified);
 }
 function showDetail(row){
  selected=row;$('hashDetail').classList.remove('hidden');$('hashDetailTitle').textContent=`${row.mode} · ${row.name}`;
  $('hashExample').textContent=row.example_hash&&row.example_hash!=='N/A'?row.example_hash:t('此模式没有可用的文本示例');
  $('hashExamplePass').textContent=row.example_pass&&row.example_pass!=='N/A'?row.example_pass:'—';
  $('hashDetailLimits').textContent=`Password: ${row.password_len_min}–${row.password_len_max} bytes`;
  $('hashNotices').textContent=['usage_notice','advice_notice','deprecated_notice'].map(k=>row[k]).filter(s=>s&&s!=='N/A').join('\n')||t('请按来源确认算法，格式相同不代表算法相同。');
  $('hashCopyExample').disabled=!row.example_hash||row.example_hash==='N/A';$('hashUseExample').disabled=$('hashCopyExample').disabled;
 }
 function choose(mode){$('hashInputMode').value=mode;switchView('import');$('hashInputMode').focus();status(t('已选择算法，请确认哈希内容后创建任务。'));}
 function refreshBuilder(change=true){
  const custom=$('hashRecipePreset').value==='custom';$('hashSaltEncoding').disabled=custom;$('hashRecipeExpression').readOnly=!custom;
  if(change&&!custom)$('hashRecipeExpression').value=HashTools.expression($('hashRecipePreset').value,$('hashSaltEncoding').value);
  const used=HashTools.tokens($('hashRecipeExpression').value);
  for(const [key,field]of [['salt','hashSaltField'],['salt2','hashSalt2Field'],['pepper','hashPepperField'],['user','hashUserField'],['iter','hashIterationField']])$(field).classList.toggle('hidden',!used.has(key));
  preview();
 }
 function built(){return HashTools.build({recipe:$('hashRecipeExpression').value,digest:$('hashDigest').value,salt:$('hashSalt').value,salt2:$('hashSalt2').value,pepper:$('hashPepper').value,user:$('hashUser').value,iterations:$('hashIterations').value});}
 function preview(){try{$('hashRecipePreview').textContent=built().text;$('hashRecipeError').textContent='';}catch(e){$('hashRecipePreview').textContent='';$('hashRecipeError').textContent=$('hashDigest').value?t(e.message):'';}}
 $('hashLoadCatalog').onclick=load;$('hashIdentify').onclick=()=>request('hash_identify',{input:input(),options:options()});
 $('hashPrepare').onclick=()=>{if(!/^\d+$/.test($('hashInputMode').value))return status(t('请先选择算法编号'));request('hash_prepare',{input:input(),mode:$('hashInputMode').value,options:options()});};
 $('hashBuildTask').onclick=()=>{try{const b=built();request('hash_prepare',{input:{text:b.text},mode:b.mode,options:b.options});}catch(e){status(t(e.message));}};
 $('hashInputSource').onchange=()=>{const file=$('hashInputSource').value==='file';$('hashTextField').classList.toggle('hidden',file);$('hashFileField').classList.toggle('hidden',!file);};
 $('hashInputPath').closest('.input-action').dataset.dropField='hashInputPath';
 for(const button of document.querySelectorAll('[data-hash-view]'))button.onclick=()=>switchView(button.dataset.hashView);
 for(const field of ['hashSearch','hashCategory'])$(field).addEventListener('input',()=>{offset=0;render();});
 $('hashPrev').onclick=()=>{offset-=40;render();};$('hashNext').onclick=()=>{offset+=40;render();};$('hashClearIdentify').onclick=()=>{identified=null;offset=0;render();};
 function refreshLabels(){
  const preset=$('hashRecipePreset').value,category=$('hashCategory').value;
  $('hashRecipePreset').replaceChildren();for(const [key,name]of HashTools.presets){const opt=node('option',t(name));opt.value=key;$('hashRecipePreset').append(opt);}$('hashRecipePreset').value=preset||'md5-ps';
  $('hashCategory').replaceChildren(node('option',t('全部分类')));$('hashCategory').firstChild.value='';for(const value of [...new Set(rows.map(r=>r.category))].sort()){const o=node('option',t(HashTools.categories[value]||value));o.value=value;$('hashCategory').append(o);}$('hashCategory').value=category;
 }
 refreshLabels();
 $('hashRecipePreset').value='md5-ps';$('hashRecipePreset').onchange=()=>refreshBuilder();$('hashSaltEncoding').onchange=()=>refreshBuilder();
 $('hashRecipeExpression').oninput=()=>refreshBuilder(false);
 for(const field of ['hashDigest','hashSalt','hashSalt2','hashPepper','hashUser','hashIterations'])$(field).oninput=preview;
 $('hashCopyExample').onclick=()=>api.copy(selected.example_hash);
 $('hashUseExample').onclick=()=>{$('hashInputSource').value='text';$('hashInputSource').onchange();$('hashInputText').value=selected.example_hash;choose(selected.mode);};
 $('hashChooseDetail').onclick=()=>choose(selected.mode);
 refreshBuilder();
 return {
  open:()=>{api.page('hashes');},
  refreshLanguage(){refreshLabels();render();refreshBuilder(false);},
  receive(e){
   if(e.type==='rejected'&&pending){pending=null;$('hashFields').disabled=false;status(e.message);return false;}
   if(!['hash_done','hash_error'].includes(e.type))return false;
   if(!pending||e.id!==pending.id)return true;
   pending=null;$('hashFields').disabled=false;api.setLock('');
   if(e.type==='hash_error'){status(e.message);return true;}
   if(e.op==='hash_catalog'){
    rows=e.value;const value=$('hashCategory').value;$('hashCategory').replaceChildren(node('option',t('全部分类')));$('hashCategory').firstChild.value='';
    for(const category of [...new Set(rows.map(r=>r.category))].sort()){const o=node('option',t(HashTools.categories[category]||category));o.value=category;$('hashCategory').append(o);}$('hashCategory').value=value;render();status(t('算法库已读取。'));
   }else if(e.op==='hash_identify'){
    identified=e.value.modes;offset=0;$('hashSearch').value='';$('hashCategory').value='';switchView('catalog');render();status(window.I18n.locale==='en'?`${identified.length} possible modes. Confirm using the source format.`:`找到 ${identified.length} 个候选模式，请结合来源选择。`);
   }else {status(t('格式校验通过。'));api.prepared(e.value);}
   if(api.read().closing)send('close');return true;
  }
 };
};
