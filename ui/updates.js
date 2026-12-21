'use strict';
// URLs and checksums stay in the native updater; IPC only requests user actions.
window.createUpdater=function(api){
 const {$,send,page,save}=api,t=s=>window.I18n.t(s);
 let id=0,phase='idle',report=null,error='',saved='',lastAutoAttempt=0,auto=true,channel='stable',timer=null,received=0,total=null,initialized=false,stage='',stageDone=null,stageTotal=null;
 const bytes=n=>n>=1048576?(n/1048576).toFixed(1)+' MB':n>=1024?(n/1024).toFixed(1)+' KB':n+' B';
 const busyPhases=['checking','downloading','cancelling','installing'];
 const errors={network:'暂时无法连接更新服务，请稍后重试。',metadata:'更新信息无效，请稍后重试。',checksum:'校验失败，下载文件已丢弃。',size:'文件大小不符，下载文件已丢弃。',io:'无法写入文件，请检查磁盘空间与目录权限。',exists:'文件已存在，请另选文件名。',withdrawn:'此更新已变更或撤回，请重新检查。',not_available:'请先检查可用的更新。',busy:'更新操作正在进行。',invalid_options:'更新设置无效。',busy_tasks:'请先停止正在运行的任务，再安装更新。',package:'更新包内容无效或不完整，已中止。',extract:'无法解压更新包，已中止。',version:'更新包版本与更新信息不符，已中止。',locked:'无法替换程序文件，请关闭其他 HashHelm 窗口后重试，或使用“仅下载安装包”。',unsupported:'此平台暂不支持自动安装，请使用“仅下载安装包”。',restart:'更新已安装，请手动重新打开软件。'};
 const stages={downloading:'正在下载更新包…',extracting:'正在解压更新包…',verifying:'正在校验更新包…',installing:'正在安装更新…',restarting:'更新完成，正在重启…'};
 function render(){
  const busy=busyPhases.includes(phase),available=!!report?.update_available,installing=phase==='installing';
  $('checkUpdate').disabled=busy;$('sidebarUpdate').disabled=busy;$('updateChannel').disabled=busy;
  $('updateNow').disabled=busy;$('downloadUpdate').disabled=busy;
  $('updateAvailable').classList.toggle('hidden',!available||busy||phase==='saved');
  $('updateTransfer').classList.toggle('hidden',!['downloading','cancelling','installing'].includes(phase));
  $('cancelUpdate').classList.toggle('hidden',!['downloading','cancelling'].includes(phase));
  $('updateSaved').classList.toggle('hidden',phase!=='saved');$('updateDot').classList.toggle('hidden',!available);
  $('cancelUpdate').disabled=phase==='cancelling';
  const sidebarLabel=phase==='saved'?'查看下载':installing?'正在更新…':available?'发现新版本':phase==='checking'?'正在检查更新…':'检查更新';
  $('sidebarUpdateLabel').textContent=t(sidebarLabel);
  let status='尚未检查',detail='';
  if(phase==='checking')status='正在检查更新…';
  else if(phase==='downloading')status='正在下载安装包…';
  else if(phase==='cancelling')status='正在取消下载…';
  else if(phase==='installing'){status=stages[stage]||'正在更新…';if(['extracting','verifying','installing'].includes(stage))detail='请勿关闭软件，更新完成后会自动重启。';}
  else if(phase==='saved'){status='下载完成，SHA-256 校验通过';detail='退出软件后，手动安装或解压。';}
  else if(phase==='error'){status='暂时无法完成更新';detail=errors[error]||(/http_429/.test(error)?'请求过于频繁，请稍后重试。':'更新服务暂不可用，请稍后重试。');}
  else if(phase==='cancelled')status='下载已取消';
  else if(report){
   status=({no_release:'当前已是最新版本',up_to_date:'当前已是最新版本',current_is_newer:'当前已是最新版本',new_build_available:'发现新的构建',update_available:'发现新版本'})[report.status]||'更新信息无效，请稍后重试。';
   if(available)status=t(status)+' · v'+report.latest.version+' / Build '+report.latest.build;
   if(report.update_required)detail='建议更新到此版本。';
  }
  $('updateStatus').textContent=t(status);$('updateDetail').textContent=t(detail);$('updateDetail').classList.toggle('hidden',!detail);
  if(available){const r=report.latest;$('updateNotes').textContent=r.release_notes||t('暂无更新说明');$('updateSize').textContent=(r.artifact.size_bytes?bytes(r.artifact.size_bytes)+' · ':'')+t('SHA-256 校验');}
  $('updatePath').textContent=saved;
  if(installing&&stage==='installing'&&stageTotal){$('updateProgress').value=Math.min(100,stageDone/stageTotal*100);$('updateBytes').textContent=stageDone+' / '+stageTotal;}
  else if(total){$('updateProgress').value=Math.min(100,received/total*100);$('updateBytes').textContent=bytes(received)+(total?' / '+bytes(total):'');}
  else{$('updateProgress').removeAttribute('value');$('updateBytes').textContent='';}
  window.I18n.apply($('page-about'));
 }
 function check(manual=true){
  if(busyPhases.includes(phase))return;
  if(manual){
   page('about');
   // A manual check also satisfies the pending check for this session.
   lastAutoAttempt=Date.now();save();schedule();
  }
  report=null;error='';saved='';stage='';stageDone=null;stageTotal=null;received=0;total=null;phase='checking';render();
  send('update_check',{id:++id,channel,lang:window.I18n.locale==='en'?'en':'zh'});
 }
 function schedule(startup=false){
  clearTimeout(timer);if(!auto||!initialized)return;
  const wait=startup?10000:Math.max(10000,86400000-(Date.now()-lastAutoAttempt));
  timer=setTimeout(()=>{if(!auto)return;if(busyPhases.includes(phase)){schedule();return;}lastAutoAttempt=Date.now();save();check(false);schedule();},wait);
 }
 $('checkUpdate').onclick=()=>check();
 $('sidebarUpdate').onclick=()=>{
  if(report?.update_available) page('about');
  else check();
 };
 $('updateNow').onclick=()=>{
  if(!report?.update_available||busyPhases.includes(phase))return;
  phase='installing';stage='downloading';received=0;total=report.latest.artifact.size_bytes||null;stageDone=null;stageTotal=null;error='';saved='';render();
  send('update_install',{id:++id});
 };
 $('downloadUpdate').onclick=()=>{if(!report?.update_available||busyPhases.includes(phase))return;phase='downloading';received=0;total=report.latest.artifact.size_bytes||null;render();send('update_download',{id:++id});};
 $('cancelUpdate').onclick=()=>{phase='cancelling';render();send('update_cancel');};
 $('openUpdateFolder').onclick=()=>send('update_open_folder');
 $('autoUpdate').onchange=()=>{auto=$('autoUpdate').checked;save();schedule(true);};
 $('updateChannel').onchange=()=>{channel=$('updateChannel').value==='beta'?'beta':'stable';report=null;phase='idle';error='';saved='';stage='';id++;render();save();};
 return {
  init(e){const p=e.config?.features?.updates;auto=p?.version===2?p.automatic!==false:true;channel=p?.channel==='beta'?'beta':'stable';lastAutoAttempt=Number.isFinite(p?.lastAutoAttempt)?Math.min(Date.now(),Math.max(0,p.lastAutoAttempt)):0;initialized=true;
   $('autoUpdate').checked=auto;$('updateChannel').value=channel;
   const version=e.version||'0.11.0';$('buildLabel').textContent='v'+version;$('aboutVersion').textContent='v'+version;
   $('aboutPlatform').textContent=({windows:'Windows',macos:'macOS',linux:'Linux'})[e.platform]||'Windows';$('aboutPlatform').textContent+=' '+(({x86_64:'x64',aarch64:'arm64'})[e.arch]||e.arch||'x64')+' · Build '+(e.build||1);
   render();schedule(true);
  },
  persist:()=>({version:2,automatic:auto,channel,lastAutoAttempt}),
  downloading:()=>['downloading','cancelling','installing'].includes(phase),
  cancel(){if(['downloading','cancelling'].includes(phase)){phase='cancelling';render();send('update_cancel');}},
  refreshLanguage:render,
  receive(e){
   if(!['update_checked','update_error','update_progress','update_downloaded','update_stage','update_installed'].includes(e.type))return false;
   if(e.id!==id)return true;
   if(e.type==='update_checked'){report=e.report;phase='ready';}
   if(e.type==='update_stage'){stage=e.stage||stage;if(e.done!=null){stageDone=e.done;stageTotal=e.total||null;}}
   if(e.type==='update_progress'){received=e.received;total=e.total||null;}
   if(e.type==='update_downloaded'){saved=e.path;phase='saved';}
   if(e.type==='update_installed'){phase='installing';stage='restarting';render();return true;}
   if(e.type==='update_error'){error=e.code;phase=e.code==='cancelled'?'cancelled':'error';stage='';if(['withdrawn','metadata','not_available'].includes(error))report=null;}
   render();
   if(api.closing()&&!['downloading','cancelling','installing'].includes(phase))send('close');
   return true;
  }
 };
};
