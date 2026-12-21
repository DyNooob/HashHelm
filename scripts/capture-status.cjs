// Bounded telemetry fixture from a synthetic, deliberately absent MD5 password.
const fs=require('node:fs'),cp=require('node:child_process'),path=require('node:path');
if(cp.spawnSync('powershell',['-NoProfile','-Command','if(Get-Process hashcat -ErrorAction SilentlyContinue){exit 9}'],{windowsHide:true}).status===9)throw Error('Another Hashcat process is running');
const root=process.cwd().replaceAll('\\','/'),dir=root+'/tests/artifacts/telemetry';fs.mkdirSync(dir+'/cache',{recursive:true});fs.writeFileSync(dir+'/target.hash','d41d8cd98f00b204e9800998ecf8427e\n');
const exe=root+'/vendor/hashcat-8.0.0/hashcat.exe';
const r=cp.spawnSync(exe,['-m','0','-a','3','--session','telemetry-fixture','--cache-path',dir+'/cache','--restore-file-path',dir+'/capture.restore','--potfile-disable','--logfile-disable','--status','--status-timer','1','--runtime','3',dir+'/target.hash','?a?a?a?a?a?a?a?a'],{cwd:path.dirname(exe),windowsHide:true,encoding:'utf8',timeout:30000});
fs.writeFileSync(dir+'/native-status.txt',(r.stdout||'')+'\n'+(r.stderr||''));console.log(JSON.stringify({exit:r.status,error:r.error?.message,lines:(r.stdout||'').split('\n').filter(x=>/^(Status|Progress|Rejected|Restore|Guess|Candidates|Speed|Time|Hardware)/.test(x)).slice(-25)}));if(r.error)process.exitCode=1;
