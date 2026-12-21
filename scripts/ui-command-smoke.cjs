
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),cp=require('node:child_process'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const root=process.cwd().replaceAll('\\','/'),data=root+'/tests/artifacts/v05-smoke';fs.mkdirSync(data,{recursive:true});
fs.mkdirSync(data+'/cache',{recursive:true});
const context={window:{},TextDecoder,Uint8Array};vm.createContext(context);vm.runInContext(fs.readFileSync('ui/core.js','utf8'),context);const H=context.window.HC;
const engine=root+'/vendor/hashcat-8.0.0/hashcat.exe',cwd=path.dirname(engine),stamp=Date.now();
const profileDir=root+'/tests/artifacts/smart/jenny/profiles',profile=fs.readdirSync(profileDir).sort().at(-1),wordlist=profileDir+'/'+profile+'/candidates.txt';
const zip=root+'/tests/artifacts/smart/jenny.zip',sha=()=>crypto.createHash('sha256').update(fs.readFileSync(zip)).digest('hex'),original=sha();
fs.writeFileSync(data+'/fixed.hash',crypto.createHash('md5').update('CTF?01!').digest('hex')+'\n');
fs.writeFileSync(data+'/mask.hash',crypto.createHash('md5').update('pctf').digest('hex')+'\n');
const base={engine,hashMode:'17200',attack:'0',session:'v05-jenny-'+stamp,target:root+'/tests/artifacts/smart/jenny.hash',wordlist,wordlist2:'',mask:'',customCharset:'',increment:false,incrementMin:'1',rules:'',runtime:'60',devices:'',outfile:'',recipe:'',optimized:false,pcfg:''};
const cases=[{name:'profile ZIP',config:base,password:'Jenny20000103!'},{name:'exact mask MD5',config:{...base,hashMode:'0',attack:'3',session:'v05-mask-'+stamp,target:data+'/mask.hash',wordlist:'',mask:'?1?1?1?1',customCharset:'?l?u'},password:'pctf'}];
cases.push({name:'fixed prefix/suffix MD5',config:{...base,hashMode:'0',attack:'3',session:'v05-fixed-'+stamp,target:data+'/fixed.hash',wordlist:'',...H.patterns({min:2,max:2,charset:'01',prefix:'CTF?',suffix:'!'})[0]},password:'CTF?01!'});
const out=[];
for(const test of cases){const args=Array.from(H.argv(test.config,data)),start=Date.now();const result=cp.spawnSync(engine,args,{cwd,encoding:'utf8',windowsHide:true,timeout:30000});fs.writeFileSync(data+'/'+test.config.session+'.stdout',result.stdout||'');fs.writeFileSync(data+'/'+test.config.session+'.stderr',result.stderr||'');assert.equal(result.status,0,result.stderr||result.error?.message);
const query=cp.spawnSync(engine,['-m',test.config.hashMode,'--show','--quiet','--outfile-json','--logfile-disable','--potfile-path',data+'/recovered.potfile',test.config.target],{cwd,encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(query.status,0,query.stderr);
const entries=query.stdout.trim().split(/\r?\n/).filter(Boolean).map(s=>JSON.parse(s));assert.ok(entries.some(e=>H.decodeHex(e.password_hex)===test.password));
out.push({name:test.name,exit:result.status,seconds:(Date.now()-start)/1000,args,structuredResultVerified:true});}
const unzip=cp.spawnSync('python',['-X','utf8','-c','import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); assert z.read(z.namelist()[0],pwd=b"Jenny20000103!"); print("ZIP CRC verified")',zip],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(unzip.status,0,unzip.stderr);assert.equal(sha(),original);
fs.writeFileSync(data+'/results.json',JSON.stringify({cases:out,zipCRCVerified:true,sourceUnchanged:true},null,2));console.log(JSON.stringify({cases:out.map(({name,exit,seconds})=>({name,exit,seconds})),zipCRCVerified:true,sourceUnchanged:true}));
