"""End-to-end generated candidates -> ZIP extraction -> real Hashcat -> ZIP CRC verification."""
import ast,hashlib,json,struct,subprocess,time,zipfile,zlib
from pathlib import Path
root=Path('.').resolve();out=root/'tests/artifacts/smart';out.mkdir(parents=True,exist_ok=True)
cache=out/'cache';cache.mkdir(exist_ok=True);engine=root/'vendor/hashcat-8.0.0/hashcat.exe'
generator=root/'target/release/smart-check.exe';extractor=root/'target/release/extract-check.exe'
tree=ast.parse((root/'scripts/import-fixtures.py').read_text(encoding='utf-8'));function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='legacy_zip')
def make_zip(path,password):
    scope={'zipfile':zipfile,'zlib':zlib,'struct':struct,'password':password};exec(compile(ast.Module(body=[function],type_ignores=[]),'fixture','exec'),scope);scope['legacy_zip'](path)
def generate(profile,label):
    proc=subprocess.run([str(generator),str(out/label)],input=json.dumps(profile,ensure_ascii=False),capture_output=True,text=True,encoding='utf-8',timeout=15)
    assert proc.returncode==0,proc.stderr
    return json.loads(proc.stdout)
english=generate({'names':'Jenny','birthdays':'2000年1月3日','separators':'_,@,-','extended':True},'jenny')
chinese=generate({'names':'王小明','birthdays':'2000-01-03','extended':True},'chinese')
assert 'Jenny20000103!' in english['preview']
rulebase=out/'rule-base.txt';rulebase.write_text('jenny\n',encoding='utf-8')
cases=[('rules','Jenny123',rulebase),('jenny','Jenny20000103!',Path(english['path'])),('pinyin','wangxiaoming0103!',Path(chinese['path'])),('unicode','王小明20000103!',Path(chinese['path'])),('common','woaini1314',root/'assets/wordlists/chinese-common-10000.txt'),('hanzi','爱情',root/'assets/wordlists/chinese-words.txt')]
results=[]
for label,password,dictionary in cases:
    archive=out/(label+'.zip');make_zip(archive,password);before=hashlib.sha256(archive.read_bytes()).hexdigest()
    extracted=subprocess.run([str(extractor),str(archive)],capture_output=True,text=True,encoding='utf-8',timeout=10);assert extracted.returncode==0,extracted.stderr
    info=json.loads(extracted.stdout);hashfile=out/(label+'.hash');hashfile.write_text(info['hash']+'\n',encoding='utf-8');pot=out/(label+'-'+str(time.time_ns())+'.potfile');start=time.monotonic()
    args=[str(engine),'-m',str(info['mode']),'-a','0','--backend-ignore-cuda','--runtime','20','--restore-disable','--logfile-disable','--cache-path',str(cache),'--potfile-path',str(pot),'--quiet',str(hashfile),str(dictionary)]
    if label=='rules':args[1:1]=['-r',str(root/'assets/rules/light.rule')]
    proc=subprocess.run(args,cwd=engine.parent,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=30);(out/(label+'.log')).write_text(proc.stdout+'\n'+proc.stderr,encoding='utf-8')
    recovered=pot.read_text(encoding='utf-8').strip().rsplit(':',1)[1] if pot.exists() and pot.stat().st_size else ''
    raw=bytes.fromhex(recovered[5:-1]) if recovered.startswith('$HEX[') else recovered.encode('utf-8')
    verified=False
    if recovered:
        with zipfile.ZipFile(archive) as z:verified=bool(z.read('test.txt',pwd=raw))
    result={'case':label,'candidateCount':english['count'] if label=='jenny' else chinese['count'] if label in ['pinyin','unicode'] else None,'exit':proc.returncode,'zipVerified':verified,'sourceUnchanged':before==hashlib.sha256(archive.read_bytes()).hexdigest(),'seconds':round(time.monotonic()-start,2)};results.append(result);print(json.dumps(result),flush=True)
(out/'results.json').write_text(json.dumps({'cases':results,'jennyPreview':english['preview'],'jennyCount':english['count'],'chineseCount':chinese['count']},ensure_ascii=False,indent=2),encoding='utf-8')
assert all(r['exit']==0 and r['zipVerified'] and r['sourceUnchanged'] for r in results)
