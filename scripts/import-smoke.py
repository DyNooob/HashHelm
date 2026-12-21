"""Real Hashcat + GPU verifier tests; uses only generated/public sample files."""
import subprocess,json,hashlib,sys,io
from pathlib import Path
sys.path.insert(0,str(Path('tests/python-deps').resolve()))
import msoffcrypto
base=Path('tests/fixtures/import').resolve();out=Path('tests/artifacts/import').resolve();out.mkdir(parents=True,exist_ok=True)
engine=Path('vendor/hashcat-8.0.0/hashcat.exe').resolve();extractor=Path('target/release/extract-check.exe').resolve()
dictionary=out/'dictionary.txt';dictionary.write_text('wrong\nForenHC2026!\nPassword1234_\n1234\n',encoding='utf-8')
cache=out/'cache';cache.mkdir(exist_ok=True);results=[]
names=['aes.zip','legacy.zip','stored.zip','word.docx','excel.xlsx','slides.pptx','office-2007.docx','office-2010.xlsx','old-word.doc','old-excel.xls','reference.docx','pdf-40.pdf','pdf-rc4.pdf','pdf-128.pdf','pdf-r5.pdf','pdf-256.pdf']
for name in names:
    source=base/name;before=hashlib.sha256(source.read_bytes()).hexdigest()
    r=subprocess.run([str(extractor),str(source)],capture_output=True,text=True,encoding='utf-8',timeout=20)
    if r.returncode:raise RuntimeError(name+': '+r.stderr)
    info=json.loads(r.stdout);hashfile=out/(name+'.hash');hashfile.write_text(info['hash']+'\n',encoding='utf-8')
    args=[str(engine),'-m',str(info['mode']),'-a','0','--backend-ignore-cuda','--potfile-disable','--restore-disable','--logfile-disable','--cache-path',str(cache),'--runtime','30','--quiet',str(hashfile),str(dictionary)]
    r=subprocess.run(args,cwd=engine.parent,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=45)
    (out/(name+'.log')).write_text(r.stdout+'\n'+r.stderr,encoding='utf-8')
    unchanged=before==hashlib.sha256(source.read_bytes()).hexdigest()
    passed=r.returncode==0 and (':ForenHC2026!' in r.stdout or ':Password1234_' in r.stdout or ':1234' in r.stdout) and unchanged
    results.append({'file':name,'mode':info['mode'],'exit':r.returncode,'passed':passed,'sourceUnchanged':unchanged})
    print(json.dumps(results[-1]),flush=True)
    if not passed:print((r.stdout+r.stderr)[-2000:],flush=True)
(out/'results.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
if not all(r['passed'] for r in results):sys.exit(1)
