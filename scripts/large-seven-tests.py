"""Public synthetic large-solid 7z regression. Requires the 7-Zip test tool.

The product uses its native Rust importer; 7-Zip is needed only to generate cases.
No user archive or recovered user password is stored in the source repository.
"""
from pathlib import Path
import hashlib,json,os,shutil,subprocess,time

ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path(os.environ.get('HASHHELM_TOOL_DIR',str(ROOT/'target/release')))
EXTRACT=TOOLS/('extract-check.exe' if os.name=='nt' else 'extract-check')
VERIFY=TOOLS/('verify-check.exe' if os.name=='nt' else 'verify-check')
ENGINE=Path(os.environ.get('HASHHELM_ENGINE',str(ROOT/'vendor/hashcat-8.0.0'/('hashcat.exe' if os.name=='nt' else 'hashcat.bin'))))
SEVEN=shutil.which('7z') or 'C:/Program Files/7-Zip/7z.exe'
OUT=ROOT/'tests/artifacts/large-seven'/str(time.time_ns())
PASSWORD='ForenHC2026!'

def verify(path,info,password,destination=None):
    record={'source':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'size':path.stat().st_size,'member':info['selected'],'format':info['format']}
    request={'record':record,'password_hex':password.encode().hex(),'destination':str(destination) if destination else None}
    return subprocess.run([str(VERIFY)],input=json.dumps(request),capture_output=True,text=True,encoding='utf8',timeout=120)

def main():
    OUT.mkdir(parents=True);(OUT/'cache').mkdir()
    (OUT/'000-small.txt').write_bytes(b'Public fixture.\n'*69+b'1234567')
    assert (OUT/'000-small.txt').stat().st_size==1111
    (OUT/'zzz-large.bin').write_bytes(hashlib.shake_256(b'HashHelm public solid archive fixture').digest(9*1024*1024))
    words=OUT/'public.dict';words.write_text('DefinitelyIncorrect!\n'+PASSWORD+'\n',encoding='utf8')
    results=[]
    for codec in ['lzma2','copy']:
        path=OUT/(codec+'.7z')
        subprocess.run([SEVEN,'a','-t7z','-m0='+codec,'-ms=on','-mqs=off','-mmt=1','-mhe=off','-p'+PASSWORD,str(path),'000-small.txt','zzz-large.bin'],cwd=OUT,check=True,capture_output=True)
        before=hashlib.sha256(path.read_bytes()).hexdigest()
        assert path.stat().st_size>8*1024*1024
        response=subprocess.run([str(EXTRACT),str(path)],check=True,capture_output=True,text=True,encoding='utf8')
        info=json.loads(response.stdout)
        if codec=='lzma2':assert info['selected']==0 and info['members'][0]['size']==1111,info['selected']
        fields=info['hash'].split('$');assert fields[2] in ('0','2') and int(fields[9])<2048,(codec,fields[:11])
        target=OUT/(codec+'.hash');target.write_text(info['hash']+'\n',encoding='utf8')
        args=[str(ENGINE),'-m','11600','-a','0','--potfile-disable','--restore-disable','--logfile-disable','--cache-path',str(OUT/'cache'),'--quiet','--runtime','20']
        if os.name=='nt':args+=['--backend-ignore-cuda']
        found=subprocess.run(args+[str(target),str(words)],cwd=ENGINE.parent,capture_output=True,text=True,encoding='utf8',errors='replace',timeout=100)
        assert found.returncode==0 and ':'+PASSWORD in found.stdout,(found.returncode,found.stderr[-1000:])
        good=verify(path,info,PASSWORD);assert good.returncode==0,good.stderr
        receipt=json.loads(good.stdout)
        if info['selected'] is not None:assert receipt['bytes']==1111 and '所选文件' in receipt['scope'] and '未验证其余文件' in receipt['method']
        else:assert receipt['bytes']==1111+9*1024*1024 and '全部文件' in receipt['scope']
        bad=verify(path,info,'DefinitelyIncorrect!');assert bad.returncode!=0
        # Corruption after the selected prefix must not be reported as whole-archive verification.
        damaged=OUT/(codec+'-damaged.7z');shutil.copyfile(path,damaged)
        with damaged.open('r+b') as f:f.seek(65536);b=f.read(1);f.seek(65536);f.write(bytes([b[0]^1]))
        partial=verify(damaged,info,PASSWORD)
        if info['selected'] is not None:assert partial.returncode==0,partial.stderr
        else:assert partial.returncode!=0
        exported=verify(damaged,info,PASSWORD,OUT/(codec+'-bad.zip'));assert exported.returncode!=0 and not (OUT/(codec+'-bad.zip')).exists()
        assert hashlib.sha256(path.read_bytes()).hexdigest()==before
        results.append({'codec':codec,'archiveBytes':path.stat().st_size,'payloadBytes':int(fields[9]),'selectedBytes':1111,'realHashcatMatch':True,'independentCrc':True,'verificationScope':receipt['scope'],'wrongPasswordRejected':True,'verificationScopeAccurate':True,'damagedFullExportRejected':True,'sourceUnchanged':True})
        print('PASS large solid 7z prefix and independent verification:',codec,flush=True)
    unsupported=OUT/'no-small-entry.7z'
    subprocess.run([SEVEN,'a','-t7z','-m0=copy','-ms=on','-p'+PASSWORD,str(unsupported),'zzz-large.bin'],cwd=OUT,check=True,capture_output=True)
    rejected=subprocess.run([str(EXTRACT),str(unsupported)],capture_output=True,text=True,encoding='utf8');assert rejected.returncode!=0 and '不是压缩包总大小' in rejected.stderr
    (OUT.parent/'results.json').write_text(json.dumps({'passed':results,'missingSmallEntryRejectedClearly':True},indent=2)+'\n',encoding='utf8')
    print('PASS large first-file limit is distinguished from archive size')

if __name__=='__main__':main()
