"""Public synthetic hash-format and recovery regressions; never reads case evidence."""
from pathlib import Path
import hashlib, hmac, json, os, subprocess, time

ROOT = Path(__file__).resolve().parents[1]
EXE = Path(os.environ.get('HASHHELM_TOOL_DIR', str(ROOT / 'target/release'))) / ('hash-tools.exe' if os.name == 'nt' else 'hash-tools')
ENGINE = Path(os.environ.get('HASHHELM_ENGINE', str(ROOT / 'vendor/hashcat-8.0.0' / ('hashcat.exe' if os.name == 'nt' else 'hashcat.bin')))).resolve()
OUT = Path(os.environ.get('HASHHELM_TEST_OUTPUT', str(ROOT / 'tests/artifacts/hash-tools'))) / str(time.time_ns())
OUT.mkdir(parents=True)

def call(op, **kwargs):
    request = dict(op=op, engine=str(ENGINE), data=str(OUT), **kwargs)
    p = subprocess.run([str(EXE)], input=json.dumps(request), capture_output=True, text=True, encoding='utf8', timeout=90)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)

def prepare(text, mode=4000, **options):
    result = call('prepare', input={'text':text}, mode=mode, options=options)
    assert result['ok'], result
    return result['value']

def recover(name, info, password):
    target, mode, options = info['path'], info['mode'], info['options']
    words, pot = OUT / f'{name}.dict', OUT / f'{name}.potfile'
    password_bytes=password if isinstance(password,bytes) else password.encode()
    candidate=('$HEX['+password_bytes.hex()+']').encode() if isinstance(password,bytes) or password.startswith('$HEX[') else password_bytes
    words.write_bytes(b'incorrect\n'+candidate+b'\n')
    flags = []
    if mode == 4000: flags += ['--hash-recipe', options['recipe']]
    if options.get('username'): flags += ['--username']
    if options.get('hexSalt'): flags += ['--hex-salt']
    if options.get('separator'): flags += ['--separator', options['separator']]
    args = [str(ENGINE), '--quiet', '--logfile-disable', '--cache-path', str(OUT/'cache'), '--potfile-path', str(pot), '--restore-disable', '-m', str(mode), *flags, target, str(words), '--runtime', '20']
    p = subprocess.run(args, cwd=ENGINE.parent, capture_output=True, text=True, encoding='utf8', errors='replace', timeout=180)
    (OUT/f'{name}.engine.log').write_text(p.stdout+'\n'+p.stderr, encoding='utf8')
    assert p.returncode == 0, (name,p.returncode,p.stdout[-1800:],p.stderr[-1800:])
    result = call('results', target=target, mode=mode, potfile=str(pot), options=options)
    assert result['ok'], result
    assert any(v.get('password_hex','').lower() == password_bytes.hex() for v in result['value']), result
    print(f'{name}: native recovery and JSON/hex result query passed', flush=True)

catalog = call('catalog')
assert catalog['ok'], catalog
rows = catalog['value']; modes = {r['mode']:r for r in rows}
assert len(rows) > 600 and modes[4000]['name'].startswith('Hash Recipe')
ident = call('identify', input={'text':hashlib.md5(b'hashcat').hexdigest()})
assert ident['ok'] and {0,1000}.issubset(ident['value']['modes']), ident
print(f"Catalog: {len(rows)} real engine modes; ambiguous MD5/NTLM identification passed", flush=True)
assert not call('prepare', input={'text':'not-a-digest'}, mode=0)['ok']
duplicate=prepare(hashlib.md5(b'hashcat').hexdigest()+'\n'+hashlib.md5(b'hashcat').hexdigest().upper(),mode=0)
assert duplicate['count']==1 and duplicate['inputCount']==2,duplicate
assert not call('prepare', input={'text':hashlib.md5(b'x').hexdigest()+'\ninvalid'}, mode=0)['ok']
assert not call('prepare', input={'text':'00'}, mode=4000, options={'recipe':'md5(unknown)'} )['ok']
password='HashHelm:Test!'; p=password.encode(); salt=' 盐* '.encode()
fixtures=[
 ('md5-pass-salt','md5(pass . salt)',hashlib.md5(p+salt).hexdigest(),salt.decode(),{}),
 ('sha256-salt-pass','sha256(salt . pass)',hashlib.sha256(salt+p).hexdigest(),salt.decode(),{}),
 ('md5-double-hex','md5(md5(pass))',hashlib.md5(hashlib.md5(p).hexdigest().encode()).hexdigest(),'',{}),
 ('md5-double-binary','md5(md5_bin(pass))',hashlib.md5(hashlib.md5(p).digest()).hexdigest(),'',{}),
 ('hmac','hmac_sha256(salt, pass)',hmac.new(salt,p,'sha256').hexdigest(),salt.decode(),{}),
 ('pbkdf2','pbkdf2_sha256(pass, salt, iter, 32)',hashlib.pbkdf2_hmac('sha256',p,salt,1000).hex(),salt.decode(),{'iter':'1000'}),
 ('binary-salt','md5(pass . fromhex(salt))',hashlib.md5(p+b'\x00\xff:').hexdigest(),'00ff3a',{}),
 ('two-salts','sha256(salt . pass . salt2)',hashlib.sha256(salt+p+b'second').hexdigest(),salt.decode(),{'salt2':'second'}),
 ('pepper','sha256(salt . pass . pepper)',hashlib.sha256(salt+p+b'known-pepper').hexdigest(),salt.decode(),{'pepper':'known-pepper'}),
 ('account','md5(pass . user)',hashlib.md5(p+b'Jenny').hexdigest(),'',{'user':'Jenny'}),
]
prepared={}
for name,recipe,digest,s,extra in fixtures:
    fields=[digest]
    if any(v in recipe for v in ['salt','user','iter','pepper']): fields += [s]
    fields += [extra[k] for k in ['salt2','pepper','user','iter'] if k in extra]
    prepared[name]=prepare('*'.join(fields),recipe=recipe)
    print(f'{name}: native recipe parser accepted',flush=True)

# bcrypt, scrypt, SQL Server, NTLM and WPA examples exercise established native modes.
for mode in [3200,8900,1731,1000,22000]:
    prepare(modes[mode]['example_hash'],mode=mode)

# Native account-prefix, custom separator, hex salt and Unicode password handling.
raw=prepare('Jenny|'+hashlib.md5(p).hexdigest(),mode=0,username=True,separator='|')
hexsalt=prepare(hashlib.md5(p+b'\x00\xff:').hexdigest()+':00ff3a',mode=10,hexSalt=True)
if os.environ.get('HASHHELM_RECOVERY_TESTS','1') == '1':
    for name in ['md5-pass-salt','hmac','pbkdf2','binary-salt','account']:
        recover(name,prepared[name],password)
    recover('username-separator',raw,password)
    recover('hex-salt',hexsalt,password)
    unicode='测试:密码!';info=prepare(hashlib.sha256(unicode.encode()).hexdigest(),mode=1400)
    recover('unicode',info,unicode)
    literal='$HEX[6162]';recover('literal-hex',prepare(hashlib.md5(literal.encode()).hexdigest(),mode=0),literal)
    binary=b'\x00\xff:test';recover('binary-password',prepare(hashlib.md5(binary).hexdigest(),mode=0),binary)
    digest=hashlib.md5(b'hello1').hexdigest()
    recipe_a,recipe_b='md5(pass)',"md5(pass . '1')"
    a=prepare(digest,recipe=recipe_a);b=prepare(digest,recipe=recipe_b)
    recover('scope-a',a,'hello1');recover('scope-b',b,'hello')
    combined=call('results_group',target=a['path'],queries=[dict(mode='4000',potfileName=name+'.potfile',options={'recipe':expr})for name,expr in [('scope-a',recipe_a),('scope-b',recipe_b)]])
    assert combined['ok'],combined
    assert {(entry['recipe'],bytes.fromhex(entry['password_hex']).decode())for entry in combined['value']}=={(recipe_a,'hello1'),(recipe_b,'hello')},combined
    print('Scoped recipe libraries: same digest, two recipes and two correct passwords retained',flush=True)
report={'nativeModes':len(rows),'recipeParsers':len(fixtures),'standardParsers':5,'recoveryCases':12 if os.environ.get('HASHHELM_RECOVERY_TESTS','1')=='1' else 0,'privateEvidenceUsed':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report),flush=True)
