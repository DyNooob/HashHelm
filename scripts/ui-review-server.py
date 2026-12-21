
"""Local UI acceptance mirror: original embedded assets, synthetic IPC, never runs Hashcat."""
import json
import html as html_escape
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BOOT=r"""
window.ipc={postMessage(raw){const m=JSON.parse(raw);setTimeout(()=>{
const receive=e=>window.receive(e);
if(m.op==='init')receive({type:'init',engine:'D:/HashHelm/hashcat/hashcat.exe',engineExists:true,data:'D:/HashHelm/workspace',config:null,dictionaries:__DICTS__});
if(m.op==='pick'&&m.field==='target')receive({type:'picked',field:'target',path:'D:/Cases/Jenny/photos.zip'});
if(m.op==='import')receive({type:'imported',id:m.id,format:'ZIP · ZipCrypto',mode:17200,source:m.path,hashPath:'D:/HashHelm/workspace/imports/1/target.hash',members:[{index:0,name:'photos/readme.txt',size:39}],selected:0,note:'正在验证 ZIP 内的 photos/readme.txt；其他加密项可能使用不同密码，找到后请解压验证。'});
if(m.op==='profile')receive({type:'profile_done',id:m.id,generation:{count:2281,path:'D:/HashHelm/workspace/profiles/1/candidates.txt',truncated:false,preview:__PREVIEW__}});
if(m.op==='checkpoints')receive({type:'checkpoints',items:m.paths.map(path=>({path,exists:false}))});
if(m.op==='results')receive({type:'results',id:m.id,entries:[{hash_hex:'746573742e747874',password_hex:'4a656e6e79323030303031303321'}]});
if(m.op==='run'){
receive({type:'started',logPath:'D:/HashHelm/workspace/runs/1.log'});
receive({type:'lines',lines:['hashcat (v8.0.0) starting','OpenCL API - NVIDIA Corporation',JSON.stringify({progress:[1082,2281],recovered_hashes:[0,1],devices:[{device_id:1,speed:42000000,util:98,temp:64}]})]});
if(new URLSearchParams(location.search).get('screen')!=='running')setTimeout(()=>receive({type:'finished',code:0,seconds:3.42,stopped:false}),1200);
}
if(m.op==='stop')receive({type:'finished',code:2,stopped:true});
},20)}};
"""
SCENE=r"""
setTimeout(async()=>{
const screen=new URLSearchParams(location.search).get('screen')||'home',wait=()=>new Promise(r=>setTimeout(r,90));
if(screen==='home')return;
$('homeRecover').click();await wait();
if(screen==='file')return;
$('wizardNext').click();document.querySelector('[data-kind=profile]').click();$('fillJenny').click();
if(screen==='profile')return;
$('wizardNext').click();await wait();
if(screen==='plan')return;
$('wizardNext').click();
},100);
"""
def html():
 s=(ROOT/'ui/index.html').read_text(encoding='utf-8').replace('<!-- LICENSE -->',html_escape.escape((ROOT/'LICENSE').read_text(encoding='utf-8')))
 for marker,file in [('STYLES','style.css'),('CORE','core.js'),('I18N','i18n.js'),('WORKBENCH','workbench.js'),('UPDATES','updates.js'),('TOOLS','tools.js'),('HASHES','hashes.js'),('APP','app.js')]:s=s.replace('/* '+marker+' */',(ROOT/'ui'/file).read_text(encoding='utf-8'))
 s=s.replace('/* LOGO */',base64.b64encode((ROOT/'assets/branding/digiforensics.png').read_bytes()).decode('ascii'))
 manifest=json.loads((ROOT/'assets/wordlists-manifest.json').read_text(encoding='utf-8'))
 ids={'chinese-common-10000.txt':('chinese10k','中文常见密码 · 1 万条'),'chinese-common-100000.txt':('chinese100k','中文常见密码 · 10 万条'),'common-10000.txt':('common10k','通用常见密码 · 1 万条'),'chinese-words.txt':('hanzi','中文词语'),'chinese-pinyin.txt':('pinyin','中文词语拼音')}
 ds=[dict(id=ids[x['file']][0],label=ids[x['file']][1],path='D:/HashHelm/assets/wordlists/'+x['file'],count=x['unique'])for x in manifest]
 preview=json.loads((ROOT/'tests/artifacts/smart/results.json').read_text(encoding='utf-8'))['jennyPreview']
 boot=BOOT.replace('__DICTS__',json.dumps(ds,ensure_ascii=False)).replace('__PREVIEW__',json.dumps(preview,ensure_ascii=False))
 return s.replace('<script>','<script>'+boot,1).replace('</script></body>',SCENE+'</script></body>').replace('<title>HashHelm</title>','<title>HashHelm 0.4 · 预览（模拟后台）</title>')
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  body=html().encode('utf-8');self.send_response(200);self.send_header('Content-Type','text/html;charset=utf-8');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*_):pass
if __name__=='__main__':
 print('UI acceptance: http://127.0.0.1:7798/?screen=home',flush=True)
 ThreadingHTTPServer(('127.0.0.1',7798),Handler).serve_forever()
