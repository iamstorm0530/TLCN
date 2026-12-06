import hashlib,json,tarfile,urllib.request,zipfile
from pathlib import Path
root=Path.home()/'tlcn/runtime/vendor';root.mkdir(parents=True,exist_ok=True)
release=json.loads(Path('/tmp/tlcn-loki-release.json').read_text())
asset=next(x for x in release['assets'] if x['name']=='loki-linux-amd64.zip')
print('Loki',release['tag_name'],asset.get('digest'),flush=True)
def download(url,name,expected):
    p=root/name
    if not p.exists():urllib.request.urlretrieve(url,p)
    digest=hashlib.sha256(p.read_bytes()).hexdigest()
    if digest!=expected:raise RuntimeError('Checksum mismatch: '+name)
    print('Verified',name,digest,flush=True);return p
expected=asset.get('digest','').removeprefix('sha256:')
if len(expected)!=64:raise RuntimeError('No SHA256 digest in official GitHub asset')
archive=download(asset['browser_download_url'],'loki.zip',expected)
with zipfile.ZipFile(archive) as z:
    with (root/'loki-linux-amd64').open('wb') as f:f.write(z.read('loki-linux-amd64'))
(root/'loki-linux-amd64').chmod(0o755)
version='13.2.4';filename='grafana_13.2.4_38252365904_linux_amd64.tar.gz'
archive=download('https://dl.grafana.com/grafana/release/13.2.4/'+filename,filename,'c48765988fd88572607e4ea670251af8a8e64ab3e360d0f3cf67a6f3587b92ab')
with tarfile.open(archive) as t:t.extractall(root,filter='data')
(root/'versions.json').write_text(json.dumps({'loki':release['tag_name'],'loki_sha256':expected,'grafana':version,'grafana_sha256':'c48765988fd88572607e4ea670251af8a8e64ab3e360d0f3cf67a6f3587b92ab'},indent=2))
print('STACK_DOWNLOAD_COMPLETE',flush=True)
