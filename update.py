import re,json,urllib.request
from urllib.parse import urlsplit,parse_qs,unquote
B='https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/'
def conv(l):
    u=urlsplit(l); q={k:v[0] for k,v in parse_qs(u.query).items()}
    sec=q.get('security'); net=q.get('type','tcp'); net={'raw':'tcp','splithttp':'xhttp'}.get(net,net)
    if u.scheme!='vless' or sec not in('reality','tls') or net not in('tcp','ws','grpc','xhttp'): return
    if q.get('allowInsecure') in('1','true') or q.get('insecure') in('1','true'): return
    st={'address':u.hostname,'port':u.port,'id':unquote(u.username),'encryption':q.get('encryption','none')}
    if q.get('flow'): st['flow']=q['flow']
    s={'network':net,'security':sec}
    t={'serverName':q.get('sni') or q.get('host') or u.hostname,'fingerprint':q.get('fp','chrome')}
    if sec=='reality':
        if not q.get('pbk'): return
        t.update(publicKey=q['pbk'],shortId=q.get('sid',''),spiderX=q.get('spx',''))
    elif q.get('alpn'): t['alpn']=q['alpn'].split(',')
    s[sec+'Settings']=t
    if net=='ws': s['wsSettings']={'path':q.get('path','/'),'host':q.get('host','')}
    if net=='grpc': s['grpcSettings']={'serviceName':q.get('serviceName',''),'multiMode':q.get('mode')=='multi'}
    if net=='xhttp':
        x={'path':q.get('path','/'),'host':q.get('host',''),'mode':q.get('mode','auto')}
        if q.get('extra'): x['extra']=json.loads(q['extra'])
        s['xhttpSettings']=x
    return unquote(u.fragment),{'protocol':'vless','settings':st,'streamSettings':s}
def load(files):
    out=[];seen=set()
    for f in files:
        try: txt=urllib.request.urlopen(f if f.startswith(('http','file:')) else B+f,timeout=40).read().decode()
        except Exception as e: print('FAIL',f,e); continue
        for l in txt.splitlines():
            try: r=conv(l.strip())
            except Exception: continue
            if not r: continue
            k=(r[1]['settings']['address'],r[1]['settings']['port'])
            if k not in seen: seen.add(k);out.append(r)
    return out
normal=load(['BLACK_VLESS_RUS_mobile.txt','BLACK_VLESS_RUS.txt'])
white=load(['WHITE-CIDR-RU-checked.txt','Vless-Reality-White-Lists-Rus-Mobile.txt','WHITE-CIDR-RU-all.txt','WHITE-SNI-RU-all.txt','https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/ru-sni-local/vless.txt'])
def flag(n):
    m=re.search('[\U0001F1E6-\U0001F1FF]{2}',n); return m.group() if m else None
def pick(lst,per):
    c={};res=[]
    for n,o in lst:
        f=flag(n)
        if f and c.get(f,0)<per: c[f]=c.get(f,0)+1;res.append((f,c[f],n,o))
    return sorted(res,key=lambda x:(x[0],x[1]))
def title(f,i,n,tag=''):
    name=re.split(r'[|\[\(,]',n.split(f,1)[1])[0].strip() or 'Server'
    return f'{f} {name[:18]} {i}{tag}'

import os,subprocess,tempfile,time
from concurrent.futures import ThreadPoolExecutor
def alive(a):
    i,(n,o)=a; port=20000+i
    c={'inbounds':[{'listen':'127.0.0.1','port':port,'protocol':'socks'}],'outbounds':[o]}
    with tempfile.NamedTemporaryFile('w',suffix='.json',delete=False) as f: json.dump(c,f)
    p=subprocess.Popen(['./xray','run','-c',f.name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    r=subprocess.run(['curl','-s','-o','/dev/null','-w','%{http_code} %{time_total}','-m','8','-x',f'socks5h://127.0.0.1:{port}','https://www.gstatic.com/generate_204'],capture_output=True,text=True).stdout.split()
    p.kill()
    return (float(r[1]),(n,o)) if r and r[0]=='204' else None
def check(lst):
    if os.environ.get('SKIP'): return lst
    with ThreadPoolExecutor(20) as ex: res=[x for x in ex.map(alive,enumerate(lst[:600])) if x]
    return [x[1] for x in sorted(res,key=lambda x:x[0])]
normal=check(normal); white=check(white)
print('alive',len(normal),len(white))
if not normal or not white: raise SystemExit('no live servers, keeping old file')

RU=dict(zip('AT BE BG BR CA CH CZ DE DK EE ES FI FR GB HK IN IT JP KZ LT LV MD NL NO PL RO RS RU SE SG TR UA US AE AM GE IS IE IL KR HU'.split(),
'Австрия,Бельгия,Болгария,Бразилия,Канада,Швейцария,Чехия,Германия,Дания,Эстония,Испания,Финляндия,Франция,Британия,Гонконг,Индия,Италия,Япония,Казахстан,Литва,Латвия,Молдова,Нидерланды,Норвегия,Польша,Румыния,Сербия,Россия,Швеция,Сингапур,Турция,Украина,США,ОАЭ,Армения,Грузия,Исландия,Ирландия,Израиль,Корея,Венгрия'.split(',')))
def name(f,i,n):
    code=''.join(chr(ord(c)-0x1F1E6+65) for c in f)
    en=re.split(r'[|\[\(,]',n.split(f,1)[1])[0].strip()
    return f'{f} {RU.get(code,en or code)} ┃ {i:02d}'
inb=[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'udp':True},'sniffing':{'enabled':True,'destOverride':['http','tls','quic']}},{'tag':'http','listen':'127.0.0.1','port':10809,'protocol':'http'}]
direct=[{'type':'field','domain':['domain:ru','domain:su','domain:xn--p1ai','domain:vk.com'],'outboundTag':'direct'},
 {'type':'field','ip':['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8'],'outboundTag':'direct'}]
def cfg(r,outs,bals=None,rules=None):
    c={'remarks':r,'inbounds':inb,'dns':{'servers':['1.1.1.1','8.8.8.8']},'outbounds':outs+[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':direct+(rules or [])}}
    if bals:
        c['routing']['balancers']=bals
        c['observatory']={'subjectSelector':['n-','w-'],'probeUrl':'https://www.gstatic.com/generate_204','probeInterval':'30s','enableConcurrency':True}
    else: c['routing']['rules'].append({'type':'field','network':'tcp,udp','outboundTag':'proxy'})
    return c
def bal(t,p,fb): return {'tag':t,'selector':[p],'strategy':{'type':'leastPing'},'fallbackTag':fb}
def to(t): return {'type':'field','network':'tcp,udp','balancerTag':t}
TOP=['🇫🇮','🇩🇪','🇳🇱','🇸🇪','🇵🇱','🇫🇷','🇬🇧','🇺🇸']
order=lambda x:(TOP.index(x[0]) if x[0] in TOP else 99,x[0],x[1])
N=sorted(pick(normal,2),key=order)[:16];W=sorted(pick(white,2),key=order)
n=[dict(x[3],tag=f'n-{i}') for i,x in enumerate([x for x in N if x[0] in TOP])]
w=[dict(o,tag=f'w-{i}') for i,(_,o) in enumerate(white[:40])]
smart=cfg('🇸🇴 CmytxProxy · Умный авто',n+w+[{'tag':'go-white','protocol':'loopback','settings':{'inboundTag':'white-in'}}],
 [bal('normal','n-','go-white'),bal('white','w-','w-0')],
 [{'type':'field','inboundTag':['white-in'],'balancerTag':'white'},to('normal')])
L=[smart,cfg('🇸🇴 Турбо · самый быстрый',n,[bal('a','n-','n-0')],[to('a')]),cfg('🇸🇴 Обход белых списков',w,[bal('a','w-','w-0')],[to('a')])]
L+=[cfg(name(f,i,t),[dict(o,tag='proxy')]) for f,i,t,o in N]+[cfg(name(f,i,t)+' 🛡',[dict(o,tag='proxy')]) for f,i,t,o in W]
sep=lambda t:dict(L[1],remarks=f'━━━━ {t} ━━━━')
L=L[:3]+[sep('Страны')]+L[3:3+len(N)]+[sep('Обход Б/С')]+L[3+len(N):]
json.dump(L,open('sub.json','w'),ensure_ascii=False,separators=(',',':'))
print('servers',len(L))
