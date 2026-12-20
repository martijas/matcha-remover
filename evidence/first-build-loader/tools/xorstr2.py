import sys,pefile,capstone,struct,re
pe=pefile.PE(sys.argv[1]); img=pe.OPTIONAL_HEADER.ImageBase
t=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.skipdata=True
rx=re.compile(r'^(?:movabs \w+, |mov (?:qword|dword) ptr \[[^\]]+\], )(0x[0-9a-f]+)$')
clusters=[];cur=[];last=-10**9
for a,sz,mn,op in md.disasm_lite(t.get_data(),img+t.VirtualAddress):
    m=rx.match(mn+' '+op)
    if m and ('dword' not in op):
        v=int(m.group(1),16)&(2**64-1)
        if a-last>48 and cur: clusters.append(cur);cur=[]
        cur.append((a,v)); last=a
if cur: clusters.append(cur)
def good(s):
    s=s.rstrip(b'\0')
    return len(s)>=3 and all(32<=c<127 or c in (9,10,13) for c in s)
for c in clusters:
    vals=[v for _,v in c]; n=len(vals); s=0
    while s<n-1:
        hit=None
        for L in range(min(n-s,64) - (min(n-s,64))%2, 1, -2):
            w=vals[s:s+L]; h=L//2
            b=b''.join(struct.pack('<Q',w[i]^w[i+h]) for i in range(h))
            st=b.split(b'\0')[0]
            if good(st) and len(st)>=max(3,(h-1)*8+1 if h>1 else 3):
                hit=(L,st); break
        if hit:
            print(hex(c[s][0]-img), hit[1].decode('latin1')); s+=hit[0]
        else: s+=1
