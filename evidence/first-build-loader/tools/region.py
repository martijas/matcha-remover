import sys,pefile,capstone,struct,re
pe=pefile.PE(sys.argv[1]); img=pe.OPTIONAL_HEADER.ImageBase
start=int(sys.argv[2],16); n=int(sys.argv[3])
t=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
off=start-t.VirtualAddress
code=t.get_data()[off:off+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
vals=[]
for i in md.disasm(code,img+start):
    m=re.search(r'(movabs \w+, |qword ptr \[[^\]]+\], |dword ptr \[[^\]]+\], )(0x[0-9a-f]+)$',i.mnemonic+' '+i.op_str)
    if m:
        w=8 if 'dword' not in m.group(1) else 4
        vals.append((i.address-img,i.op_str,int(m.group(2),16)&((1<<(8*w))-1),w))
for k,(a,op,v,w) in enumerate(vals): print(hex(a),w,hex(v),struct.pack('<Q' if w==8 else '<I',v))
