import sys,pefile,datetime
pe=pefile.PE(sys.argv[1])
print('TimeDateStamp',pe.FILE_HEADER.TimeDateStamp,datetime.datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp))
print('Subsystem',pe.OPTIONAL_HEADER.Subsystem,'EntryRVA',hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in pe.sections: print(s.Name.rstrip(b'\0'),hex(s.VirtualAddress),s.SizeOfRawData,'%.3f'%s.get_entropy())
if hasattr(pe,'VS_VERSIONINFO'):
  for fi in pe.FileInfo[0]:
    if hasattr(fi,'StringTable'):
      for st in fi.StringTable: print({k.decode():v.decode() for k,v in st.entries.items()})
print('signed', pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size)
for e in pe.DIRECTORY_ENTRY_IMPORT:
  print(e.dll.decode(), ' '.join((i.name or b'#%d'%i.ordinal).decode() if isinstance(i.name,bytes) or i.name is None else str(i.name) for i in e.imports))
if hasattr(pe,'DIRECTORY_ENTRY_TLS'): print('TLS present')
