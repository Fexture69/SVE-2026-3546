import struct
pit = open('device.pit','rb').read()
assert struct.unpack_from('<I',pit)[0] == 0x12349876
n = struct.unpack_from('<I',pit,4)[0]
print('entries', n, 'size', hex(len(pit)))
for i in range(n):
    o = 0x1C + i*0x84
    bt,dt,ident,attr,upd,start,count,lun,res = struct.unpack_from('<9I', pit, o)
    name = pit[o+0x24:o+0x44].split(b'\0',1)[0].decode(errors='replace')
    ff = pit[o+0x44:o+0x64].split(b'\0',1)[0].decode(errors='replace')
    if name in ('UL_KEYS','BOOT','PIT','RADIO','RECOVERY','NAD_FW','NAD_CP','VENDOR_BOOT'):
        print(f'{i:2} {name:12} bt={bt} dt={dt} start={start:#x} count={count:#x} lun={lun} file={ff!r}')
