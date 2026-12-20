# livebytes.py - extract decrypted live code around crash RIPs from minidumps
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mdmp import MiniDump
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

DUMPS = [
    (r'E:\Capy1.14\client\_classic_era_\Errors\2026-12-19 18.24.09 Crash - 1620.dmp', 0x58F9BD, 'v0.19.4 @ 0x58f970'),
    (r'E:\Capy1.14\client\_classic_era_\Errors\2026-12-19 20.49.59 Crash - 5768.dmp', 0x58F9FD, 'v0.19.9 @ 0x58f9f0'),
    (r'E:\Capy1.14\client\_classic_era_\Errors\2026-12-19 20.53.58 Crash - 23544.dmp', 0x58F9FD, 'v0.19.9 b @ 0x58f9f0'),
    (r'E:\Capy1.14\client\_classic_era_\Errors\2026-12-19 22.14.52 Crash - 7780.dmp', 0x234DA66, 'v0.19.12 trap'),
]

BASE = 0x7FF629A90000
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False

for path, rva, tag in DUMPS:
    m = MiniDump(path)
    va = BASE + rva
    blob = m.read(va - 0x80, 0x100)
    print('=' * 72)
    print('%s : %s : RVA 0x%x (window 0x%x..0x%x)' % (os.path.basename(path), tag, rva, rva - 0x80, rva - 0x80 + (len(blob) if blob else 0)))
    if not blob:
        print('  <no memory in dump>')
        continue
    print('  bytes: %s' % blob.hex(' '))
    # find longest decodable stretch from every 1..15 byte offset, keep the best run
    best = None
    for off in range(0, min(0x70, len(blob))):
        run = list(md.disasm(blob[off:], rva - 0x80 + off))
        # count contiguous instructions without gap
        good = 0
        addr = rva - 0x80 + off
        for ins in run:
            if ins.address != addr:
                break
            good += 1
            addr += ins.size
        if best is None or good > best[1]:
            best = (off, good, addr)
    if best and best[1] >= 4:
        off, good, endaddr = best
        print('  --- linear decode from RVA 0x%x (%d insns) ---' % (rva - 0x80 + off, good))
        for ins in md.disasm(blob[off:], rva - 0x80 + off):
            if ins.address >= endaddr:
                break
            mark = ' <== CRASH RIP' if ins.address == rva else ''
            print('   %08x  %-22s %s %s%s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, mark))
    else:
        print('  <no clean linear decode>')
