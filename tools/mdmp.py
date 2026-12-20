# mdmp.py - minimal minidump reader (read-only)
import struct, sys, os

STREAMS = {0:'Unused',3:'ThreadList',4:'ModuleList',5:'MemoryList',6:'Exception',7:'SystemInfo',8:'ThreadExList',9:'Memory64List',10:'CommentA',11:'CommentW',12:'HandleData',13:'FunctionTable',14:'UnloadedModuleList',15:'MiscInfo',16:'MemoryInfoList',17:'ThreadInfoList',18:'HandleOperationList',19:'Token',22:'JavaScriptData',23:'SystemMemoryInfo',24:'ProcessVmCounters',25:'IptTrace',26:'ThreadNames'}


class MiniDump:
    def __init__(self, path):
        self.d = open(path, 'rb').read()
        sig, ver, nstreams, rva, chk, ts, flags = struct.unpack_from('<4sIIIIIQ', self.d, 0)
        assert sig == b'MDMP', sig
        self.flags = flags
        self.streams = {}
        for i in range(nstreams):
            stype, sz, srva = struct.unpack_from('<III', self.d, rva + 12 * i)
            self.streams[stype] = (sz, srva)
        self.mem = []      # (start, size, fileoff)
        self.modules = []  # (base, size, name)
        self.threads = []
        self.exc = None
        self._read()

    def _read(self):
        d = self.d
        if 5 in self.streams:
            sz, r = self.streams[5]
            n, = struct.unpack_from('<I', d, r)
            for i in range(n):
                start, dsize, drva = struct.unpack_from('<QII', d, r + 4 + 16 * i)
                self.mem.append((start, dsize, drva))
        if 9 in self.streams:
            sz, r = self.streams[9]
            nranges, base_rva = struct.unpack_from('<QQ', d, r)
            off = base_rva
            for i in range(nranges):
                start, size = struct.unpack_from('<QQ', d, r + 16 + 16 * i)
                self.mem.append((start, size, off))
                off += size
        if 4 in self.streams:
            sz, r = self.streams[4]
            n, = struct.unpack_from('<I', d, r)
            for i in range(n):
                o = r + 4 + 108 * i
                base, msize, chk, ts, namerva = struct.unpack_from('<QIIII', d, o)
                nlen, = struct.unpack_from('<I', d, namerva)
                name = d[namerva + 4:namerva + 4 + nlen].decode('utf-16-le', errors='replace')
                self.modules.append((base, msize, name))
        if 3 in self.streams:
            sz, r = self.streams[3]
            n, = struct.unpack_from('<I', d, r)
            for i in range(n):
                o = r + 4 + 48 * i
                tid, susp, prio_cls, prio = struct.unpack_from('<IIII', d, o)
                teb, sva, ssize, srva, ctxsz, ctxrva = struct.unpack_from('<QIIIII', d, o + 16)
                self.threads.append(dict(tid=tid, teb=teb, stack_start=sva, stack_size=ssize, stack_rva=srva,
                                         ctx_size=ctxsz, ctx_rva=ctxrva))
        if 6 in self.streams:
            sz, r = self.streams[6]
            tid = struct.unpack_from('<I', d, r)[0]
            code, eflags = struct.unpack_from('<II', d, r + 8)
            addr, nparams = struct.unpack_from('<QI', d, r + 24)
            params = struct.unpack_from('<15Q', d, r + 40)
            ctx_size, ctx_rva = struct.unpack_from('<II', d, r + 160)
            self.exc = dict(tid=tid, code=code, flags=eflags, addr=addr, nparams=nparams,
                            params=params[:nparams], ctx_rva=ctx_rva, ctx_size=ctx_size)

    def read(self, addr, n):
        for start, size, off in self.mem:
            if start <= addr < start + size:
                take = min(n, start + size - addr)
                return self.d[off + (addr - start): off + (addr - start) + take]
        return None

    def ranges(self):
        return sorted(self.mem)

    def module_at(self, addr):
        for base, msize, name in self.modules:
            if base <= addr < base + msize:
                return base, msize, name
        return None

    def context(self, tid=None, ctx_rva=None):
        if ctx_rva is None:
            if self.exc and (tid is None or self.exc['tid'] == tid):
                ctx_rva = self.exc['ctx_rva']
            else:
                for t in self.threads:
                    if t['tid'] == tid:
                        ctx_rva = t['ctx_rva']
        if not ctx_rva:
            return None
        c = self.d[ctx_rva:ctx_rva + 0x2f8]
        regs = {}
        names = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi']
        for i, nm in enumerate(names):
            regs[nm] = struct.unpack_from('<Q', c, 0x78 + 8 * i)[0]
        for i in range(8, 16):
            regs['r%d' % i] = struct.unpack_from('<Q', c, 0x78 + 8 * i)[0]
        regs['rip'] = struct.unpack_from('<Q', c, 0xF8)[0]
        regs['eflags'] = struct.unpack_from('<I', c, 0x44)[0]
        regs['mxcsr'] = struct.unpack_from('<I', c, 0x1a0)[0]
        return regs


def summary(m, module_filter=None):
    print('flags=0x%x streams=%s' % (m.flags, {STREAMS.get(k, k): v for k, v in m.streams.items()}))
    tot = 0
    for start, size, off in m.ranges():
        tot += size
        tag = ''
        ma = m.module_at(start)
        if ma:
            tag = ' [%s+0x%x (modsize 0x%x)]' % (os.path.basename(ma[2]), start - ma[0], ma[1])
        print('  %016x size=0x%-8x%s' % (start, size, tag))
    print('total mem bytes', tot)
    if m.exc:
        e = m.exc
        print('exception tid=%d code=0x%x flags=0x%x addr=0x%x params=%s' %
              (e['tid'], e['code'], e['flags'], e['addr'], [hex(p) for p in e['params']]))
        regs = m.context(e['tid'])
        if regs:
            print('  ' + ' '.join('%s=%x' % (k, v) for k, v in regs.items()))


if __name__ == '__main__':
    m = MiniDump(sys.argv[1])
    summary(m)
