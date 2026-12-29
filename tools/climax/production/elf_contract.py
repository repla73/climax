"""Bounded ELF64 requirement reader. Never executes an image or shells out.

Only little-endian x86-64 and AArch64 Linux ELF objects are supported. All reads
are bounded by the admitted file, and dynamic pointers must name file-backed
PT_LOAD bytes. This is an ABI descriptor reader, not a replacement loader.
"""
import struct


def need(ok,error='runtime_elf_invalid'):
    if not ok:raise ValueError(error)


MAX_IMAGE=512*1024*1024
MAX_ROWS=65536


class ELF:
    def __init__(self,raw):
        need(isinstance(raw,bytes) and 64<=len(raw)<=MAX_IMAGE)
        self.raw=raw
        need(raw[:7]==b'\x7fELF\x02\x01\x01','runtime_elf_format')
        need(raw[7] in [0,3] and raw[8]==0,'runtime_elf_osabi')
        h=self.unpack('<HHIQQQIHHHHHH',16)
        self.kind,self.machine,version,_,phoff,_,_,ehsize,phsize,phnum,_,_,_=h
        need(self.kind in [2,3] and self.machine in [62,183] and version==1,'runtime_elf_architecture')
        need(ehsize==64 and phsize==56 and 0<phnum<MAX_ROWS,'runtime_elf_headers')
        self.segments=[];dynamic=[];interpreters=[]
        for index in range(phnum):
            p=self.unpack('<IIQQQQQQ',phoff+index*phsize)
            kind,flags,offset,address,_,filesz,memsz,align=p
            need(filesz<=memsz and offset<=len(raw) and filesz<=len(raw)-offset)
            if kind==1:
                need(memsz<=(1<<64)-address,'runtime_elf_pointer')
                self.segments.append((address,offset,filesz,memsz))
            elif kind==2:dynamic.append((offset,filesz))
            elif kind==3:interpreters.append(self.slice(offset,filesz))
        need(len(dynamic)<=1 and len(interpreters)<=1)
        self.interpreter=None
        if interpreters:
            value=interpreters[0];need(value.endswith(b'\x00') and b'\x00' not in value[:-1])
            self.interpreter=self.text(value[:-1]);need(self.interpreter.startswith('/'),'runtime_elf_interpreter')
        self.tags={}
        if dynamic:
            off,size=dynamic[0];need(size%16==0 and size//16<=MAX_ROWS)
            ended=False
            for index in range(size//16):
                tag,value=self.unpack('<qQ',off+16*index)
                if tag==0:ended=True;break
                self.tags.setdefault(tag,[]).append(value)
            need(ended)
        for tag in [5,10,14,15,29,0x6ffffffe,0x6fffffff,0x6ffffffc,0x6ffffffd]:
            need(len(self.tags.get(tag,[]))<=1,'runtime_elf_duplicate_tag')
        self.strings=b''
        if self.tags:
            need(5 in self.tags and 10 in self.tags)
            self.strings=self.virtual(self.one(5),self.one(10))

    def slice(self,offset,size):
        need(type(offset) is int and type(size) is int and 0<=offset<=len(self.raw) and 0<=size<=len(self.raw)-offset)
        return self.raw[offset:offset+size]

    def unpack(self,fmt,offset):return struct.unpack(fmt,self.slice(offset,struct.calcsize(fmt)))

    def one(self,tag,default=None):
        values=self.tags.get(tag,[])
        need(len(values)<=1)
        return values[0] if values else default

    def virtual(self,address,size):
        """Read uniquely file-backed bytes across adjacent load segments.

        A dynamic table need not fit one PT_LOAD. Visit every intersecting
        memory range, including overlaps starting inside an earlier segment;
        reject holes, ambiguous mappings and zero-filled tails. File offsets
        need not be adjacent even when virtual addresses are.
        """
        need(type(address) is int and type(size) is int and 0<=address<1<<64
             and 0<size<=MAX_IMAGE and size<=(1<<64)-address,'runtime_elf_pointer')
        end=address+size;cursor=address;chunks=[]
        for start,offset,filesz,memsz in sorted(self.segments):
            if not memsz or start>=end or start+memsz<=address:continue
            begin=max(start,address);stop=min(start+memsz,end)
            need(begin==cursor and stop<=start+filesz,'runtime_elf_pointer')
            chunks.append(self.slice(offset+begin-start,stop-begin));cursor=stop
        need(cursor==end,'runtime_elf_pointer')
        return b''.join(chunks)

    def unpack_virtual(self,fmt,address):
        return struct.unpack(fmt,self.virtual(address,struct.calcsize(fmt)))

    @staticmethod
    def text(raw):
        try:value=raw.decode('utf-8')
        except UnicodeError:raise ValueError('runtime_elf_string') from None
        need(value and len(value)<=4096 and all(ord(c)>=32 and c not in '\\' for c in value),'runtime_elf_string')
        return value

    def string(self,index):
        need(0<=index<len(self.strings),'runtime_elf_string')
        end=self.strings.find(b'\x00',index);need(end!=-1,'runtime_elf_string')
        return self.text(self.strings[index:end])

    def versions(self):
        out=[];count=self.one(0x6fffffff,0);address=self.one(0x6ffffffe)
        need(0<=count<=MAX_ROWS and (address is None)==(count==0),'runtime_elf_versions')
        seen=set()
        for index in range(count):
            need(address not in seen,'runtime_elf_versions');seen.add(address)
            version,total,file,aux,next=self.unpack_virtual('<HHIII',address)
            need(version==1 and 0<total<=MAX_ROWS and aux>=16,'runtime_elf_versions')
            library=self.string(file);versions=[];cursor=address+aux;visited=set()
            for n in range(total):
                need(cursor not in visited,'runtime_elf_versions');visited.add(cursor)
                _,flags,_,name,following=self.unpack_virtual('<IHHII',cursor)
                need(flags&~2==0,'runtime_elf_versions')
                versions.append({'name':self.string(name),'weak':bool(flags&2)})
                need((following==0)==(n==total-1),'runtime_elf_versions')
                cursor+=following
            need(len({v['name'] for v in versions})==len(versions),'runtime_elf_versions')
            out.append({'library':library,'versions':sorted(versions,key=lambda row:row['name'])})
            need((next==0)==(index==count-1),'runtime_elf_versions');address+=next
        need(len({row['library'] for row in out})==len(out),'runtime_elf_versions')
        return sorted(out,key=lambda row:row['library'])

    def definitions(self):
        result=[];count=self.one(0x6ffffffd,0);address=self.one(0x6ffffffc)
        need(0<=count<=MAX_ROWS and (address is None)==(count==0),'runtime_elf_versions')
        visited=set()
        for index in range(count):
            need(address not in visited,'runtime_elf_versions');visited.add(address)
            version,_,_,total,_,aux,next=self.unpack_virtual('<HHHHIII',address)
            need(version==1 and 0<total<=MAX_ROWS and aux>=20,'runtime_elf_versions')
            cursor=address+aux;seen=set()
            for n in range(total):
                need(cursor not in seen,'runtime_elf_versions');seen.add(cursor)
                name,following=self.unpack_virtual('<II',cursor)
                result.append(self.string(name))
                need((following==0)==(n==total-1),'runtime_elf_versions');cursor+=following
            need((next==0)==(index==count-1),'runtime_elf_versions');address+=next
        return sorted(set(result))

    def descriptor(self):
        needed=[self.string(value) for value in self.tags.get(1,[])]
        need(len(needed)==len(set(needed)),'runtime_elf_duplicate_needed')
        # DT_NEEDED with a slash bypasses normal supported SONAME resolution.
        need(all('/' not in value and value not in ['.','..'] for value in needed),'runtime_elf_needed_path')
        def paths(tag):
            value=self.one(tag)
            return self.string(value).split(':') if value is not None else []
        rpath=paths(15);runpath=paths(29)
        need(all(value for value in rpath+runpath),'runtime_elf_ambient_path')
        return {'machine':self.machine,'interpreter':self.interpreter,'needed':needed,
                'rpath':rpath,'runpath':runpath,'version_needs':self.versions(),
                'soname':self.string(self.one(14)) if self.one(14) is not None else None}


def describe(raw):return ELF(raw).descriptor()
