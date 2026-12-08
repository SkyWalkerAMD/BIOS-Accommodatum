"""Read-only inventory of firmware files and their sections in the board's stock capsule."""
from dataclasses import dataclass
import re
import struct
from uuid import UUID


@dataclass
class Component:
    volume: str
    guid: str
    kind: int
    ffs: bytes
    parts: list

    def sections(self, kind):
        return [data for tag,data in self.parts if tag == kind]

    @property
    def name(self):
        names = self.sections(0x15)
        return names[0].decode('utf-16le').rstrip('\0') if names else self.guid


def inventory(fmt, image):
    files = []
    pending = [image]
    seen = set()
    while pending:
        data = pending.pop()
        for match in re.finditer(b'_FVH',data):
            base = match.start()-40
            if base < 0 or base+56 > len(data):
                continue
            length = struct.unpack_from('<Q',data,base+32)[0]
            header, ext = struct.unpack_from('<H2xH',data,base+48)
            if not 56 <= header <= length <= len(data)-base or header%2:
                continue
            if sum(struct.unpack_from(f'<{header//2}H',data,base)) & 65535:
                continue
            volume = data[base:base+length]
            identity = fmt.sha(volume)
            if identity in seen:
                continue
            seen.add(identity)
            name = str(UUID(bytes_le=volume[ext:ext+16])) if ext and ext+16<=length else 'unnamed'
            pos = (header+7)&~7
            while pos+24<=length and volume[pos:pos+24]!=b'\xff'*24:
                ffs = volume[pos:pos+24]
                size = int.from_bytes(ffs[20:23],'little')
                if not 24 <= size <= length-pos or (sum(ffs)-ffs[17]-ffs[23])&255:
                    break  # E.g. a variable store, not a sequence of FFS files.
                raw=volume[pos:pos+size]
                pos=(pos+size+7)&~7
                kind=ffs[18]
                if kind in (0,0xf0):
                    continue
                guid=str(UUID(bytes_le=ffs[:16]))
                if ffs[19]&0x40:
                    fmt.check(not (sum(raw[24:])+ffs[17])&255, 'FFS data checksum: '+guid)
                if kind==1:
                    parts=[(0x19,raw[24:])]
                else:
                    try:
                        parts=list(fmt.sections(raw[24:]))
                    except (ValueError, IndexError):
                        parts=[]  # Keep the original file; some vendor raw sections are opaque.
                files.append(Component(name,guid,kind,raw,parts))
                pending.extend(section for typ,section in parts if typ==0x17)
    return files
