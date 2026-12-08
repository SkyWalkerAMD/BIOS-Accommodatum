"""Compare QEMU TCG translation and execution records to the fixed stock IA32 PEIM."""
from pathlib import Path
import re
from bisect import bisect_left


INSTRUCTION = re.compile(r"^0x([a-fA-F0-9]+):\s+((?:[a-fA-F0-9]{2} )+)")
EXECUTION = re.compile(r"^Trace [0-9]+: [a-fA-F0-9]+ \[[a-fA-F0-9]+/([a-fA-F0-9]+)/")


def decode(path):
    instructions, block_for, executed = {}, {}, {}
    block = None
    sequence = 0
    for line in Path(path).read_text(encoding="ascii",errors="replace").splitlines():
        if line.startswith("IN:"):
            block = None
        match = INSTRUCTION.match(line)
        if match:
            pc = int(match[1],16)
            if block is None:
                block = pc
            instructions[pc] = bytes.fromhex(match[2])
            block_for[pc] = block
        event = EXECUTION.match(line)
        if event:
            sequence += 1
            executed.setdefault(int(event[1],16),[]).append(sequence)
    return instructions, block_for, executed


def checkpoints(image):
    # These offsets/call sites are independently checked in inputs-0603/pei/pei_paths.py.
    # Use relocation-invariant bytes, comparing the loaded entry, actual PI call and
    # its successful return path. None of the observations needs the private payload.
    producer = image.call(0xFFE9ADE5)
    build = image.call(producer + 30)
    create = image.call(build + 6)
    install = image.call(0xFFE9ADEF)
    sites = [("stock_peim_entry",image.entry,1),("entry_first_call",image.entry+1,5),
             ("conditional_producer",producer,1),("call_guid_hob_builder",producer+30,5),
             ("create_guid_hob_service",create+0x23,3),("use_new_hob_header",build+0x13,2),
             ("returned_to_target_producer",producer+35,2),("entry_calls_marker_installer",0xFFE9ADEF,5),
             ("install_marker_ppi_service",install+0x1C,3)]
    return [(name,va-image.base,image.read(va,length)) for name,va,length in sites]


def locate(image, path):
    code, _, _ = decode(path)
    sites = checkpoints(image)
    _, first_rva, first_instruction = sites[0]
    candidates = [pc-first_rva for pc,value in code.items() if value==first_instruction and
                  all(code.get(pc-first_rva+rva)==want for _,rva,want in sites)]
    if len(candidates)!=1:
        raise ValueError("Could not uniquely identify the translated stock PEIM in the cold-boot trace")
    return candidates[0]


def measure(image, base, path):
    code,blocks,events=decode(path)
    sites=checkpoints(image)
    if not all(code.get(base+rva)==want for _,rva,want in sites):
        return {"stock_instruction_bundle_matched":False,"executed_checkpoints":[]}
    # PEI helpers also serve other callers. Select executions bounded by the
    # exact target caller and its return, rather than the first use of each helper.
    previous = 0
    for _,rva,_ in sites:
        occurrences = events.get(blocks[base+rva],[])
        i = bisect_left(occurrences,previous)
        if i == len(occurrences):
            raise ValueError("Stock checkpoint lacks an in-order TCG execution event")
        previous = occurrences[i]
    return {"stock_instruction_bundle_matched":True,"executed_checkpoints":[name for name,_,_ in sites]}
