"""Assemble the A5710 subpage diagnostic as a complete offline review capsule."""
import argparse
import os
from pathlib import Path
import tempfile
from uuid import UUID
from build_subpage import CHILD, DEFAULT_INPUT, DRIVER, EFI, FFS, PE, PROBE, SPF, driver_file
from build_review import FILTER, FV_BYTES, OUTER, align, assemble, inventory
from native.verify_native import artifacts
from verify_baseline import digest, require, stock_cap
from verify_resources import verify_components

NAME = "A5710-0603-SUBPAGE-OFFLINE-REVIEW.CAP"


def package(stock_path, components, dest):
    stock = stock_cap(stock_path)
    setup, spf, _ = artifacts(stock_path)
    changed_setup = (components/PE).read_bytes()
    changed_spf = (components/SPF).read_bytes()
    driver = (components/FFS).read_bytes()
    executable = (components/EFI).read_bytes()
    probe = (components/PROBE).read_bytes()
    rng = UUID("3152bca5-eade-433d-862e-c01cdc291f44").bytes_le
    require(executable != probe and executable.count(rng)==1 and rng not in probe,
            "Expected the policy-linked DXE and its separate counter diagnostic")
    verify_components(stock_path, {PE:changed_setup, SPF:changed_spf, EFI:executable, FFS:driver})
    require(CHILD.bytes_le in changed_setup and CHILD.bytes_le in changed_spf and
            driver == driver_file(executable),"Mismatched subpage components")
    result = assemble(stock,changed_setup,changed_spf,setup,spf,page_filter=dict(FILTER,nice_len=96))
    outer = result[OUTER:OUTER+FV_BYTES]
    # Append the new DXE to erased space in the outer DXE-dispatchable FV.
    # Its HII database DEPEX is evaluated by the dispatcher. No inherited FFS moves.
    original = inventory(bytes(outer))
    require(all(g != DRIVER for g,_,_ in original),"Duplicate subpage DXE")
    _, last, entry = original[-1]
    at = align(last+len(entry),8)
    require(at+align(len(driver),8)<=len(outer) and outer[at:]==b"\xff"*(len(outer)-at),"Occupied FV tail")
    result[OUTER+at:OUTER+at+len(driver)] = driver
    after = inventory(bytes(result[OUTER:OUTER+FV_BYTES]))
    require(after[:-1] == original and after[-1] == (DRIVER,at,driver),"Unexpected outer FV change")
    dest.mkdir(parents=True,exist_ok=True)
    out = dest/NAME
    tmp = tempfile.NamedTemporaryFile(dir=dest,delete=False)
    try:
        with tmp:
            tmp.write(result)
        os.replace(tmp.name,out)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    print(out.name,len(result),digest(result),flush=True)
    return out


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stock",type=Path,default=DEFAULT_INPUT)
    p.add_argument("--components",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    package(a.stock,a.components,a.out)
