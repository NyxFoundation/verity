"""Prepare disposable source snapshots; never alter either published implementation."""
import pathlib, subprocess, sys, tarfile, io
root=pathlib.Path(__file__).resolve().parents[2]
out=pathlib.Path(sys.argv[1]).resolve(); out.mkdir(parents=True,exist_ok=True)
for name,rev in [('rust','abdf7597eac67712b98f88bcd137b9b5def43d9b'),('asm',subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip())]:
    dest=out/name;dest.mkdir()
    (out/f"{name}-revision.txt").write_text(rev+"\n")
    data=subprocess.check_output(['git','archive',rev],cwd=root)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive: archive.extractall(dest,filter='data')
    source=(root/'scripts/woof-perf/network.rs').read_text()
    if name=='rust': source=source.replace('woof::split(signed).unwrap().unwrap()','woof::split(signed).unwrap()')
    (dest/'crates/verity-node/tests/woof_performance.rs').write_text(source)
    if name=='asm':
        example=dest/'crates/verity-p2p/examples';example.mkdir(exist_ok=True)
        (example/'woof_micro.rs').write_text((root/'scripts/woof-perf/micro.rs').read_text())
        (example/'original/mod.rs').parent.mkdir(exist_ok=True)
        (example/'original/mod.rs').write_text((root/'scripts/woof-perf/original.rs').read_text())
