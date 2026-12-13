"""Prepare a disposable pinned Flock checkout for accepted-tape replay."""
from pathlib import Path
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parents[3]
flock = Path(sys.argv[1]).resolve()
assert subprocess.check_output(["git","-C",str(flock),"rev-parse","HEAD"], text=True).strip() == "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
ex = flock / "crates/flock-prover/examples/pqgc06c3"
ex.mkdir(parents=True, exist_ok=False)
base = root / "research/shz_espresso_01/flock_boundary.rs"
math = root / "research/pqgc06/math"
here = Path(__file__).resolve().parent
for src, dst in [(root/"research/pqgc05/relation.rs","relation.rs"),(math/"decode.rs","decode.rs"),(here/"capture.rs","capture.rs")]:
    shutil.copyfile(src, ex/dst)
text = base.read_text()
needle = 'match args[1].as_str() {'
assert text.count(needle)==1
text = text.replace(needle, needle+'\n        "tape" => capture::run(&args),')
# The existing lowering computes the Scaled slot for an independent native
# cross-check. The wire implementation computes the same product separately.
text += """
mod capture;
mod binding;
mod local_record;
mod boolean {
    pub fn mul(a:u128,b:u128)->u128 {
        let x=super::F128::new(a as u64,(a>>64) as u64);
        let y=super::F128::new(b as u64,(b>>64) as u64);
        let p=x*y;
        p.lo as u128|((p.hi as u128)<<64)
    }
}
"""
(ex/"main.rs").write_text(text)
shutil.copyfile(math/"binding.rs",ex/"binding.rs")
rec = (flock/"crates/flock-transcript/src/transcript_record.rs").read_text().replace("crate::challenger", "flock_transcript::challenger")
needle = "impl<Ch: Challenger> Challenger for RecordingChallenger<Ch> {"
assert rec.count(needle)==1
rec = rec.replace(needle,needle+"\n"+(math/"record_target.rs").read_text())
(ex/"local_record.rs").write_text(rec)
