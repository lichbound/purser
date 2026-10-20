"""Build the Windows CNG helper from WSL without changing execution policy."""
from pathlib import Path
import subprocess

def build():
    source = Path(__file__).with_name("tpm.cs").resolve()
    destination = source.with_name("purser-tpm.exe")
    compiler = Path("/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe")
    if not compiler.exists():
        raise RuntimeError("Windows .NET compiler unavailable")
    def windows(path):
        return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()
    subprocess.run([str(compiler), "/nologo", "/r:System.Web.Extensions.dll",
                    "/out:" + windows(destination), windows(source)], check=True)
    return destination

if __name__ == "__main__":
    print(build())
