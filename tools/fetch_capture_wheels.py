#!/usr/bin/env python3
"""Download the wheels Capsight Capture needs, so the helper zip installs with no internet.

    python3 tools/fetch_capture_wheels.py capture/wheels

scapy is pure Python (one wheel for every system). psutil is optional and has one binary wheel per platform;
the abi3 wheels below cover Python 3.8+ on Windows, macOS (Intel and Apple silicon) and Linux (x86-64 and ARM).
The Pages workflow runs this before zipping the helper. The wheels are not committed to the repository.
"""
import subprocess, sys
from pathlib import Path

PSUTIL_PLATFORMS = ['win_amd64', 'win_arm64', 'macosx_10_9_x86_64', 'macosx_11_0_arm64',
                    'manylinux2014_x86_64', 'manylinux2014_aarch64']


def pip(*a):
    subprocess.run([sys.executable, '-m', 'pip', 'download', '--quiet', '--no-deps', '--only-binary=:all:', *a], check=True)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else 'capture/wheels')
    out.mkdir(parents=True, exist_ok=True)
    pip('scapy', '-d', str(out))
    for plat in PSUTIL_PLATFORMS:
        pip('psutil', '--platform', plat, '--python-version', '3.8', '--implementation', 'cp', '--abi', 'abi3', '-d', str(out))
    for w in sorted(out.glob('*.whl')):
        print(f'{w.stat().st_size / 1024:8.0f} KB  {w.name}')


if __name__ == '__main__':
    main()
