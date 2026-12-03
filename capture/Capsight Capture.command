#!/bin/bash
# Double-click on a Mac to start Capsight Capture. It asks for your password because capturing needs admin rights.
# Extra options pass through, e.g. --daemon (keep running without this window) or --install-service (start with the Mac).
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is not installed. Get it from https://www.python.org/downloads/ and run this again."; read -r -p "Press Enter to close."; exit 1
fi
if ! python3 -c "import scapy" 2>/dev/null; then
  if ls wheels/scapy-*.whl >/dev/null 2>&1; then
    echo "Using the scapy that came with Capsight Capture (no internet needed)."
  else
    echo "Installing scapy (one time)..."; python3 -m pip install --user --quiet scapy || { read -r -p "Could not install scapy. Press Enter to close."; exit 1; }
  fi
fi
SITE="$(python3 -m site --user-site)"
echo "Capsight Capture needs admin rights to read network traffic. Enter your Mac password if asked."
sudo PYTHONPATH="$SITE${PYTHONPATH:+:$PYTHONPATH}" python3 capsight_capture.py "$@"
