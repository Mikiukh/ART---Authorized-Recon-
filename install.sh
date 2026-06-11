#!/usr/bin/env bash
set -e
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
echo ""
echo "ART V7 instalado. Rode:"
echo "source venv/bin/activate"
echo "art init"
