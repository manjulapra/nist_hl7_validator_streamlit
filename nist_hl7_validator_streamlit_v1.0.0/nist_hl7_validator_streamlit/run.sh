#!/bin/sh
set -eu
python -m streamlit run app.py --server.address=127.0.0.1
