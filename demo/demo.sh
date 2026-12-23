#!/usr/bin/env bash
# Demo certificates are throwaway example.com certs; the private keys
# were discarded at generation time and are not in this repo.
set -e
cd "$(dirname "$0")/.."
export PYTHONPATH=src

echo "== one certificate =="
python3 -m x509lens demo/leaf.pem

echo
echo "== full chain bundle, signatures verified leaf -> root =="
python3 -m x509lens demo/chain.pem --brief
python3 -m x509lens demo/chain.pem | tail -6

echo
echo "== hostname gate (CI-friendly exit codes) =="
python3 -m x509lens demo/leaf.pem --check-host www.example.com --brief
python3 -m x509lens demo/leaf.pem --check-host nope.example.org --brief || echo "exit=$? (mismatch, as expected)"

echo
echo "== CSR =="
python3 -m x509lens demo/request.csr.pem
