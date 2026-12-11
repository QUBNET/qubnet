# Running Qubnet on Replit

This project is a Python command-line toolkit. The Replit console workflow runs
an offline Solana account scan using the sample data:

```bash
python -m qubnet scan samples/accounts.json
```

Other commands from the workspace root:

```bash
python -m qubnet scan samples/btc.json --chain btc
python -m qubnet scan samples/eth.json --chain eth
python -m qubnet estimate
python -m qubnet estimate --fleet
python -m qubnet shor
python -m qubnet hybrid-demo
python -m pytest tests/ -q
```

The IBM Quantum option (`python -m qubnet shor --ibm`) requires a separately
configured IBM Quantum account and is not needed for the local simulator or
offline sample scans.
