# ftping

A small learning project: a Python client/server that implements FTP-like actions over TCP using a simple custom protocol and length-prefixed framing.

## What’s in this repo
- `ftping_srv.py` — server
- `ftping_cli.py` — client
- `tcp_by_size.py` — helper for sending/receiving length-prefixed messages

## Why “by size” framing?
TCP is a stream (not message-based). `tcp_by_size.py` sends a header with the payload length so the receiver knows exactly how many bytes to read per message.

## Requirements
- Python 3.x

## Run
1. Start the server:
   ```bash
   python ftping_srv.py
