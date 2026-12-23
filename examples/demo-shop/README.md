# demo-shop

A small sample for trying out ShorSight. It mixes modern, outdated and post-quantum cryptography on
purpose (AES-ECB, MD5, SHA-1, 3DES and TLS 1.1 next to AES-GCM and ML-KEM). **Do not copy code from here.**

```bash
shorsight scan demo-shop -o cbom.json      # run in the folder above
shorsight compliance cbom.json
```
