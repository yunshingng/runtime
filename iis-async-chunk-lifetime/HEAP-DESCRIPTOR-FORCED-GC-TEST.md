# Direct heap descriptor lifetime test

This isolated IIS In-Process test exercises 224 HTTP_DATA_CHUNK entries, forces a compacting GC while the native write remains pending, and records the result of replacing pBuffer fields immediately after the production fixed(array) scope ends. The native TTD trace is retained for post-run attribution.
