#!/usr/bin/env python3
from pathlib import Path
import re
import sys

if len(sys.argv) != 2:
    print("usage: python source-audit.py <aspnetcore-source-root>")
    raise SystemExit(2)
r = Path(sys.argv[1])
files = {
    "base": r / "src/Servers/IIS/IIS/src/Core/IO/AsyncWriteOperationBase.cs",
    "engine": r / "src/Servers/IIS/IIS/src/Core/IO/AsyncIOEngine.cs",
    "op": r / "src/Servers/IIS/IIS/src/Core/IO/AsyncIOOperation.cs",
    "native": r / "src/Servers/IIS/AspNetCoreModuleV2/InProcessRequestHandler/managedexports.cpp",
    "feature": r / "src/Servers/IIS/IIS/src/Core/IISHttpContext.FeatureCollection.cs",
    "sse": r / "src/SignalR/common/Http.Connections/src/Internal/Transports/ServerSentEventsServerTransport.cs",
    "websocket_engine": r / "src/Servers/IIS/IIS/src/Core/IO/WebSocketsAsyncIOEngine.cs",
    "websocket_write": r / "src/Servers/IIS/IIS/src/Core/IO/WebSocketsAsyncIOEngine.Write.cs",
}
missing = [str(p) for p in files.values() if not p.is_file()]
if missing:
    print("MISSING:\n" + "\n".join(missing))
    raise SystemExit(2)
t = {k: p.read_text(encoding="utf-8", errors="replace") for k, p in files.items()}
fixed_block = re.search(r"fixed \(HTTP_DATA_CHUNK\* pDataChunks = chunks\)\s*\{[^{}]*\}", t["base"], re.S)
pending_return = t["base"].find("return !completionExpected;")
checks = [
    ("stackalloc descriptor path", "stackalloc HTTP_DATA_CHUNK[chunkCount]" in t["base"]),
    ("heap descriptor path", "new HTTP_DATA_CHUNK[chunkCount]" in t["base"]),
    ("local fixed scope", "fixed (HTTP_DATA_CHUNK* pDataChunks = chunks)" in t["base"]),
    ("pending return", "return !completionExpected;" in t["base"]),
    ("payload handles pinned separately", "MemoryHandle[]? _handles" in t["base"] and "readOnlyMemory.Pin()" in t["base"]),
    ("no descriptor field retained by operation", re.search(r"^\s*(?:private|protected|internal|public)\s+(?:(?:static|readonly|unsafe)\s+)*HTTP_DATA_CHUNK(?:\s*(?:\*|\[\]))?\s+\w+\s*;", t["base"], re.M) is None),
    ("fixed descriptor scope ends before pending return", fixed_block is not None and fixed_block.end() < pending_return),
    ("async native flag true", "BOOL fAsync = TRUE;" in t["native"]),
    ("WriteEntityChunks receives pDataChunks", "pHttpResponse->WriteEntityChunks(" in t["native"] and "pDataChunks," in t["native"]),
    ("DisableBuffering reaches native response", "NativeMethods.HttpDisableBuffering(_requestNativeHandle);" in t["feature"] and "QueryHttpContext()->GetResponse()->DisableBuffering();" in t["native"]),
    ("pending operation retained", "_runningOperation = ioOperation;" in t["engine"]),
    ("completion frees operation", "FreeOperationResources(hr, bytes);" in t["op"]),
    ("SSE disables buffering", "bufferingFeature.DisableBuffering();" in t["sse"]),
    ("WebSocket engine uses common async write base", "WebSocketWriteOperation : AsyncWriteOperationBase" in t["websocket_write"]),
    ("WebSocket write uses callback-based native method", "HttpWebsocketsWriteBytes(requestHandler, dataChunks, chunkCount" in t["websocket_write"]),
    ("WebSocket initialization disables response buffering", "NativeMethods.HttpEnableWebsockets(_handler);" in t["websocket_engine"] and "((IHttpResponse2*)pInProcessHandler->QueryHttpContext()->GetResponse())->DisableBuffering();" in t["native"]),
]
for name, ok in checks:
    print(("PASS" if ok else "FAIL") + " | " + name)
print(f"RESULT={sum(ok for _, ok in checks)}/{len(checks)}")
raise SystemExit(0 if all(ok for _, ok in checks) else 1)
