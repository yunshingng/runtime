using Microsoft.AspNetCore.Builder;
using System.Net;
using System.Net.WebSockets;
using System.Diagnostics;
using Microsoft.AspNetCore.Server.IIS;
using System.Text;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseWebSockets();

// Loopback-only guard applies even if IIS is accidentally bound to another address.
app.Use(async (context, next) =>
{
    var remote = context.Connection.RemoteIpAddress;
    if (remote is null || !IPAddress.IsLoopback(remote))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsync("loopback only");
        return;
    }

    await next();
});

app.MapGet("/healthz", () => Results.Json(new
{
    status = "ok",
    hosting = "IIS In-Process required",
    pid = Environment.ProcessId,
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    iisServerAssembly = typeof(IISServerOptions).Assembly.Location,
    iisServerProductVersion = FileVersionInfo.GetVersionInfo(typeof(IISServerOptions).Assembly.Location).ProductVersion,
    iisServerAssemblySha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(typeof(IISServerOptions).Assembly.Location)))
}));

app.MapGet("/direct-write", async (HttpContext context) =>
{
    context.Features.GetRequiredFeature<IHttpResponseBodyFeature>().DisableBuffering();
    context.Response.ContentType = "application/octet-stream";
    context.Response.Headers.CacheControl = "no-cache, no-store";

    // One contiguous PipeWriter buffer and one FlushAsync call exercise the
    // production AsyncIOEngine path while producing a single HTTP_DATA_CHUNK.
    var size = ParseBounded(context.Request.Query["size"].ToString(), 278528, 65536, 1048576);
    var writer = context.Response.BodyWriter;
    var memory = writer.GetMemory(size);
    memory.Span[..size].Fill((byte)'S');
    writer.Advance(size);
    await writer.FlushAsync(context.RequestAborted);
});

app.MapGet("/stream", async (HttpContext context) =>
{
    var bufferedControl = string.Equals(context.Request.Query["buffered"].ToString(), "1", StringComparison.Ordinal);
    if (!bufferedControl)
    {
        context.Features.GetRequiredFeature<IHttpResponseBodyFeature>().DisableBuffering();
        context.Response.ContentType = "text/event-stream";
    }
    else
    {
        context.Response.ContentType = "application/octet-stream";
    }

    context.Response.Headers.CacheControl = "no-cache, no-store";
    context.Response.Headers.Pragma = "no-cache";

    var size = ParseBounded(context.Request.Query["size"].ToString(), 65536, 1024, 1048576);
    var iterations = ParseBounded(context.Request.Query["iterations"].ToString(), 100000, 1, 100000);
    var fill = bufferedControl ? 'B' : 'A';
    var text = bufferedControl ? new string(fill, size) : $"data: {new string(fill, size)}\n\n";
    var payload = Encoding.ASCII.GetBytes(text);

    for (var i = 0; i < iterations && !context.RequestAborted.IsCancellationRequested; i++)
    {
        await context.Response.Body.WriteAsync(payload.AsMemory(), context.RequestAborted);
        await context.Response.Body.FlushAsync(context.RequestAborted);
    }
});

app.MapGet("/stream-segments", async (HttpContext context) =>
{
    var bufferedControl = string.Equals(context.Request.Query["buffered"].ToString(), "1", StringComparison.Ordinal);
    if (!bufferedControl)
    {
        context.Features.GetRequiredFeature<IHttpResponseBodyFeature>().DisableBuffering();
    }
    context.Response.ContentType = "application/octet-stream";
    context.Response.Headers.CacheControl = "no-cache, no-store";

    // StreamPipeWriter/OutputProducer contributes one fewer non-empty sequence segment than this logical count; the Windows observer asserts the actual descriptor count.
    var segmentSize = ParseBounded(context.Request.Query["segmentSize"].ToString(), 65536, 4096, 1048576);
    var segments = ParseBounded(context.Request.Query["segments"].ToString(), 256, 17, 512);
    var batchSegments = ParseBounded(context.Request.Query["batchSegments"].ToString(), segments, 1, segments);
    var writer = context.Response.BodyWriter;
    for (var i = 0; i < segments && !context.RequestAborted.IsCancellationRequested; i++)
    {
        var memory = writer.GetMemory(segmentSize);
        memory.Span[..segmentSize].Fill((byte)'S');
        writer.Advance(segmentSize);

        // Recreate the original batched FlushAsync schedule: the old sequence-21
        // trace issued one async native response write per seven logical segments.
        if ((i + 1) % batchSegments == 0 || i + 1 == segments)
        {
            await writer.FlushAsync(context.RequestAborted);
        }
    }
});


app.MapGet("/websocket-stream", async (HttpContext context) =>
{
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        await context.Response.WriteAsync("WebSocket upgrade required");
        return;
    }

    using var webSocket = await context.WebSockets.AcceptWebSocketAsync();
    var size = ParseBounded(context.Request.Query["size"].ToString(), 8 * 1024 * 1024, 65536, 16 * 1024 * 1024);
    var iterations = ParseBounded(context.Request.Query["iterations"].ToString(), 4, 1, 16);
    var payload = new byte[size];
    payload.AsSpan().Fill((byte)'W');

    for (var i = 0; i < iterations && !context.RequestAborted.IsCancellationRequested; i++)
    {
        await webSocket.SendAsync(payload.AsMemory(), WebSocketMessageType.Binary, true, context.RequestAborted);
    }

    if (webSocket.State == WebSocketState.Open)
    {
        await webSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, "websocket test complete", CancellationToken.None);
    }
});

app.MapGet("/gc-pressure", async (HttpContext context) =>
{
    var seconds = ParseBounded(context.Request.Query["seconds"].ToString(), 20, 1, 60);
    var end = DateTime.UtcNow.AddSeconds(seconds);
    var allocations = 0;
    while (DateTime.UtcNow < end && !context.RequestAborted.IsCancellationRequested)
    {
        // Exercise the likely allocation-size buckets for 241 HTTP_DATA_CHUNK
        // descriptors. The observer records sizeof(HTTP_DATA_CHUNK) from the actual IIS build.
        var pressure16 = new byte[241 * 16];
        var pressure24 = new byte[241 * 24];
        var pressure32 = new byte[241 * 32];
        pressure16[0] = (byte)allocations;
        pressure24[0] = (byte)allocations;
        pressure32[0] = (byte)allocations;
        GC.KeepAlive(pressure16);
        GC.KeepAlive(pressure24);
        GC.KeepAlive(pressure32);
        TouchStack(allocations);
        // Do not force collections: this endpoint creates allocation pressure and
        // lets the runtime's normal GC policy decide when collections occur.
        allocations++;
        await Task.Delay(1, context.RequestAborted);
    }
    await context.Response.WriteAsync($"GC pressure complete; allocations={allocations}\n");
});

app.Run();

static int ParseBounded(string value, int fallback, int min, int max) =>
    int.TryParse(value, out var n) ? Math.Clamp(n, min, max) : fallback;

// Reuse worker-thread stack space while other IIS response writes may be pending.
static void TouchStack(int marker)
{
    Span<byte> scratch = stackalloc byte[32 * 1024];
    scratch.Fill((byte)marker);
    GC.KeepAlive(scratch.Length);
}
