# .NET 11.0.1 isolated proof run, corrected workload

This trigger uses the 19-segment / 458752-byte workload that was already shown to produce the 112-descriptor stack allocation shape. The direct TTD mode runs a single target response and deliberately does not start the separate GC-pressure HTTP request.
