// FbTrace.Tests: Microsoft's TraceProcessing library writes usage telemetry through a .NET
// EventSource; FbTrace's runtime configuration turns every EventSource off (FbTrace.csproj), so
// none is written. These keep it so.

using System.Text.Json;
using Xunit;

namespace FbTrace.Tests;

public class TelemetryTests
{
    const string Switch = "System.Diagnostics.Tracing.EventSource.IsSupported";

    /// <summary>FbTrace's own build output: beside this test's, in the same configuration.</summary>
    static string RuntimeConfig()
    {
        var tests = new DirectoryInfo(AppContext.BaseDirectory);  // ...\FbTrace.Tests\bin\<config>\net10.0
        var configuration = tests.Parent!.Name;
        var analyze = tests.Parent!.Parent!.Parent!.Parent!;
        return Path.Combine(analyze.FullName, "FbTrace", "bin", configuration, tests.Name, "FbTrace.runtimeconfig.json");
    }

    [Fact]
    public void EverySourceIsOffWhereFbTraceRuns()
    {
        var path = RuntimeConfig();
        Assert.True(File.Exists(path), $"FbTrace built first: {path}");
        using var config = JsonDocument.Parse(File.ReadAllText(path));
        var properties = config.RootElement.GetProperty("runtimeOptions").GetProperty("configProperties");
        Assert.True(properties.TryGetProperty(Switch, out var value), $"{Switch} is not set");
        Assert.Equal(JsonValueKind.False, value.ValueKind);
    }
}
