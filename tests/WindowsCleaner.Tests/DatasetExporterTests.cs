using System.Text.Json;
using WindowsCleaner.Core.Ml;
using WindowsCleaner.Core.Scanning;
using Xunit;

namespace WindowsCleaner.Tests;

public class DatasetExporterTests
{
    [Fact]
    public void AnonymizePath_ReplacesUserProfileUsernamePersonalNamesAndNonSystemDrive()
    {
        string userProfile = @"C:\Users\SamplePerson";
        string personalDownload = @"C:\Users\SamplePerson\Downloads\SamplePersonTax2026";
        string customDriveProject = @"E:\ClientWork\SamplePersonRepo\node_modules";
        string appCache = @"C:\Users\SamplePerson\AppData\Local\PrivateAppName\ShaderCache";

        string anonDownload = DatasetExporter.AnonymizePath(
            personalDownload,
            userProfilePath: userProfile,
            userName: "SamplePerson",
            systemDriveRoot: @"C:\");
        string anonProject = DatasetExporter.AnonymizePath(
            customDriveProject,
            userProfilePath: userProfile,
            userName: "SamplePerson",
            systemDriveRoot: @"C:\");
        string anonCache = DatasetExporter.AnonymizePath(
            appCache,
            userProfilePath: userProfile,
            userName: "SamplePerson",
            systemDriveRoot: @"C:\");

        Assert.DoesNotContain("SamplePerson", anonDownload, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Tax2026", anonDownload, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(@"C:\Users\<USER>\Downloads\<FOLDER>", anonDownload);

        Assert.DoesNotContain("SamplePerson", anonProject, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ClientWork", anonProject, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(@"<DRIVE>:\", anonProject, StringComparison.Ordinal);
        Assert.EndsWith(@"\node_modules", anonProject, StringComparison.Ordinal);

        Assert.DoesNotContain("PrivateAppName", anonCache, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(@"C:\Users\<USER>\AppData\Local\<FOLDER>\ShaderCache", anonCache);
    }

    [Fact]
    public void ExportJson_StripsCurrentEnvironmentUsername_AndKeepsOnlyGenericSignals()
    {
        string currentUser = Environment.UserName;
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var referenceUtc = new DateTime(2026, 12, 6, 0, 0, 0, DateTimeKind.Utc);

        var candidates = new[]
        {
            new FolderCandidate(
                Path.Combine(userProfile, "AppData", "Local", "AcmeRenderer", "ShaderCache"),
                TotalBytes: 42_000_000,
                FileCount: 120,
                LatestWriteUtc: referenceUtc.AddDays(-10),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".bin"] = 80, [".cache"] = 40 }),
            new FolderCandidate(
                Path.Combine(userProfile, "Downloads", $"{currentUser}PrivateDocs"),
                TotalBytes: 15_000_000,
                FileCount: 5,
                LatestWriteUtc: referenceUtc.AddDays(-45),
                HasExecutable: false,
                HasCredentialOrConfig: false,
                HasProjectMarker: false,
                ExtensionCounts: new Dictionary<string, int> { [".pdf"] = 5 })
        };

        string json = DatasetExporter.ExportJson(candidates, referenceUtc: referenceUtc);

        if (!string.IsNullOrWhiteSpace(currentUser) && currentUser.Length >= 2)
        {
            Assert.DoesNotContain(currentUser, json, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain("AcmeRenderer", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PrivateDocs", json, StringComparison.OrdinalIgnoreCase);

        using var doc = JsonDocument.Parse(json);
        var samples = doc.RootElement.GetProperty("samples");
        Assert.Equal(2, samples.GetArrayLength());

        var first = samples[0];
        Assert.Equal("appdata_local", first.GetProperty("root_bucket").GetString());
        Assert.Equal(6, first.GetProperty("depth").GetInt32());
        Assert.Equal(10.0, first.GetProperty("days_since_modified").GetDouble(), precision: 2);
        var tokens = first.GetProperty("generic_tokens").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("shadercache", tokens);
        Assert.Contains("cache", tokens);
        Assert.DoesNotContain("acmerenderer", tokens);
    }
}
