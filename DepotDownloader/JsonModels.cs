// This file is subject to the terms and conditions defined
// in file 'LICENSE', which is part of this source code package.

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DepotDownloader
{
    // Everything this project reads or writes as JSON goes through one of these compile-time
    // contexts. Release builds are published with NativeAOT, where reflection-based
    // JsonSerializer calls (including any that take an anonymous type) throw at runtime.
    // Property declaration order is the order written to disk.
    [JsonSourceGenerationOptions(WriteIndented = true)]
    [JsonSerializable(typeof(DebugManifestJson))]
    [JsonSerializable(typeof(List<ManifestListEntry>))]
    [JsonSerializable(typeof(List<WorkshopManifestGroup>))]
    [JsonSerializable(typeof(List<ContentDownloader.UgcVersionRecord>))]
    [JsonSerializable(typeof(UgcDownloadRecord))]
    [JsonSerializable(typeof(Dictionary<string, List<JsonElement>>))]
    internal sealed partial class JsonModelContext : JsonSerializerContext
    {
    }

    [JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
    [JsonSerializable(typeof(ManifestDiffJson))]
    internal sealed partial class CamelCaseJsonModelContext : JsonSerializerContext
    {
    }

    /// <summary>Debug/extracted manifest format, written by raw downloads and "manifest extract".</summary>
    internal sealed class DebugManifestJson
    {
        public uint depot_id { get; set; }
        public ulong gid { get; set; }
        public DateTime creation_time { get; set; }
        public bool filenames_encrypted { get; set; }
        public int version { get; set; }
        public ulong total_uncompressed_size { get; set; }
        public ulong total_compressed_size { get; set; }
        public List<FileMapping> mappings { get; set; }

        public sealed class FileMapping
        {
            public string encryptedName { get; set; }
            public string decryptedName { get; set; }
            public ulong size { get; set; }
            public int flags { get; set; }
            public string sha_content { get; set; }
            public string sha_filename { get; set; }
            public List<ChunkInfo> chunks { get; set; }
        }

        public sealed class ChunkInfo
        {
            public string sha { get; set; }
            public uint crc { get; set; }
            public ulong offset { get; set; }
            public uint cb_original { get; set; }
            public uint cb_compressed { get; set; }
        }
    }

    /// <summary>"manifest diff -output" format.</summary>
    internal sealed class ManifestDiffJson
    {
        public uint DepotId { get; set; }
        public ManifestInfo OldManifest { get; set; }
        public ManifestInfo NewManifest { get; set; }
        public SummaryInfo Summary { get; set; }
        public List<FileInfo> AddedFiles { get; set; }
        public List<FileInfo> RemovedFiles { get; set; }
        public List<ModifiedFileInfo> ModifiedFiles { get; set; }

        public sealed class ManifestInfo
        {
            public ulong ManifestId { get; set; }
            public DateTime CreationTime { get; set; }
            public int TotalFiles { get; set; }
            public ulong TotalUncompressedSize { get; set; }
            public ulong TotalCompressedSize { get; set; }
        }

        public sealed class SummaryInfo
        {
            public int AddedCount { get; set; }
            public int RemovedCount { get; set; }
            public int ModifiedCount { get; set; }
            public int UnchangedCount { get; set; }
            public long TotalSizeChange { get; set; }
        }

        public sealed class FileInfo
        {
            public string FileName { get; set; }
            public ulong Size { get; set; }
            public string Hash { get; set; }
        }

        public sealed class ModifiedFileInfo
        {
            public string FileName { get; set; }
            public ulong OldSize { get; set; }
            public ulong NewSize { get; set; }
            public long SizeDelta { get; set; }
            public string OldHash { get; set; }
            public string NewHash { get; set; }
        }
    }

    /// <summary>One manifest in "manifest list -json" output.</summary>
    internal sealed class ManifestListEntry
    {
        public string FileName { get; set; }
        public uint DepotId { get; set; }
        public ulong ManifestId { get; set; }
        public DateTime CreationTime { get; set; }
        public int FileCount { get; set; }
        public ulong TotalUncompressedSize { get; set; }
        public ulong? WorkshopId { get; set; }
        public string WorkshopName { get; set; }
    }

    /// <summary>One workshop item in "manifest list -workshop -json" output.</summary>
    internal sealed class WorkshopManifestGroup
    {
        public ulong WorkshopId { get; set; }
        public string Name { get; set; }
        public List<ManifestListEntry> Entries { get; set; }
    }

    /// <summary>One entry in ugc/download_records.json.</summary>
    internal sealed class UgcDownloadRecord
    {
        public ulong workshop_id { get; set; }
        public string title { get; set; }
        public string filename { get; set; }
        public uint time_updated { get; set; }
        public string file_url { get; set; }
        public string file_path { get; set; }
        public string status { get; set; }
        public string file_size { get; set; }
        public string timestamp { get; set; }
    }
}
