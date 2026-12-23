import 'package:meta/meta.dart';

import '_json_helpers.dart';

/// Outbound Japanese proxy routing policy for runner media fetches.
enum JpProxyPolicy {
  never('never'),
  fallback403451('fallback_403_451'),
  always('always');

  const JpProxyPolicy(this.wireValue);

  final String wireValue;

  static JpProxyPolicy fromWireValue(String raw) {
    for (final value in JpProxyPolicy.values) {
      if (value.wireValue == raw) {
        return value;
      }
    }
    throw FormatException('Unknown JpProxyPolicy value: "$raw".');
  }
}

/// Request to stage an authenticated artifact payload inside a runner.
@immutable
final class StageArtifactRequest {
  const StageArtifactRequest({
    required this.ecosystem,
    required this.artifactId,
    required this.expectedSha256,
    required this.base64Bytes,
  });

  factory StageArtifactRequest.fromJson(Map<String, Object?> json) {
    return StageArtifactRequest(
      ecosystem: JsonReaders.requireString(json, 'ecosystem'),
      artifactId: JsonReaders.requireString(json, 'artifactId'),
      expectedSha256: JsonReaders.requireString(json, 'expectedSha256'),
      base64Bytes: JsonReaders.requireString(json, 'base64Bytes'),
    );
  }

  final String ecosystem;
  final String artifactId;
  final String expectedSha256;
  final String base64Bytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'ecosystem': ecosystem,
    'artifactId': artifactId,
    'expectedSha256': expectedSha256,
    'base64Bytes': base64Bytes,
  };
}

/// Response confirming a staged artifact inside a runner.
@immutable
final class StageArtifactResponse {
  const StageArtifactResponse({
    required this.stagedId,
    required this.sha256,
    required this.sizeBytes,
  });

  factory StageArtifactResponse.fromJson(Map<String, Object?> json) {
    return StageArtifactResponse(
      stagedId: JsonReaders.requireString(json, 'stagedId'),
      sha256: JsonReaders.requireString(json, 'sha256'),
      sizeBytes: JsonReaders.requireInt(json, 'sizeBytes'),
    );
  }

  final String stagedId;
  final String sha256;
  final int sizeBytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'stagedId': stagedId,
    'sha256': sha256,
    'sizeBytes': sizeBytes,
  };
}

/// Request instructing a runner to fetch remote media bytes under strict policy.
@immutable
final class RunnerFetchMediaRequest {
  const RunnerFetchMediaRequest({
    required this.url,
    this.headers = const <String, String>{},
    this.allowedHosts = const <String>[],
    required this.maxBytes,
    this.jpProxyPolicy = JpProxyPolicy.never,
    this.requireRasterImage = false,
  });

  factory RunnerFetchMediaRequest.fromJson(Map<String, Object?> json) {
    return RunnerFetchMediaRequest(
      url: JsonReaders.requireString(json, 'url'),
      headers: JsonReaders.stringMap(json['headers']),
      allowedHosts: JsonReaders.stringList(json['allowedHosts']),
      maxBytes: JsonReaders.requireInt(json, 'maxBytes'),
      jpProxyPolicy: JpProxyPolicy.fromWireValue(
        JsonReaders.optionalString(json, 'jpProxyPolicy') ??
            JpProxyPolicy.never.wireValue,
      ),
      requireRasterImage:
          JsonReaders.optionalBool(json, 'requireRasterImage') ?? false,
    );
  }

  final String url;
  final Map<String, String> headers;
  final List<String> allowedHosts;
  final int maxBytes;
  final JpProxyPolicy jpProxyPolicy;
  final bool requireRasterImage;

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    'headers': headers,
    'allowedHosts': allowedHosts,
    'maxBytes': maxBytes,
    'jpProxyPolicy': jpProxyPolicy.wireValue,
    'requireRasterImage': requireRasterImage,
  };
}

/// Response returned by a runner media fetch call.
@immutable
final class RunnerFetchMediaResponse {
  const RunnerFetchMediaResponse({
    required this.contentType,
    required this.sizeBytes,
    required this.base64Bytes,
  });

  factory RunnerFetchMediaResponse.fromJson(Map<String, Object?> json) {
    return RunnerFetchMediaResponse(
      contentType: JsonReaders.requireString(json, 'contentType'),
      sizeBytes: JsonReaders.requireInt(json, 'sizeBytes'),
      base64Bytes: JsonReaders.requireString(json, 'base64Bytes'),
    );
  }

  final String contentType;
  final int sizeBytes;
  final String base64Bytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'contentType': contentType,
    'sizeBytes': sizeBytes,
    'base64Bytes': base64Bytes,
  };
}

/// Single archive volume entry in an [ArchiveDownloadPlan].
@immutable
final class DownloadVolume {
  const DownloadVolume({
    required this.url,
    required this.filename,
    this.headers = const <String, String>{},
    this.sizeBytes,
  });

  factory DownloadVolume.fromJson(Map<String, Object?> json) {
    return DownloadVolume(
      url: JsonReaders.requireString(json, 'url'),
      filename: JsonReaders.requireString(json, 'filename'),
      headers: JsonReaders.stringMap(json['headers']),
      sizeBytes: JsonReaders.optionalInt(json, 'sizeBytes'),
    );
  }

  final String url;
  final String filename;
  final Map<String, String> headers;
  final int? sizeBytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    'filename': filename,
    'headers': headers,
    if (sizeBytes != null) 'sizeBytes': sizeBytes,
  };
}

/// Single file entry in a [FileTreeDownloadPlan].
@immutable
final class DownloadTreeFile {
  const DownloadTreeFile({
    required this.relativePath,
    required this.url,
    this.headers = const <String, String>{},
    this.sizeBytes,
  });

  factory DownloadTreeFile.fromJson(Map<String, Object?> json) {
    return DownloadTreeFile(
      relativePath: JsonReaders.requireString(json, 'relativePath'),
      url: JsonReaders.requireString(json, 'url'),
      headers: JsonReaders.stringMap(json['headers']),
      sizeBytes: JsonReaders.optionalInt(json, 'sizeBytes'),
    );
  }

  final String relativePath;
  final String url;
  final Map<String, String> headers;
  final int? sizeBytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'relativePath': relativePath,
    'url': url,
    'headers': headers,
    if (sizeBytes != null) 'sizeBytes': sizeBytes,
  };
}

/// Sealed download plan emitted by Runner RPC v1.
@immutable
sealed class DownloadPlan {
  const DownloadPlan();

  factory DownloadPlan.fromJson(Map<String, Object?> json) {
    final kind = JsonReaders.requireString(json, 'kind');
    return switch (kind) {
      'archive' => ArchiveDownloadPlan.fromJson(json),
      'file_tree' => FileTreeDownloadPlan.fromJson(json),
      _ => throw FormatException('Unknown DownloadPlan kind: "$kind".'),
    };
  }

  String get kind;

  Map<String, Object?> toJson();
}

/// Download plan consisting of one or more archive volumes.
@immutable
final class ArchiveDownloadPlan extends DownloadPlan {
  const ArchiveDownloadPlan({required this.volumes});

  factory ArchiveDownloadPlan.fromJson(Map<String, Object?> json) {
    final rawVolumes = json['volumes'];
    if (rawVolumes is! List) {
      throw const FormatException('Expected list for "volumes".');
    }
    return ArchiveDownloadPlan(
      volumes: rawVolumes
          .map(
            (item) =>
                DownloadVolume.fromJson(JsonReaders.requireObjectMap(item)),
          )
          .toList(growable: false),
    );
  }

  final List<DownloadVolume> volumes;

  @override
  String get kind => 'archive';

  @override
  Map<String, Object?> toJson() => <String, Object?>{
    'kind': kind,
    'volumes': volumes.map((volume) => volume.toJson()).toList(growable: false),
  };
}

/// Download plan consisting of an explicit relative file tree.
@immutable
final class FileTreeDownloadPlan extends DownloadPlan {
  const FileTreeDownloadPlan({required this.files});

  factory FileTreeDownloadPlan.fromJson(Map<String, Object?> json) {
    final rawFiles = json['files'];
    if (rawFiles is! List) {
      throw const FormatException('Expected list for "files".');
    }
    return FileTreeDownloadPlan(
      files: rawFiles
          .map(
            (item) =>
                DownloadTreeFile.fromJson(JsonReaders.requireObjectMap(item)),
          )
          .toList(growable: false),
    );
  }

  final List<DownloadTreeFile> files;

  @override
  String get kind => 'file_tree';

  @override
  Map<String, Object?> toJson() => <String, Object?>{
    'kind': kind,
    'files': files.map((file) => file.toJson()).toList(growable: false),
  };
}
