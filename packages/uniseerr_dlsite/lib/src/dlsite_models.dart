import 'package:meta/meta.dart';

/// Media categories mapped from official DLsite `work_type` codes.
enum DLsiteMediaCategory { doujinshi, asmr, hova, other }

const Set<String> _asmrWorkTypes = <String>{'SOU', 'MUS'};
const Set<String> _doujinshiWorkTypes = <String>{
  'MNG',
  'CG',
  'ICG',
  'DOH',
  'SCM',
  'WBT',
  'VCM',
  'PBC',
};
const Set<String> _hovaWorkTypes = <String>{'MOV', 'ANI'};

/// Classifies a DLsite `work_type` code into a [DLsiteMediaCategory].
///
/// Unknown, empty, or game/software work types default to
/// [DLsiteMediaCategory.other] so PC games are never misclassified as audio or
/// video works.
DLsiteMediaCategory classifyWorkType(String? workType) {
  if (workType == null) {
    return DLsiteMediaCategory.other;
  }
  final normalized = workType.trim().toUpperCase();
  if (_asmrWorkTypes.contains(normalized)) {
    return DLsiteMediaCategory.asmr;
  }
  if (_doujinshiWorkTypes.contains(normalized)) {
    return DLsiteMediaCategory.doujinshi;
  }
  if (_hovaWorkTypes.contains(normalized)) {
    return DLsiteMediaCategory.hova;
  }
  return DLsiteMediaCategory.other;
}

/// Maps a normalized DLsite work code prefix (`RJ`, `BJ`, `VJ`) to its
/// storefront path segment.
String dlsiteSiteForWorkCode(String workCode) {
  final upperCode = workCode.trim().toUpperCase();
  if (upperCode.startsWith('BJ')) {
    return 'books';
  }
  if (upperCode.startsWith('VJ')) {
    return 'pro';
  }
  return 'maniax';
}

/// Minimum milliseconds since Unix epoch accepted by Dart's [DateTime].
const int minDateTimeMilliseconds = -8640000000000000;

/// Maximum milliseconds since Unix epoch accepted by Dart's [DateTime].
const int maxDateTimeMilliseconds = 8640000000000000;

const double _minDateTimeSeconds = minDateTimeMilliseconds / 1000;
const double _maxDateTimeSeconds = maxDateTimeMilliseconds / 1000;

/// Converts Unix epoch [milliseconds] to a UTC [DateTime], returning `null`
/// when non-finite or outside Dart's supported [DateTime] range.
DateTime? tryDateTimeFromEpochMilliseconds(num milliseconds) {
  if (!milliseconds.isFinite ||
      milliseconds < minDateTimeMilliseconds ||
      milliseconds > maxDateTimeMilliseconds) {
    return null;
  }
  return DateTime.fromMillisecondsSinceEpoch(milliseconds.round(), isUtc: true);
}

/// Converts Unix epoch [seconds] to a UTC [DateTime], returning `null` when
/// non-finite or outside Dart's supported [DateTime] range.
DateTime? tryDateTimeFromEpochSeconds(num seconds) {
  if (!seconds.isFinite ||
      seconds < _minDateTimeSeconds ||
      seconds > _maxDateTimeSeconds) {
    return null;
  }
  return tryDateTimeFromEpochMilliseconds(seconds * 1000);
}

/// Immutable DLsite cookie entry whose [toString] never exposes [value].
@immutable
final class DLsiteCookie {
  const DLsiteCookie({
    required this.name,
    required this.value,
    required this.domain,
    this.path = '/',
    this.expiresAt,
    this.secure = true,
    this.httpOnly = false,
  });

  factory DLsiteCookie.fromJson(Map<String, Object?> json) {
    final name = json['name'];
    final value = json['value'];
    final domain = json['domain'];
    if (name is! String || value is! String || domain is! String) {
      throw const FormatException(
        'DLsite cookie JSON requires string name, value, and domain fields.',
      );
    }
    final rawPath = json['path'];
    final rawExpiresAt = json['expiresAt'];
    DateTime? expiresAt;
    if (rawExpiresAt is String && rawExpiresAt.trim().isNotEmpty) {
      expiresAt = DateTime.parse(rawExpiresAt.trim()).toUtc();
    } else if (rawExpiresAt is num) {
      if (rawExpiresAt == 0) {
        expiresAt = null;
      } else {
        if (rawExpiresAt < 0) {
          throw const FormatException(
            'DLsite cookie expiresAt must be non-negative.',
          );
        }
        expiresAt = tryDateTimeFromEpochSeconds(rawExpiresAt);
        if (expiresAt == null) {
          throw const FormatException(
            'DLsite cookie expiresAt is outside the supported DateTime range.',
          );
        }
      }
    }
    final rawSecure = json['secure'];
    final rawHttpOnly = json['httpOnly'];
    return DLsiteCookie(
      name: name,
      value: value,
      domain: domain,
      path: rawPath is String && rawPath.isNotEmpty ? rawPath : '/',
      expiresAt: expiresAt,
      secure: rawSecure is bool ? rawSecure : true,
      httpOnly: rawHttpOnly is bool ? rawHttpOnly : false,
    );
  }

  final String name;
  final String value;
  final String domain;
  final String path;
  final DateTime? expiresAt;
  final bool secure;
  final bool httpOnly;

  /// Returns `true` if [expiresAt] is set and at or before [now].
  bool isExpired([DateTime? now]) {
    final expiration = expiresAt;
    if (expiration == null) {
      return false;
    }
    final reference = (now ?? DateTime.now()).toUtc();
    return !expiration.toUtc().isAfter(reference);
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'name': name,
    'value': value,
    'domain': domain,
    'path': path,
    'expiresAt': expiresAt?.toUtc().toIso8601String(),
    'secure': secure,
    'httpOnly': httpOnly,
  };

  @override
  String toString() =>
      'DLsiteCookie(name: $name, domain: $domain, path: $path, '
      'secure: $secure, httpOnly: $httpOnly, value: [REDACTED])';
}

/// Immutable normalized metadata for a DLsite catalog work.
@immutable
final class DLsiteWorkMetadata {
  DLsiteWorkMetadata({
    required this.workCode,
    required this.title,
    this.circle,
    List<String> voiceActors = const <String>[],
    List<String> illustrators = const <String>[],
    List<String> tags = const <String>[],
    this.workType,
    required this.category,
    this.coverUrl,
    this.releaseDate,
    this.ageCategory,
    required this.isAdult,
    this.description,
    required this.productUrl,
  }) : voiceActors = List<String>.unmodifiable(voiceActors),
       illustrators = List<String>.unmodifiable(illustrators),
       tags = List<String>.unmodifiable(tags);

  factory DLsiteWorkMetadata.fromJson(Map<String, Object?> json) {
    final workCode = _requireString(json, 'workCode');
    final title = _requireString(json, 'title');
    final categoryName = _requireString(json, 'category');
    final productUrl = _requireString(json, 'productUrl');
    final isAdult = json['isAdult'];
    if (isAdult is! bool) {
      throw const FormatException(
        'DLsiteWorkMetadata requires boolean isAdult.',
      );
    }
    return DLsiteWorkMetadata(
      workCode: workCode,
      title: title,
      circle: _optionalString(json['circle']),
      voiceActors: _stringList(json['voiceActors']),
      illustrators: _stringList(json['illustrators']),
      tags: _stringList(json['tags']),
      workType: _optionalString(json['workType']),
      category: _parseCategory(categoryName),
      coverUrl: _optionalString(json['coverUrl']),
      releaseDate: _optionalString(json['releaseDate']),
      ageCategory: _optionalString(json['ageCategory']),
      isAdult: isAdult,
      description: _optionalString(json['description']),
      productUrl: productUrl,
    );
  }

  final String workCode;
  final String title;
  final String? circle;
  final List<String> voiceActors;
  final List<String> illustrators;
  final List<String> tags;
  final String? workType;
  final DLsiteMediaCategory category;
  final String? coverUrl;
  final String? releaseDate;
  final String? ageCategory;
  final bool isAdult;
  final String? description;
  final String productUrl;

  Map<String, Object?> toJson() => <String, Object?>{
    'workCode': workCode,
    'title': title,
    'circle': circle,
    'voiceActors': voiceActors,
    'illustrators': illustrators,
    'tags': tags,
    'workType': workType,
    'category': category.name,
    'coverUrl': coverUrl,
    'releaseDate': releaseDate,
    'ageCategory': ageCategory,
    'isAdult': isAdult,
    'description': description,
    'productUrl': productUrl,
  };
}

/// Immutable purchased work entry returned from the DLsite Play v3 library.
@immutable
final class DLsitePurchasedWork {
  const DLsitePurchasedWork({
    required this.workCode,
    required this.title,
    this.circle,
    required this.category,
    this.workType,
    this.coverUrl,
    this.purchaseDate,
    required this.isPlayCompatible,
    required this.productUrl,
  });

  factory DLsitePurchasedWork.fromJson(Map<String, Object?> json) {
    final isPlayCompatible = json['isPlayCompatible'];
    if (isPlayCompatible is! bool) {
      throw const FormatException(
        'DLsitePurchasedWork requires boolean isPlayCompatible.',
      );
    }
    return DLsitePurchasedWork(
      workCode: _requireString(json, 'workCode'),
      title: _requireString(json, 'title'),
      circle: _optionalString(json['circle']),
      category: _parseCategory(_requireString(json, 'category')),
      workType: _optionalString(json['workType']),
      coverUrl: _optionalString(json['coverUrl']),
      purchaseDate: _optionalString(json['purchaseDate']),
      isPlayCompatible: isPlayCompatible,
      productUrl: _requireString(json, 'productUrl'),
    );
  }

  final String workCode;
  final String title;
  final String? circle;
  final DLsiteMediaCategory category;
  final String? workType;
  final String? coverUrl;
  final String? purchaseDate;
  final bool isPlayCompatible;
  final String productUrl;

  /// Returns a copy enriched with catalog [metadata].
  DLsitePurchasedWork hydratedWith(DLsiteWorkMetadata metadata) =>
      DLsitePurchasedWork(
        workCode: workCode,
        title: metadata.title,
        circle: metadata.circle ?? circle,
        category: metadata.category,
        workType: metadata.workType ?? workType,
        coverUrl: metadata.coverUrl ?? coverUrl,
        purchaseDate: purchaseDate,
        isPlayCompatible: isPlayCompatible,
        productUrl: metadata.productUrl,
      );

  Map<String, Object?> toJson() => <String, Object?>{
    'workCode': workCode,
    'title': title,
    'circle': circle,
    'category': category.name,
    'workType': workType,
    'coverUrl': coverUrl,
    'purchaseDate': purchaseDate,
    'isPlayCompatible': isPlayCompatible,
    'productUrl': productUrl,
  };
}

/// Immutable descriptor for one volume of a master archive download.
@immutable
final class DLsiteArchiveVolume {
  const DLsiteArchiveVolume({
    required this.partNumber,
    required this.url,
    required this.filename,
  });

  factory DLsiteArchiveVolume.fromJson(Map<String, Object?> json) {
    final partNumber = json['partNumber'];
    if (partNumber is! int || partNumber < 1) {
      throw const FormatException(
        'DLsiteArchiveVolume requires positive integer partNumber.',
      );
    }
    return DLsiteArchiveVolume(
      partNumber: partNumber,
      url: Uri.parse(_requireString(json, 'url')),
      filename: _requireString(json, 'filename'),
    );
  }

  final int partNumber;
  final Uri url;
  final String filename;

  Map<String, Object?> toJson() => <String, Object?>{
    'partNumber': partNumber,
    'url': url.toString(),
    'filename': filename,
  };
}

/// Immutable descriptor for one standard file in a DLsite Play `ziptree.json`.
@immutable
final class DLsiteZipTreeFile {
  const DLsiteZipTreeFile({
    required this.relativePath,
    required this.downloadUrl,
    this.sizeBytes,
  });

  factory DLsiteZipTreeFile.fromJson(Map<String, Object?> json) {
    final rawSize = json['sizeBytes'];
    int? sizeBytes;
    if (rawSize != null) {
      if (rawSize is! int || rawSize < 0) {
        throw const FormatException(
          'DLsiteZipTreeFile sizeBytes must be a non-negative integer.',
        );
      }
      sizeBytes = rawSize;
    }
    return DLsiteZipTreeFile(
      relativePath: _requireString(json, 'relativePath'),
      downloadUrl: Uri.parse(_requireString(json, 'downloadUrl')),
      sizeBytes: sizeBytes,
    );
  }

  final String relativePath;
  final Uri downloadUrl;
  final int? sizeBytes;

  Map<String, Object?> toJson() => <String, Object?>{
    'relativePath': relativePath,
    'downloadUrl': downloadUrl.toString(),
    'sizeBytes': sizeBytes,
  };
}

/// Sealed download plan resolved for a purchased DLsite work.
@immutable
sealed class DLsiteDownloadPlan {
  const DLsiteDownloadPlan();

  factory DLsiteDownloadPlan.fromJson(Map<String, Object?> json) {
    final type = _requireString(json, 'type');
    return switch (type) {
      'archive' => DLsiteArchiveDownloadPlan.fromJson(json),
      'ziptree' => DLsiteZipTreeDownloadPlan.fromJson(json),
      _ => throw FormatException('Unknown DLsiteDownloadPlan type: $type'),
    };
  }

  Map<String, Object?> toJson();
}

/// Download plan targeting one or more standard DLsite master archives.
@immutable
final class DLsiteArchiveDownloadPlan extends DLsiteDownloadPlan {
  DLsiteArchiveDownloadPlan(List<DLsiteArchiveVolume> volumes)
    : volumes = List<DLsiteArchiveVolume>.unmodifiable(volumes);

  factory DLsiteArchiveDownloadPlan.fromJson(Map<String, Object?> json) {
    final rawVolumes = json['volumes'];
    if (rawVolumes is! List) {
      throw const FormatException(
        'DLsiteArchiveDownloadPlan requires a volumes list.',
      );
    }
    final volumes = <DLsiteArchiveVolume>[
      for (final entry in rawVolumes)
        if (entry is Map<String, Object?>)
          DLsiteArchiveVolume.fromJson(entry)
        else
          throw const FormatException(
            'Each archive volume must be a JSON object.',
          ),
    ];
    return DLsiteArchiveDownloadPlan(volumes);
  }

  final List<DLsiteArchiveVolume> volumes;

  @override
  Map<String, Object?> toJson() => <String, Object?>{
    'type': 'archive',
    'volumes': volumes.map((volume) => volume.toJson()).toList(),
  };
}

/// Download plan targeting unencrypted standard files listed in `ziptree.json`.
@immutable
final class DLsiteZipTreeDownloadPlan extends DLsiteDownloadPlan {
  DLsiteZipTreeDownloadPlan(
    List<DLsiteZipTreeFile> files, {
    List<DLsiteCookie> signedCookies = const <DLsiteCookie>[],
  }) : files = List<DLsiteZipTreeFile>.unmodifiable(files),
       signedCookies = List<DLsiteCookie>.unmodifiable(signedCookies);

  factory DLsiteZipTreeDownloadPlan.fromJson(Map<String, Object?> json) {
    final rawFiles = json['files'];
    if (rawFiles is! List) {
      throw const FormatException(
        'DLsiteZipTreeDownloadPlan requires a files list.',
      );
    }
    final files = <DLsiteZipTreeFile>[
      for (final entry in rawFiles)
        if (entry is Map<String, Object?>)
          DLsiteZipTreeFile.fromJson(entry)
        else
          throw const FormatException(
            'Each ziptree file must be a JSON object.',
          ),
    ];
    final signedCookies = <DLsiteCookie>[];
    final rawSignedCookies = json['signedCookies'];
    if (rawSignedCookies is List) {
      for (final entry in rawSignedCookies) {
        if (entry is Map<String, Object?>) {
          signedCookies.add(DLsiteCookie.fromJson(entry));
        } else {
          throw const FormatException(
            'Each signed cookie must be a JSON object.',
          );
        }
      }
    }
    return DLsiteZipTreeDownloadPlan(files, signedCookies: signedCookies);
  }

  final List<DLsiteZipTreeFile> files;
  final List<DLsiteCookie> signedCookies;

  @override
  Map<String, Object?> toJson() => <String, Object?>{
    'type': 'ziptree',
    'files': files.map((file) => file.toJson()).toList(),
    'signedCookies': signedCookies.map((cookie) => cookie.toJson()).toList(),
  };

  @override
  String toString() =>
      'DLsiteZipTreeDownloadPlan(files: ${files.length}, '
      'signedCookies: ${signedCookies.length} [REDACTED])';
}

String _requireString(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is! String || value.isEmpty) {
    throw FormatException('Expected non-empty string for "$key".');
  }
  return value;
}

String? _optionalString(Object? value) {
  if (value is String && value.isNotEmpty) {
    return value;
  }
  return null;
}

List<String> _stringList(Object? value) {
  if (value is! List) {
    return const <String>[];
  }
  return <String>[
    for (final item in value)
      if (item is String && item.trim().isNotEmpty) item.trim(),
  ];
}

DLsiteMediaCategory _parseCategory(String raw) {
  for (final category in DLsiteMediaCategory.values) {
    if (category.name == raw) {
      return category;
    }
  }
  return DLsiteMediaCategory.other;
}
