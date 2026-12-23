import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import '../errors/domain_errors.dart';
import '../files/path_safety.dart';

/// Mapping between a download client's reported path prefix and a local path.
@immutable
final class RemotePathMapping {
  const RemotePathMapping({
    required this.host,
    required this.remotePrefix,
    required this.localPrefix,
  });

  factory RemotePathMapping.fromJson(Map<String, Object?> json) {
    final host = json['host'];
    final remotePrefix = json['remotePrefix'];
    final localPrefix = json['localPrefix'];
    if (host is! String || remotePrefix is! String || localPrefix is! String) {
      throw const FormatException(
        'RemotePathMapping requires string host, remotePrefix, and localPrefix.',
      );
    }
    return RemotePathMapping(
      host: host,
      remotePrefix: remotePrefix,
      localPrefix: localPrefix,
    );
  }

  final String host;
  final String remotePrefix;
  final String localPrefix;

  Map<String, Object?> toJson() => <String, Object?>{
    'host': host,
    'remotePrefix': remotePrefix,
    'localPrefix': localPrefix,
  };
}

/// Maps remote download client paths into local container paths while enforcing
/// strict confinement within [allowedLocalRoot].
class RemotePathMapper {
  RemotePathMapper({
    required List<RemotePathMapping> mappings,
    required this.allowedLocalRoot,
  }) : mappings = List<RemotePathMapping>.unmodifiable(mappings);

  final List<RemotePathMapping> mappings;
  final Directory allowedLocalRoot;

  /// Translates [remotePath] reported by [host] into a verified local path
  /// inside [allowedLocalRoot].
  ///
  /// Throws [ForbiddenError] if the path contains traversal, null bytes,
  /// control characters, escapes [allowedLocalRoot], or traverses a symlink
  /// outside [allowedLocalRoot].
  String mapPath({required String host, required String remotePath}) {
    _validateNoControlOrNull(remotePath);
    final normalizedHost = host.trim().toLowerCase();
    final normalizedRemote = _normalizeSlashes(remotePath);

    final relativePartsCheck = normalizedRemote.split('/');
    if (relativePartsCheck.contains('..')) {
      throw const ForbiddenError('Remote path contains traversal segment.');
    }

    RemotePathMapping? bestMatch;
    var bestPrefixLength = -1;
    var matchedRemainder = '';

    for (final mapping in mappings) {
      if (mapping.host.trim().toLowerCase() != normalizedHost) {
        continue;
      }
      final normalizedPrefix = _stripTrailingSlash(
        _normalizeSlashes(mapping.remotePrefix),
      );
      if (normalizedPrefix.isEmpty) {
        continue;
      }

      final remainder = _extractPrefixRemainder(
        normalizedRemote,
        normalizedPrefix,
      );
      if (remainder != null && normalizedPrefix.length > bestPrefixLength) {
        bestMatch = mapping;
        bestPrefixLength = normalizedPrefix.length;
        matchedRemainder = remainder;
      }
    }

    if (bestMatch == null) {
      throw ForbiddenError(
        'No remote path mapping matched host "$host" and path.',
      );
    }

    final normalizedLocalRoot = path.normalize(allowedLocalRoot.absolute.path);
    final candidateLocalBase = _resolveLocalPrefixWithinRoot(
      bestMatch.localPrefix,
      normalizedLocalRoot,
    );

    final combinedRelative = matchedRemainder.isEmpty
        ? candidateLocalBase
        : (candidateLocalBase.isEmpty
              ? matchedRemainder
              : '$candidateLocalBase/$matchedRemainder');

    return resolvePathWithinRoot(allowedLocalRoot, combinedRelative);
  }

  String _resolveLocalPrefixWithinRoot(
    String localPrefix,
    String normalizedAllowedRoot,
  ) {
    _validateNoControlOrNull(localPrefix);
    final normalizedLocal = _stripTrailingSlash(_normalizeSlashes(localPrefix));
    if (normalizedLocal.split('/').contains('..')) {
      throw const ForbiddenError(
        'Local mapping prefix contains traversal segment.',
      );
    }

    final normalizedRootForward = _stripTrailingSlash(
      _normalizeSlashes(normalizedAllowedRoot),
    );
    final compareLocal = Platform.isWindows
        ? normalizedLocal.toLowerCase()
        : normalizedLocal;
    final compareRoot = Platform.isWindows
        ? normalizedRootForward.toLowerCase()
        : normalizedRootForward;

    if (compareLocal == compareRoot) {
      return '';
    }
    if (compareLocal.startsWith('$compareRoot/')) {
      return normalizedLocal.substring(normalizedRootForward.length + 1);
    }
    if (path.isAbsolute(localPrefix) ||
        normalizedLocal.startsWith('/') ||
        RegExp(r'^[A-Za-z]:').hasMatch(normalizedLocal)) {
      throw const ForbiddenError(
        'Local mapping prefix escapes allowed local root.',
      );
    }
    return normalizedLocal;
  }

  static String? _extractPrefixRemainder(
    String normalizedPath,
    String normalizedPrefix,
  ) {
    final comparePath = Platform.isWindows
        ? normalizedPath.toLowerCase()
        : normalizedPath;
    final comparePrefix = Platform.isWindows
        ? normalizedPrefix.toLowerCase()
        : normalizedPrefix;
    if (comparePath == comparePrefix) {
      return '';
    }
    if (comparePath.startsWith('$comparePrefix/')) {
      return normalizedPath.substring(normalizedPrefix.length + 1);
    }
    return null;
  }

  static String _normalizeSlashes(String raw) {
    return raw.trim().replaceAll(r'\', '/');
  }

  static String _stripTrailingSlash(String value) {
    var result = value;
    while (result.length > 1 && result.endsWith('/')) {
      result = result.substring(0, result.length - 1);
    }
    return result;
  }

  static void _validateNoControlOrNull(String value) {
    for (var index = 0; index < value.length; index++) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit == 0 || codeUnit < 0x20 || codeUnit == 0x7F) {
        throw const ForbiddenError(
          'Path contains a null byte or control character.',
        );
      }
    }
  }
}
