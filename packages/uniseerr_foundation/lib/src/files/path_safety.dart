import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:path/path.dart' as path;

import '../errors/domain_errors.dart';

/// Default POSIX permission mode for promoted media directories (`0775`).
const int containerDirectoryMode = 0x1FD; // 0o775

/// Default POSIX permission mode for promoted media files (`0664`).
const int containerFileMode = 0x1B4; // 0o664

/// Restrictive POSIX permission mode for secret-bearing files (`0600`).
const int privateFileMode = 0x180; // 0o600

const int _chmodBatchSize = 500;
const ForbiddenError _uniformForbiddenPathError = ForbiddenError(
  'Access to path is forbidden.',
);

final RegExp _forbiddenSegmentCharacters = RegExp(r'[<>:"/\\|?*\x00-\x1f\x7f]');
final RegExp _whitespaceRun = RegExp(r'\s+');
final RegExp _windowsDrivePrefix = RegExp(r'^[A-Za-z]:');
final RegExp _safeExtensionPattern = RegExp(
  r'^[A-Za-z0-9][A-Za-z0-9_-]{0,15}$',
);
final Random _secureRandom = Random.secure();

/// Sanitizes a single directory or path segment for cross-platform safety.
///
/// Strips control characters, path separators (`/` and `\`), and Windows
/// reserved characters (`<>:"|?*`), collapses whitespace, rejects `.` and `..`,
/// and truncates cleanly on a UTF-8 byte boundary to at most [maxBytes].
String sanitizePathSegment(
  String raw, {
  int maxBytes = 120,
  String fallback = 'item',
}) {
  if (maxBytes <= 0) {
    throw ArgumentError.value(maxBytes, 'maxBytes', 'Must be > 0.');
  }
  var cleaned = raw.replaceAll(_forbiddenSegmentCharacters, ' ');
  cleaned = cleaned.replaceAll('..', ' ');
  cleaned = cleaned.replaceAll(_whitespaceRun, ' ');
  cleaned = _trimSpacesAndDots(cleaned);
  if (cleaned.isEmpty || cleaned == '.' || cleaned == '..') {
    return fallback;
  }
  final truncated = _truncateUtf8(cleaned, maxBytes);
  final result = _trimSpacesAndDots(truncated);
  if (result.isEmpty || result == '.' || result == '..') {
    return fallback;
  }
  return result;
}

/// Sanitizes a filename while preserving a safe trailing extension when present.
String sanitizeFilename(
  String raw, {
  int maxBytes = 160,
  String fallback = 'file',
}) {
  if (maxBytes <= 0) {
    throw ArgumentError.value(maxBytes, 'maxBytes', 'Must be > 0.');
  }
  final preCleaned = _trimSpacesAndDots(
    raw
        .replaceAll(_forbiddenSegmentCharacters, ' ')
        .replaceAll(_whitespaceRun, ' '),
  );
  if (preCleaned.isEmpty || preCleaned == '.' || preCleaned == '..') {
    return fallback;
  }

  final dotIndex = preCleaned.lastIndexOf('.');
  if (dotIndex > 0 && dotIndex < preCleaned.length - 1) {
    final rawStem = preCleaned.substring(0, dotIndex);
    final rawExtension = preCleaned.substring(dotIndex + 1);
    if (_safeExtensionPattern.hasMatch(rawExtension)) {
      final extensionSuffix = '.$rawExtension';
      final extensionBytes = utf8.encode(extensionSuffix).length;
      if (extensionBytes < maxBytes) {
        final stemBudget = maxBytes - extensionBytes;
        final safeStem = sanitizePathSegment(
          rawStem,
          maxBytes: stemBudget,
          fallback: fallback,
        );
        final candidate = '$safeStem$extensionSuffix';
        if (utf8.encode(candidate).length <= maxBytes) {
          return candidate;
        }
      }
    }
  }

  return sanitizePathSegment(
    preCleaned,
    maxBytes: maxBytes,
    fallback: fallback,
  );
}

/// Resolves [relativePath] strictly within [root], rejecting null bytes,
/// absolute paths, drive prefixes, `..` traversal, and symlink escapes.
///
/// Always throws [ForbiddenError] uniformly so callers never leak filesystem
/// existence details.
String resolvePathWithinRoot(Directory root, String relativePath) {
  if (relativePath.contains('\x00')) {
    throw _uniformForbiddenPathError;
  }
  final normalizedInput = relativePath.replaceAll(r'\', '/').trim();
  if (normalizedInput.isEmpty ||
      normalizedInput.startsWith('/') ||
      _windowsDrivePrefix.hasMatch(normalizedInput) ||
      path.isAbsolute(relativePath)) {
    throw _uniformForbiddenPathError;
  }

  final rawSegments = normalizedInput.split('/');
  final safeSegments = <String>[];
  for (final segment in rawSegments) {
    if (segment.isEmpty || segment == '.') {
      continue;
    }
    if (segment == '..') {
      throw _uniformForbiddenPathError;
    }
    safeSegments.add(segment);
  }

  final canonicalRoot = _canonicalizeExistingRoot(root);
  final candidate = safeSegments.isEmpty
      ? canonicalRoot
      : path.normalize(path.joinAll(<String>[canonicalRoot, ...safeSegments]));

  if (!_isWithinRoot(canonicalRoot, candidate)) {
    throw _uniformForbiddenPathError;
  }

  // Walk every prefix component to catch symlinks (including dangling ones)
  // that escape the canonical root directory.
  var current = canonicalRoot;
  for (final segment in safeSegments) {
    current = path.join(current, segment);
    final entityType = FileSystemEntity.typeSync(current, followLinks: false);
    if (entityType == FileSystemEntityType.link) {
      final resolvedTarget = _resolveSymlinkOrThrow(current);
      if (!_isWithinRoot(canonicalRoot, resolvedTarget)) {
        throw _uniformForbiddenPathError;
      }
      current = resolvedTarget;
    } else if (entityType == FileSystemEntityType.notFound) {
      break;
    }
  }

  if (FileSystemEntity.typeSync(candidate, followLinks: false) !=
      FileSystemEntityType.notFound) {
    final resolvedCandidate = _resolveSymlinkOrThrow(candidate);
    if (!_isWithinRoot(canonicalRoot, resolvedCandidate)) {
      throw _uniformForbiddenPathError;
    }
    return resolvedCandidate;
  }

  return candidate;
}

/// Applies container-compatible POSIX permissions using `chmod`.
///
/// Defaults to `0775` for directories and `0664` for files. Throws
/// [FileSystemException] on non-zero `chmod` exit or invocation failure when
/// [failOnError] is `true` or [mode] is [privateFileMode] (`0600`). No-op on
/// Windows.
void applyContainerPermissions(
  String targetPath, {
  bool isDirectory = false,
  int? mode,
  bool failOnError = false,
}) {
  final effectiveMode =
      mode ?? (isDirectory ? containerDirectoryMode : containerFileMode);
  applyBatchContainerPermissions(
    <String>[targetPath],
    mode: effectiveMode,
    failOnError: failOnError,
  );
}

/// Applies [mode] to [targetPaths] in bounded `chmod` batches on POSIX.
///
/// Throws [FileSystemException] on failure when [failOnError] is `true` or
/// [mode] is [privateFileMode] (`0600`). No-op on Windows.
void applyBatchContainerPermissions(
  List<String> targetPaths, {
  required int mode,
  bool failOnError = false,
}) {
  if (Platform.isWindows || targetPaths.isEmpty) {
    return;
  }
  final mustFailOnError = failOnError || mode == privateFileMode;
  final octalMode = mode.toRadixString(8).padLeft(4, '0');
  for (var start = 0; start < targetPaths.length; start += _chmodBatchSize) {
    final end = start + _chmodBatchSize < targetPaths.length
        ? start + _chmodBatchSize
        : targetPaths.length;
    final chunk = targetPaths.sublist(start, end);
    try {
      final result = Process.runSync('chmod', <String>[
        octalMode,
        '--',
        ...chunk,
      ]);
      if (result.exitCode != 0 && mustFailOnError) {
        final details = '${result.stderr}'.trim();
        throw FileSystemException(
          details.isEmpty
              ? 'chmod $octalMode failed with exit code ${result.exitCode}.'
              : 'chmod $octalMode failed: $details',
          chunk.length == 1 ? chunk.first : null,
        );
      }
    } on ProcessException catch (error) {
      if (mustFailOnError) {
        throw FileSystemException(
          'Failed to execute chmod $octalMode: ${error.message}',
          chunk.length == 1 ? chunk.first : null,
        );
      }
    }
  }
}

/// Writes [bytes] atomically to [destination] via an exclusively created
/// sibling temporary file.
///
/// Rejects symlinks at [destination] and `destination.parent`. When [posixMode]
/// is [privateFileMode] (`0600`), restricts the empty temporary file to `0600`
/// (failing closed on `chmod` error) before writing any bytes and does not
/// widen `destination.parent` to `0775`.
Future<File> atomicWriteFile(
  File destination,
  List<int> bytes, {
  int posixMode = containerFileMode,
}) async {
  final parent = destination.parent;
  if (FileSystemEntity.typeSync(parent.path, followLinks: false) ==
          FileSystemEntityType.link ||
      FileSystemEntity.typeSync(destination.path, followLinks: false) ==
          FileSystemEntityType.link) {
    throw _uniformForbiddenPathError;
  }

  final isPrivate = posixMode == privateFileMode;
  await parent.create(recursive: true);
  if (!isPrivate) {
    applyContainerPermissions(parent.path, isDirectory: true);
  }

  final temporaryName =
      '.${path.basename(destination.path)}.${_randomToken()}.tmp';
  final temporaryFile = File(path.join(parent.path, temporaryName));
  var temporaryCreated = false;
  try {
    await temporaryFile.create(exclusive: true);
    temporaryCreated = true;
    if (isPrivate) {
      applyContainerPermissions(
        temporaryFile.path,
        mode: privateFileMode,
        failOnError: true,
      );
    }

    final sink = await temporaryFile.open(mode: FileMode.writeOnly);
    try {
      await sink.writeFrom(bytes);
      await sink.flush();
    } finally {
      await sink.close();
    }

    if (!isPrivate) {
      applyContainerPermissions(temporaryFile.path, mode: posixMode);
    }
    final promoted = await temporaryFile.rename(destination.path);
    applyContainerPermissions(
      promoted.path,
      mode: posixMode,
      failOnError: isPrivate,
    );
    return promoted;
  } catch (_) {
    if (temporaryCreated && await temporaryFile.exists()) {
      try {
        await temporaryFile.delete();
      } on FileSystemException {
        // Best-effort cleanup of staging file.
      }
    }
    rethrow;
  }
}

/// Atomically promotes [stagedDirectory] into [finalDirectory] with `0775`
/// directories and `0664` files on POSIX.
///
/// If [finalDirectory] already exists, swaps it aside to a sibling backup
/// directory first and rolls back cleanly if moving the replacement fails.
Future<Directory> atomicPromoteDirectory(
  Directory stagedDirectory,
  Directory finalDirectory,
) async {
  final parent = finalDirectory.parent;
  await parent.create(recursive: true);
  applyContainerPermissions(parent.path, isDirectory: true);
  _applyTreePermissions(stagedDirectory);

  final token = _randomToken();
  final baseName = path.basename(finalDirectory.path);
  var replacementDirectory = stagedDirectory;
  var copiedAcrossDevices = false;

  if (!await finalDirectory.exists()) {
    try {
      final promoted = await stagedDirectory.rename(finalDirectory.path);
      applyContainerPermissions(promoted.path, isDirectory: true);
      return promoted;
    } on FileSystemException catch (error) {
      if (!_isCrossDeviceError(error)) {
        rethrow;
      }
    }

    final sibling = Directory(path.join(parent.path, '.$baseName.new.$token'));
    try {
      await _copyDirectoryRecursive(stagedDirectory, sibling);
      _applyTreePermissions(sibling);
      final promoted = await sibling.rename(finalDirectory.path);
      applyContainerPermissions(promoted.path, isDirectory: true);
      await _deleteDirectoryQuietly(stagedDirectory);
      return promoted;
    } catch (_) {
      await _deleteDirectoryQuietly(sibling);
      rethrow;
    }
  }

  final backupDirectory = Directory(
    path.join(parent.path, '.$baseName.bak.$token'),
  );
  final candidateSibling = Directory(
    path.join(parent.path, '.$baseName.new.$token'),
  );

  try {
    try {
      replacementDirectory = await stagedDirectory.rename(
        candidateSibling.path,
      );
    } on FileSystemException catch (error) {
      if (!_isCrossDeviceError(error)) {
        rethrow;
      }
      copiedAcrossDevices = true;
      replacementDirectory = candidateSibling;
      await _copyDirectoryRecursive(stagedDirectory, candidateSibling);
    }

    _applyTreePermissions(replacementDirectory);
    await finalDirectory.rename(backupDirectory.path);
    try {
      await replacementDirectory.rename(finalDirectory.path);
    } catch (_) {
      await backupDirectory.rename(finalDirectory.path);
      rethrow;
    }
  } catch (_) {
    if (replacementDirectory.path != stagedDirectory.path &&
        await replacementDirectory.exists()) {
      if (copiedAcrossDevices) {
        await _deleteDirectoryQuietly(replacementDirectory);
      } else {
        try {
          await replacementDirectory.rename(stagedDirectory.path);
        } on FileSystemException {
          // Preserve replacementDirectory so staged data is never lost.
        }
      }
    }
    rethrow;
  }

  await _deleteDirectoryQuietly(backupDirectory);
  if (copiedAcrossDevices) {
    await _deleteDirectoryQuietly(stagedDirectory);
  }
  return finalDirectory;
}

String _canonicalizeExistingRoot(Directory root) {
  final normalized = path.normalize(root.absolute.path);
  try {
    return path.normalize(root.resolveSymbolicLinksSync());
  } on FileSystemException {
    return normalized;
  }
}

String _resolveSymlinkOrThrow(String entityPath) {
  try {
    return path.normalize(File(entityPath).resolveSymbolicLinksSync());
  } on FileSystemException {
    throw _uniformForbiddenPathError;
  }
}

bool _isWithinRoot(String canonicalRoot, String candidate) {
  final normalizedRoot = _normalizeForComparison(canonicalRoot);
  final normalizedCandidate = _normalizeForComparison(candidate);
  if (normalizedCandidate == normalizedRoot) {
    return true;
  }
  final separator = path.separator;
  final prefix = normalizedRoot.endsWith(separator)
      ? normalizedRoot
      : '$normalizedRoot$separator';
  return normalizedCandidate.startsWith(prefix);
}

String _normalizeForComparison(String rawPath) {
  final normalized = path.normalize(rawPath);
  return Platform.isWindows ? normalized.toLowerCase() : normalized;
}

void _applyTreePermissions(Directory root) {
  if (Platform.isWindows || !root.existsSync()) {
    return;
  }
  final directoryPaths = <String>[root.path];
  final filePaths = <String>[];
  for (final entity in root.listSync(recursive: true, followLinks: false)) {
    final entityType = FileSystemEntity.typeSync(
      entity.path,
      followLinks: false,
    );
    if (entityType == FileSystemEntityType.directory) {
      directoryPaths.add(entity.path);
    } else if (entityType == FileSystemEntityType.file) {
      filePaths.add(entity.path);
    }
  }
  applyBatchContainerPermissions(directoryPaths, mode: containerDirectoryMode);
  applyBatchContainerPermissions(filePaths, mode: containerFileMode);
}

Future<void> _copyDirectoryRecursive(
  Directory source,
  Directory destination,
) async {
  await destination.create(recursive: true);
  await for (final entity in source.list(
    recursive: false,
    followLinks: false,
  )) {
    final name = path.basename(entity.path);
    final entityType = FileSystemEntity.typeSync(
      entity.path,
      followLinks: false,
    );
    if (entityType == FileSystemEntityType.link) {
      throw const ForbiddenError('Refusing to promote symlink.');
    }
    if (entityType == FileSystemEntityType.directory) {
      await _copyDirectoryRecursive(
        Directory(entity.path),
        Directory(path.join(destination.path, name)),
      );
    } else if (entityType == FileSystemEntityType.file) {
      await File(entity.path).copy(path.join(destination.path, name));
    }
  }
}

Future<void> _deleteDirectoryQuietly(Directory directory) async {
  try {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  } on FileSystemException {
    // Best-effort cleanup.
  }
}

bool _isCrossDeviceError(FileSystemException error) {
  // EXDEV is 18 on Linux/macOS/BSD.
  return error.osError?.errorCode == 18;
}

String _trimSpacesAndDots(String value) {
  var start = 0;
  var end = value.length;
  while (start < end) {
    final codeUnit = value.codeUnitAt(start);
    if (codeUnit == 0x20 || codeUnit == 0x2E) {
      start += 1;
    } else {
      break;
    }
  }
  while (end > start) {
    final codeUnit = value.codeUnitAt(end - 1);
    if (codeUnit == 0x20 || codeUnit == 0x2E) {
      end -= 1;
    } else {
      break;
    }
  }
  return value.substring(start, end);
}

String _truncateUtf8(String value, int maxBytes) {
  final buffer = StringBuffer();
  var usedBytes = 0;
  for (final rune in value.runes) {
    final character = String.fromCharCode(rune);
    final byteLength = utf8.encode(character).length;
    if (usedBytes + byteLength > maxBytes) {
      break;
    }
    buffer.write(character);
    usedBytes += byteLength;
  }
  return buffer.toString();
}

String _randomToken() {
  final bytes = List<int>.generate(8, (_) => _secureRandom.nextInt(256));
  return bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
}
