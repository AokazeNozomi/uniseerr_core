import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:archive/archive_io.dart';
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import '../errors/domain_errors.dart';
import 'path_safety.dart';

/// Extraction safety limits applied before and during archive extraction.
@immutable
final class ArchiveQuotas {
  const ArchiveQuotas({
    this.maxFiles = 5000,
    this.maxUncompressedBytes = 8 * 1024 * 1024 * 1024,
    this.listTimeout = const Duration(seconds: 120),
    this.extractTimeout = const Duration(seconds: 600),
  });

  final int maxFiles;
  final int maxUncompressedBytes;
  final Duration listTimeout;
  final Duration extractTimeout;
}

/// Metadata parsed during archive preflight inspection.
@immutable
final class ArchivePreflightEntry {
  const ArchivePreflightEntry({
    required this.path,
    required this.sizeBytes,
    required this.isDirectory,
    required this.isSymlink,
    required this.isHardlink,
  });

  final String path;
  final int sizeBytes;
  final bool isDirectory;
  final bool isSymlink;
  final bool isHardlink;
}

final RegExp _windowsDrivePrefix = RegExp(r'^[A-Za-z]:');
final RegExp _digitsOnly = RegExp(r'^\d+$');
final RegExp _sevenZipKeyPattern = RegExp(r'^[A-Za-z][A-Za-z0-9 _/-]*$');
final RegExp _bsdtarLinePattern = RegExp(
  r'^([\-dlhcbps])([rwxstST\-]{9})[+@]?\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(.+)$',
);

const int _unixFileTypeMask = 0xF000;
const int _unixSymlinkMode = 0xA000;
const int _maxCommandOutputBytes = 16 * 1024 * 1024;
const int _statBatchSize = 500;

const Set<String> _blockedSevenZipModePrefixes = <String>{
  'b',
  'c',
  'p',
  's',
  'h',
  'l',
};

const Set<String> _zipExtensions = <String>{'.zip', '.cbz'};
const List<String> _compressedTarSuffixes = <String>[
  '.tar.gz',
  '.tgz',
  '.tar.bz2',
  '.tbz2',
  '.tar.xz',
  '.txz',
];
const Set<String> _externalExtensions = <String>{
  '.7z',
  '.rar',
  '.tar',
  '.tgz',
  '.txz',
  '.tbz2',
  '.exe',
  '.001',
};

/// Hardened archive extractor enforcing path validation, symlink/hardlink
/// blocking, strict metadata preflight, and uncompressed byte/file quotas.
class ArchiveExtractor {
  const ArchiveExtractor();

  /// Validates an archive entry path before extraction.
  ///
  /// Rejects empty paths, null bytes, control characters, Windows drive
  /// prefixes, leading `/` or `\`, `..` traversal segments, and empty interior
  /// segments. Returns the normalized forward-slash relative path.
  static String validateEntryPath(String rawPath) {
    if (rawPath.isEmpty) {
      throw const ForbiddenError('Archive entry path is empty.');
    }
    for (var index = 0; index < rawPath.length; index++) {
      final codeUnit = rawPath.codeUnitAt(index);
      if (codeUnit == 0) {
        throw const ForbiddenError('Archive entry contains a null byte.');
      }
      if (codeUnit < 0x20 || codeUnit == 0x7F) {
        throw const ForbiddenError(
          'Archive entry contains a control character.',
        );
      }
    }

    var normalized = rawPath.replaceAll(r'\', '/');
    if (normalized.startsWith('/') ||
        _windowsDrivePrefix.hasMatch(normalized)) {
      throw ForbiddenError('Blocked absolute archive path: $rawPath');
    }

    if (normalized.endsWith('/')) {
      normalized = normalized.substring(0, normalized.length - 1);
      if (normalized.isEmpty) {
        throw const ForbiddenError('Archive entry path is empty.');
      }
    }

    final segments = normalized.split('/');
    final safeSegments = <String>[];
    for (final segment in segments) {
      if (segment.isEmpty) {
        throw ForbiddenError(
          'Blocked archive path with empty segment: $rawPath',
        );
      }
      if (segment == '..') {
        throw ForbiddenError('Blocked archive path traversal: $rawPath');
      }
      if (segment == '.') {
        continue;
      }
      safeSegments.add(segment);
    }

    if (safeSegments.isEmpty) {
      throw const ForbiddenError('Archive entry path resolves to empty.');
    }
    return safeSegments.join('/');
  }

  /// Strictly parses `7zz l -slt` output and enforces path, link, mode, folder,
  /// and quota invariants.
  static List<ArchivePreflightEntry> parseSevenZipSltOutput(
    String output, {
    ArchiveQuotas quotas = const ArchiveQuotas(),
  }) {
    final lines = output.replaceAll('\r\n', '\n').split('\n');
    final separatorIndex = lines.indexOf('----------');
    if (separatorIndex < 0) {
      throw const UpstreamError(
        '7-Zip archive listing is missing the expected entry separator.',
      );
    }

    final entries = <ArchivePreflightEntry>[];
    final currentBlock = <String>[];
    var fileCount = 0;
    var totalBytes = 0;

    void flushBlock() {
      if (currentBlock.isEmpty) {
        return;
      }
      final fields = _parseSevenZipBlock(currentBlock);
      currentBlock.clear();

      final entryPath = fields['Path']!;
      final attributes = fields['Attributes'] ?? '';
      final mode = fields['Mode'] ?? '';
      final modePrefix = mode.isNotEmpty ? mode[0] : '';
      final hasBlockedModePrefix = _blockedSevenZipModePrefixes.contains(
        modePrefix,
      );
      final isSymlink =
          (fields['Symbolic Link']?.isNotEmpty ?? false) ||
          modePrefix == 'l' ||
          attributes.contains('L') ||
          attributes.contains('l');
      final isHardlink =
          (fields['Hard Link']?.isNotEmpty ?? false) || modePrefix == 'h';

      if (isSymlink || isHardlink) {
        throw ForbiddenError('Blocked link entry in archive: $entryPath');
      }
      if (hasBlockedModePrefix) {
        throw ForbiddenError(
          'Blocked non-regular entry in archive: $entryPath',
        );
      }

      final folder = fields['Folder'];
      if (folder != null && folder != '+' && folder != '-') {
        throw ForbiddenError(
          'Invalid Folder metadata in 7-Zip archive entry: $entryPath',
        );
      }

      final safePath = validateEntryPath(entryPath);
      final isDirectory = folder == '+';
      if (isDirectory) {
        final rawDirectorySize = fields['Size'];
        if (rawDirectorySize != null && rawDirectorySize.isNotEmpty) {
          if (!_digitsOnly.hasMatch(rawDirectorySize) ||
              (int.tryParse(rawDirectorySize) ?? -1) != 0) {
            throw ForbiddenError(
              'Directory entry declares non-zero Size metadata: $entryPath',
            );
          }
        }
        entries.add(
          ArchivePreflightEntry(
            path: safePath,
            sizeBytes: 0,
            isDirectory: true,
            isSymlink: false,
            isHardlink: false,
          ),
        );
        return;
      }

      final rawSize = fields['Size'];
      if (rawSize == null || !_digitsOnly.hasMatch(rawSize)) {
        throw UpstreamError(
          'Archive entry is missing numeric Size metadata: $entryPath',
        );
      }
      final entrySize = int.tryParse(rawSize);
      if (entrySize == null || entrySize < 0) {
        throw UpstreamError(
          'Archive entry has invalid Size metadata: $entryPath',
        );
      }

      fileCount += 1;
      if (fileCount > quotas.maxFiles) {
        throw UpstreamError(
          'Archive exceeds maximum file count limit (${quotas.maxFiles}).',
        );
      }
      if (entrySize > quotas.maxUncompressedBytes - totalBytes) {
        throw const UpstreamError(
          'Archive exceeds cumulative uncompressed size quota.',
        );
      }
      totalBytes += entrySize;

      entries.add(
        ArchivePreflightEntry(
          path: safePath,
          sizeBytes: entrySize,
          isDirectory: false,
          isSymlink: false,
          isHardlink: false,
        ),
      );
    }

    for (var index = separatorIndex + 1; index < lines.length; index++) {
      final line = lines[index];
      if (line.isEmpty) {
        flushBlock();
      } else {
        currentBlock.add(line);
      }
    }
    flushBlock();

    return entries;
  }

  /// Strictly parses `bsdtar -tvf` output and enforces path, link, and quota
  /// invariants.
  static List<ArchivePreflightEntry> parseBsdtarVerboseOutput(
    String output, {
    ArchiveQuotas quotas = const ArchiveQuotas(),
  }) {
    final entries = <ArchivePreflightEntry>[];
    var fileCount = 0;
    var totalBytes = 0;

    final lines = output.replaceAll('\r\n', '\n').split('\n');
    for (final rawLine in lines) {
      final line = rawLine.trim();
      if (line.isEmpty) {
        continue;
      }
      final match = _bsdtarLinePattern.firstMatch(line);
      if (match == null) {
        throw const ForbiddenError('Malformed bsdtar archive listing line.');
      }

      final entryType = match.group(1)!;
      final rawSize = match.group(3)!;
      final rawEntryPath = match.group(4)!;

      if (entryType == 'l') {
        throw ForbiddenError('Blocked symlink entry in archive: $rawEntryPath');
      }
      if (entryType == 'h') {
        throw ForbiddenError(
          'Blocked hardlink entry in archive: $rawEntryPath',
        );
      }
      if (entryType != '-' && entryType != 'd') {
        throw ForbiddenError(
          'Blocked non-regular entry in archive: $rawEntryPath',
        );
      }
      if (rawEntryPath.contains(' link to ') || rawEntryPath.contains(' -> ')) {
        throw ForbiddenError('Blocked link entry in archive: $rawEntryPath');
      }

      final safePath = validateEntryPath(rawEntryPath);
      if (entryType == 'd') {
        entries.add(
          ArchivePreflightEntry(
            path: safePath,
            sizeBytes: 0,
            isDirectory: true,
            isSymlink: false,
            isHardlink: false,
          ),
        );
        continue;
      }

      final entrySize = int.tryParse(rawSize);
      if (entrySize == null || entrySize < 0) {
        throw UpstreamError(
          'Archive entry has invalid Size metadata: $rawEntryPath',
        );
      }

      fileCount += 1;
      if (fileCount > quotas.maxFiles) {
        throw UpstreamError(
          'Archive exceeds maximum file count limit (${quotas.maxFiles}).',
        );
      }
      if (entrySize > quotas.maxUncompressedBytes - totalBytes) {
        throw const UpstreamError(
          'Archive exceeds cumulative uncompressed size quota.',
        );
      }
      totalBytes += entrySize;

      entries.add(
        ArchivePreflightEntry(
          path: safePath,
          sizeBytes: entrySize,
          isDirectory: false,
          isSymlink: false,
          isHardlink: false,
        ),
      );
    }

    return entries;
  }

  /// Dispatches archive extraction by file extension.
  ///
  /// Rejects raw single-stream `.gz`, `.bz2`, and `.xz` files because they are
  /// not extracted through a byte-capped stream and cannot be trusted for
  /// preflight size headers.
  Future<void> extract(
    File archiveFile,
    Directory targetDirectory, {
    ArchiveQuotas quotas = const ArchiveQuotas(),
  }) async {
    final lowerName = archiveFile.path.toLowerCase();
    final extension = path.extension(lowerName);
    if (_zipExtensions.contains(extension)) {
      await extractZipArchive(archiveFile, targetDirectory, quotas: quotas);
      return;
    }
    if (_isRawSingleStreamCompressed(lowerName)) {
      throw UnsupportedMediaTypeError(
        'Unsupported single-stream compressed format: ${path.basename(archiveFile.path)}',
      );
    }
    if (_externalExtensions.contains(extension) ||
        _isCompressedTarArchive(lowerName)) {
      await extractExternalArchive(
        archiveFile,
        targetDirectory,
        quotas: quotas,
      );
      return;
    }
    throw UnsupportedMediaTypeError(
      'Unsupported archive format: ${path.basename(archiveFile.path)}',
    );
  }

  /// Extracts a `.zip` or `.cbz` archive in a worker isolate using
  /// `package:archive` while rejecting symlinks, path traversal, and
  /// uncompressed size/file bombs.
  Future<void> extractZipArchive(
    File archiveFile,
    Directory targetDirectory, {
    ArchiveQuotas quotas = const ArchiveQuotas(),
  }) async {
    final archivePath = archiveFile.path;
    final targetPath = targetDirectory.path;
    final maxFiles = quotas.maxFiles;
    final maxUncompressedBytes = quotas.maxUncompressedBytes;

    await Isolate.run(
      () => _extractZipArchiveSync(
        archivePath: archivePath,
        targetDirectoryPath: targetPath,
        maxFiles: maxFiles,
        maxUncompressedBytes: maxUncompressedBytes,
      ),
    );
  }

  /// Extracts an external archive (`.7z`, `.rar`, `.tar*`, etc.).
  ///
  /// Prefers `bsdtar` for all tar formats and `.rar`; for compressed tarballs
  /// (`.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`), fails closed
  /// unless `bsdtar` is installed (never falling back to `7zz`, which only
  /// inspects the outer compression stream). For other formats (`.7z`, plain
  /// `.tar`, etc.), uses `7zz`/`7z` or falls back to `bsdtar`. Rejects raw
  /// single-stream `.gz`/`.bz2`/`.xz` files.
  Future<void> extractExternalArchive(
    File archiveFile,
    Directory targetDirectory, {
    ArchiveQuotas quotas = const ArchiveQuotas(),
  }) async {
    final lowerName = archiveFile.path.toLowerCase();
    if (_isRawSingleStreamCompressed(lowerName)) {
      throw UnsupportedMediaTypeError(
        'Unsupported single-stream compressed format: ${path.basename(archiveFile.path)}',
      );
    }

    final isCompressedTar = _isCompressedTarArchive(lowerName);
    final isTar = _isTarArchive(lowerName);
    final isRar = path.extension(lowerName) == '.rar';

    final bsdtar = await _findExecutable(<String>['bsdtar']);
    if (isCompressedTar && bsdtar == null) {
      throw UpstreamError(
        'Cannot extract ${path.basename(archiveFile.path)}: bsdtar is required for compressed tar archives.',
      );
    }
    final sevenZip = isCompressedTar
        ? null
        : await _findExecutable(<String>['7zz', '7z']);

    await targetDirectory.create(recursive: true);
    applyContainerPermissions(targetDirectory.path, isDirectory: true);

    final List<String> extractCommand;
    if (bsdtar != null && (isTar || isRar || sevenZip == null)) {
      final listOutput = await _runCommandWithTimeout(
        bsdtar,
        <String>['-tvf', archiveFile.path],
        timeout: quotas.listTimeout,
        operation: 'archive inspection',
      );
      parseBsdtarVerboseOutput(listOutput, quotas: quotas);
      extractCommand = <String>[
        bsdtar,
        '-xf',
        archiveFile.path,
        '-C',
        targetDirectory.path,
        '--no-same-owner',
        '--no-same-permissions',
      ];
    } else if (sevenZip != null) {
      final listOutput = await _runCommandWithTimeout(
        sevenZip,
        <String>['l', '-slt', '-p-', '--', archiveFile.path],
        timeout: quotas.listTimeout,
        operation: 'archive inspection',
      );
      parseSevenZipSltOutput(listOutput, quotas: quotas);
      extractCommand = <String>[
        sevenZip,
        'x',
        '-y',
        '-p-',
        if (_supportsStrictSymlinkSwitch(listOutput)) '-snld0',
        '-o${targetDirectory.path}',
        '--',
        archiveFile.path,
      ];
    } else {
      throw UpstreamError(
        'Cannot extract ${path.basename(archiveFile.path)}: neither 7zz/7z nor bsdtar is available.',
      );
    }

    await _runCommandWithTimeout(
      extractCommand.first,
      extractCommand.sublist(1),
      timeout: quotas.extractTimeout,
      operation: 'archive extraction',
    );

    final targetPath = targetDirectory.path;
    final maxFiles = quotas.maxFiles;
    final maxUncompressedBytes = quotas.maxUncompressedBytes;
    await Isolate.run(
      () => _verifyExtractedTreeSync(
        targetDirectoryPath: targetPath,
        maxFiles: maxFiles,
        maxUncompressedBytes: maxUncompressedBytes,
      ),
    );
  }

  /// Verifies an already-extracted directory tree inside a worker isolate.
  @visibleForTesting
  static Future<void> verifyExtractedTreeForTesting(
    Directory targetDirectory, {
    ArchiveQuotas quotas = const ArchiveQuotas(),
  }) {
    final targetPath = targetDirectory.path;
    final maxFiles = quotas.maxFiles;
    final maxUncompressedBytes = quotas.maxUncompressedBytes;
    return Isolate.run(
      () => _verifyExtractedTreeSync(
        targetDirectoryPath: targetPath,
        maxFiles: maxFiles,
        maxUncompressedBytes: maxUncompressedBytes,
      ),
    );
  }

  /// Runs a subprocess with malformed-tolerant UTF-8 decoding, bounded output
  /// capture, stream error handling, and timeout termination.
  @visibleForTesting
  static Future<String> runCommandWithTimeoutForTesting(
    String executable,
    List<String> arguments, {
    required Duration timeout,
    required String operation,
    int maxOutputBytes = _maxCommandOutputBytes,
  }) => _runCommandWithTimeout(
    executable,
    arguments,
    timeout: timeout,
    operation: operation,
    maxOutputBytes: maxOutputBytes,
  );

  static bool _supportsStrictSymlinkSwitch(String sevenZipListOutput) {
    final match = RegExp(r'7-Zip(?:\s+\([^)]+\))?\s+(\d+)\.(\d+)')
        .firstMatch(sevenZipListOutput);
    if (match == null) {
      return false;
    }
    final major = int.tryParse(match.group(1)!) ?? 0;
    final minor = int.tryParse(match.group(2)!) ?? 0;
    return major > 25 || (major == 25 && minor >= 1);
  }

  static bool _isCompressedTarArchive(String lowerName) =>
      _compressedTarSuffixes.any(lowerName.endsWith);

  static bool _isTarArchive(String lowerName) =>
      lowerName.endsWith('.tar') || _isCompressedTarArchive(lowerName);

  static bool _isRawSingleStreamCompressed(String lowerName) {
    if (_isCompressedTarArchive(lowerName)) {
      return false;
    }
    final extension = path.extension(lowerName);
    return extension == '.gz' || extension == '.bz2' || extension == '.xz';
  }

  static Map<String, String> _parseSevenZipBlock(List<String> blockLines) {
    final fields = <String, String>{};
    for (final line in blockLines) {
      final String rawKey;
      final String value;
      final separatorIndex = line.indexOf(' = ');
      if (separatorIndex >= 0) {
        rawKey = line.substring(0, separatorIndex);
        value = line.substring(separatorIndex + 3);
      } else if (line.endsWith(' =')) {
        rawKey = line.substring(0, line.length - 2);
        value = '';
      } else {
        throw const ForbiddenError('Malformed 7-Zip archive metadata line.');
      }

      final key = rawKey.trim();
      if (!_sevenZipKeyPattern.hasMatch(key)) {
        throw const ForbiddenError('Invalid 7-Zip archive metadata key.');
      }
      if (fields.containsKey(key)) {
        throw ForbiddenError('Duplicate "$key" entry in 7-Zip metadata block.');
      }
      fields[key] = value.trim();
    }

    final entryPath = fields['Path'];
    if (entryPath == null || entryPath.isEmpty) {
      throw const ForbiddenError(
        '7-Zip metadata block is missing a Path field.',
      );
    }
    return fields;
  }

  static Future<String?> _findExecutable(List<String> candidates) async {
    final lookupCommand = Platform.isWindows ? 'where' : 'which';
    for (final candidate in candidates) {
      try {
        final result = await Process.run(lookupCommand, <String>[candidate]);
        if (result.exitCode == 0) {
          final firstLine = (result.stdout as String)
              .split(RegExp(r'\r?\n'))
              .map((line) => line.trim())
              .firstWhere((line) => line.isNotEmpty, orElse: () => '');
          if (firstLine.isNotEmpty) {
            return firstLine;
          }
        }
      } on ProcessException {
        continue;
      }
    }
    return null;
  }

  static Future<String> _runCommandWithTimeout(
    String executable,
    List<String> arguments, {
    required Duration timeout,
    required String operation,
    int maxOutputBytes = _maxCommandOutputBytes,
  }) async {
    final process = await Process.start(executable, arguments);
    final stdoutBytes = BytesBuilder(copy: false);
    final stderrBytes = BytesBuilder(copy: false);
    final stdoutDone = Completer<void>();
    final stderrDone = Completer<void>();

    var stdoutLength = 0;
    var stderrLength = 0;
    UpstreamError? overflowError;
    Object? streamError;

    late final StreamSubscription<List<int>> stdoutSubscription;
    late final StreamSubscription<List<int>> stderrSubscription;

    void handleOverflow(String streamName, Completer<void> doneCompleter) {
      overflowError ??= UpstreamError(
        'Command $streamName exceeded $maxOutputBytes bytes during $operation.',
      );
      process.kill(ProcessSignal.sigkill);
      if (!doneCompleter.isCompleted) {
        doneCompleter.complete();
      }
    }

    stdoutSubscription = process.stdout.listen(
      (chunk) {
        if (stdoutDone.isCompleted) {
          return;
        }
        stdoutLength += chunk.length;
        if (stdoutLength > maxOutputBytes) {
          handleOverflow('stdout', stdoutDone);
          unawaited(stdoutSubscription.cancel());
          return;
        }
        stdoutBytes.add(chunk);
      },
      onError: (Object error) {
        streamError ??= error;
        if (!stdoutDone.isCompleted) {
          stdoutDone.complete();
        }
      },
      onDone: () {
        if (!stdoutDone.isCompleted) {
          stdoutDone.complete();
        }
      },
      cancelOnError: true,
    );

    stderrSubscription = process.stderr.listen(
      (chunk) {
        if (stderrDone.isCompleted) {
          return;
        }
        stderrLength += chunk.length;
        if (stderrLength > maxOutputBytes) {
          handleOverflow('stderr', stderrDone);
          unawaited(stderrSubscription.cancel());
          return;
        }
        stderrBytes.add(chunk);
      },
      onError: (Object error) {
        streamError ??= error;
        if (!stderrDone.isCompleted) {
          stderrDone.complete();
        }
      },
      onDone: () {
        if (!stderrDone.isCompleted) {
          stderrDone.complete();
        }
      },
      cancelOnError: true,
    );

    final deadline = DateTime.now().add(timeout);
    try {
      final exitCode = await process.exitCode.timeout(
        timeout,
        onTimeout: () {
          process.kill(ProcessSignal.sigkill);
          throw UpstreamError('Timed out during $operation.');
        },
      );
      if (overflowError != null) {
        throw overflowError!;
      }
      if (!stdoutDone.isCompleted || !stderrDone.isCompleted) {
        final drainRemaining = deadline.difference(DateTime.now());
        if (drainRemaining <= Duration.zero) {
          process.kill(ProcessSignal.sigkill);
          throw UpstreamError('Timed out draining output during $operation.');
        }
        await Future.wait(<Future<void>>[
          stdoutDone.future,
          stderrDone.future,
        ]).timeout(
          drainRemaining,
          onTimeout: () {
            process.kill(ProcessSignal.sigkill);
            throw UpstreamError('Timed out draining output during $operation.');
          },
        );
      }
      if (overflowError != null) {
        throw overflowError!;
      }
      if (streamError != null) {
        throw UpstreamError(
          'Failed reading output during $operation: $streamError',
        );
      }
      const decoder = Utf8Decoder(allowMalformed: true);
      if (exitCode != 0) {
        final details = decoder.convert(stderrBytes.takeBytes()).trim();
        throw UpstreamError(
          details.isEmpty
              ? 'Failed during $operation (exit code $exitCode).'
              : 'Failed during $operation: $details',
        );
      }
      return decoder.convert(stdoutBytes.takeBytes());
    } catch (_) {
      process.kill(ProcessSignal.sigkill);
      rethrow;
    } finally {
      await Future.wait(<Future<void>>[
        stdoutSubscription.cancel(),
        stderrSubscription.cancel(),
      ]);
    }
  }
}

void _extractZipArchiveSync({
  required String archivePath,
  required String targetDirectoryPath,
  required int maxFiles,
  required int maxUncompressedBytes,
}) {
  final targetDirectory = Directory(targetDirectoryPath);
  targetDirectory.createSync(recursive: true);

  final directoryPaths = <String>{targetDirectory.path};
  final filePaths = <String>[];

  final inputStream = InputFileStream(archivePath);
  try {
    // Pre-scan the central directory without creating ZipFile readers so
    // symlink entries, unsafe paths, and quota bombs are rejected before
    // ZipDecoder ever calls readBytes() on an entry body.
    final preScanDirectory = ZipDirectory();
    var preScanFileCount = 0;
    var preScanTotalBytes = 0;
    for (final header in preScanDirectory.headers(
      inputStream,
      verify: true,
      files: false,
    )) {
      final unixMode =
          (header.externalFileAttributes >> 16) & _unixFileTypeMask;
      if (unixMode == _unixSymlinkMode) {
        throw ForbiddenError(
          'Blocked symlink entry in ZIP: ${header.filename}',
        );
      }

      ArchiveExtractor.validateEntryPath(header.filename);

      final isDirectory =
          header.filename.endsWith('/') ||
          header.filename.endsWith(r'\') ||
          (header.versionMadeBy >> 8 == 0 &&
              (header.externalFileAttributes & 0x10) != 0) ||
          (header.versionMadeBy >> 8 == 3 && unixMode == 0x4000);
      if (isDirectory) {
        continue;
      }

      preScanFileCount += 1;
      if (preScanFileCount > maxFiles) {
        throw UpstreamError(
          'Archive exceeds maximum file count limit ($maxFiles).',
        );
      }
      if (header.uncompressedSize < 0 ||
          header.uncompressedSize > maxUncompressedBytes - preScanTotalBytes) {
        throw const UpstreamError(
          'Archive exceeds cumulative uncompressed size quota.',
        );
      }
      preScanTotalBytes += header.uncompressedSize;
    }

    inputStream.setPosition(0);
    final decoder = ZipDecoder();
    final archive = decoder.decodeStream(inputStream, verify: true);

    var fileCount = 0;
    var totalBytes = 0;

    for (final entry in archive.files) {
      if (entry.isSymbolicLink ||
          entry.isHardLink ||
          (entry.mode & _unixFileTypeMask) == _unixSymlinkMode) {
        throw ForbiddenError('Blocked link entry in ZIP: ${entry.name}');
      }

      final safeRelativePath = ArchiveExtractor.validateEntryPath(entry.name);
      final destinationPath = resolvePathWithinRoot(
        targetDirectory,
        safeRelativePath,
      );

      final isDirectory =
          entry.isDirectory ||
          entry.name.endsWith('/') ||
          entry.name.endsWith(r'\');
      if (isDirectory) {
        final directory = Directory(destinationPath);
        directory.createSync(recursive: true);
        directoryPaths.add(directory.path);
        continue;
      }

      fileCount += 1;
      if (fileCount > maxFiles) {
        throw UpstreamError(
          'Archive exceeds maximum file count limit ($maxFiles).',
        );
      }
      if (entry.size > maxUncompressedBytes) {
        throw const UpstreamError(
          'Archive entry exceeds uncompressed size quota.',
        );
      }

      final destinationFile = File(destinationPath);
      if (!destinationFile.parent.existsSync()) {
        destinationFile.parent.createSync(recursive: true);
        directoryPaths.add(destinationFile.parent.path);
      }

      final innerOutput = OutputFileStream(destinationFile.path);
      final quotaOutput = _QuotaCountingOutputStream(
        innerOutput,
        remainingBytes: maxUncompressedBytes - totalBytes,
      );
      try {
        entry.writeContent(quotaOutput);
        quotaOutput.closeSync();
        totalBytes += quotaOutput.bytesWritten;
        filePaths.add(destinationFile.path);
      } catch (_) {
        quotaOutput.closeSync();
        if (destinationFile.existsSync()) {
          try {
            destinationFile.deleteSync();
          } on FileSystemException {
            // Best-effort cleanup of partial file.
          }
        }
        rethrow;
      }
    }

    applyBatchContainerPermissions(
      directoryPaths.toList(growable: false),
      mode: containerDirectoryMode,
    );
    applyBatchContainerPermissions(filePaths, mode: containerFileMode);
  } on ArchiveException catch (error) {
    throw UpstreamError('Failed to decode ZIP archive: ${error.message}');
  } finally {
    inputStream.closeSync();
  }
}

void _verifyExtractedTreeSync({
  required String targetDirectoryPath,
  required int maxFiles,
  required int maxUncompressedBytes,
}) {
  final targetDirectory = Directory(targetDirectoryPath);
  final canonicalRoot = path.normalize(
    targetDirectory.resolveSymbolicLinksSync(),
  );
  final separator = path.separator;
  final rootPrefix = canonicalRoot.endsWith(separator)
      ? canonicalRoot
      : '$canonicalRoot$separator';

  final directoryPaths = <String>[targetDirectory.path];
  final filePaths = <String>[];
  var fileCount = 0;
  var totalBytes = 0;

  for (final entity in targetDirectory.listSync(
    recursive: true,
    followLinks: false,
  )) {
    final entityType = FileSystemEntity.typeSync(
      entity.path,
      followLinks: false,
    );
    if (entityType == FileSystemEntityType.link) {
      _deleteEntityQuietly(entity);
      throw ForbiddenError(
        'Blocked extracted symlink: ${path.basename(entity.path)}',
      );
    }
    if (entityType != FileSystemEntityType.directory &&
        entityType != FileSystemEntityType.file) {
      _deleteEntityQuietly(entity);
      throw ForbiddenError(
        'Blocked non-regular extracted entry: ${path.basename(entity.path)}',
      );
    }

    final resolved = path.normalize(entity.resolveSymbolicLinksSync());
    if (resolved != canonicalRoot && !resolved.startsWith(rootPrefix)) {
      throw ForbiddenError(
        'Extracted entry escapes target directory: ${path.basename(entity.path)}',
      );
    }

    if (entityType == FileSystemEntityType.directory) {
      directoryPaths.add(entity.path);
    } else {
      fileCount += 1;
      if (fileCount > maxFiles) {
        throw UpstreamError(
          'Extracted archive exceeds maximum file count limit ($maxFiles).',
        );
      }
      final fileSize = File(entity.path).lengthSync();
      totalBytes += fileSize;
      if (totalBytes > maxUncompressedBytes) {
        throw const UpstreamError(
          'Extracted archive exceeds cumulative uncompressed size quota.',
        );
      }
      filePaths.add(entity.path);
    }
  }

  if (!Platform.isWindows) {
    _rejectHardlinksInBatches(filePaths);
  }
  applyBatchContainerPermissions(directoryPaths, mode: containerDirectoryMode);
  applyBatchContainerPermissions(filePaths, mode: containerFileMode);
}

void _rejectHardlinksInBatches(List<String> filePaths) {
  for (var start = 0; start < filePaths.length; start += _statBatchSize) {
    final end = start + _statBatchSize < filePaths.length
        ? start + _statBatchSize
        : filePaths.length;
    final chunk = filePaths.sublist(start, end);
    final arguments = Platform.isMacOS
        ? <String>['-f', '%l', '--', ...chunk]
        : <String>['-c', '%h', '--', ...chunk];
    var batchSucceeded = false;
    try {
      final result = Process.runSync('stat', arguments);
      if (result.exitCode == 0) {
        final lines = (result.stdout as String)
            .split(RegExp(r'\r?\n'))
            .where((line) => line.trim().isNotEmpty)
            .toList(growable: false);
        if (lines.length == chunk.length) {
          batchSucceeded = true;
          for (var index = 0; index < chunk.length; index++) {
            final linkCount = int.tryParse(lines[index].trim());
            if (linkCount != null && linkCount > 1) {
              _deleteEntityQuietly(File(chunk[index]));
              throw ForbiddenError(
                'Blocked extracted hardlink: ${path.basename(chunk[index])}',
              );
            }
          }
        }
      }
    } on ProcessException {
      // Fall back to per-file stat below.
    }

    if (!batchSucceeded) {
      for (final filePath in chunk) {
        final linkCount = _readPosixLinkCount(filePath);
        if (linkCount != null && linkCount > 1) {
          _deleteEntityQuietly(File(filePath));
          throw ForbiddenError(
            'Blocked extracted hardlink: ${path.basename(filePath)}',
          );
        }
      }
    }
  }
}

int? _readPosixLinkCount(String filePath) {
  final arguments = Platform.isMacOS
      ? <String>['-f', '%l', '--', filePath]
      : <String>['-c', '%h', '--', filePath];
  try {
    final result = Process.runSync('stat', arguments);
    if (result.exitCode != 0) {
      return null;
    }
    return int.tryParse((result.stdout as String).trim());
  } on ProcessException {
    return null;
  }
}

void _deleteEntityQuietly(FileSystemEntity entity) {
  try {
    entity.deleteSync();
  } on FileSystemException {
    // Best-effort cleanup.
  }
}

final class _QuotaCountingOutputStream extends OutputStream {
  _QuotaCountingOutputStream(this._inner, {required this.remainingBytes})
    : super(byteOrder: _inner.byteOrder);

  final OutputFileStream _inner;
  final int remainingBytes;
  int bytesWritten = 0;

  void _record(int count) {
    bytesWritten += count;
    if (bytesWritten > remainingBytes) {
      throw const UpstreamError(
        'Archive exceeds cumulative uncompressed size quota.',
      );
    }
  }

  @override
  bool get isOpen => _inner.isOpen;

  @override
  int get length => _inner.length;

  @override
  void clear() {
    _inner.clear();
  }

  @override
  void flush() {
    _inner.flush();
  }

  @override
  Future<void> close() => _inner.close();

  @override
  void closeSync() {
    _inner.closeSync();
  }

  @override
  void writeByte(int value) {
    _record(1);
    _inner.writeByte(value);
  }

  @override
  void writeBytes(List<int> bytes, {int? length}) {
    final writeLength = length ?? bytes.length;
    _record(writeLength);
    _inner.writeBytes(bytes, length: length);
  }

  @override
  void writeRange(Uint8List bytes, int start, int end) {
    _record(end - start);
    _inner.writeRange(bytes, start, end);
  }

  @override
  void writeStream(InputStream stream) {
    _record(stream.length);
    _inner.writeStream(stream);
  }

  @override
  void writeBackReference(int distance, int count) {
    _record(count);
    _inner.writeBackReference(distance, count);
  }

  @override
  Uint8List subset(int start, [int? end]) => _inner.subset(start, end);
}
