import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:path/path.dart' as path_package;
import 'package:uniseerr_foundation/uniseerr_foundation.dart';

import 'dlsite_models.dart';

const int _maximumRawCookiePayloadBytes = 256 * 1024;
const int _maximumCookieCount = 100;
const int _maximumCookieNameLength = 128;
const int _maximumCookieValueLength = 4096;

final RegExp _cookieNamePattern = RegExp(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$");
final RegExp _cookieValuePattern = RegExp(r'^[\x21-\x3a\x3c-\x7e]+$');
final RegExp _domainLabelPattern = RegExp(
  r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$',
);

/// Returns the normalized domain if [rawDomain] is `dlsite.com` or a subdomain
/// of `dlsite.com`, or `null` otherwise.
String? normalizeDLsiteCookieDomain(String rawDomain) {
  var candidate = rawDomain.trim().toLowerCase();
  if (candidate.startsWith('.')) {
    candidate = candidate.substring(1);
  }
  if (candidate.isEmpty ||
      candidate.endsWith('.') ||
      !_domainLabelPattern.hasMatch(candidate)) {
    return null;
  }
  if (candidate == 'dlsite.com' || candidate.endsWith('.dlsite.com')) {
    return candidate;
  }
  return null;
}

/// Filters [cookies] strictly to valid, non-empty, non-expired entries whose
/// domain is `dlsite.com` or ends with `.dlsite.com`.
List<DLsiteCookie> filterValidDLsiteCookies(
  Iterable<DLsiteCookie> cookies, {
  DateTime? now,
}) {
  final referenceTime = (now ?? DateTime.now()).toUtc();
  final filtered = <DLsiteCookie>[];
  for (final cookie in cookies) {
    final normalized = _normalizeValidCookie(cookie, referenceTime);
    if (normalized != null) {
      filtered.add(normalized);
      if (filtered.length >= _maximumCookieCount) {
        break;
      }
    }
  }
  return List<DLsiteCookie>.unmodifiable(filtered);
}

/// Parses browser cookie exports (JSON array, Netscape `cookies.txt`, or raw
/// `Cookie:` header) and strictly filters to non-empty, non-expired
/// `dlsite.com` / `*.dlsite.com` cookies.
///
/// Cookie values are never included in thrown error messages.
List<DLsiteCookie> parseCookieHeaderOrNetscapeOrJson(
  String rawInput, {
  DateTime Function()? clock,
}) {
  final encodedLength = utf8.encode(rawInput).length;
  if (encodedLength > _maximumRawCookiePayloadBytes) {
    throw const ValidationError('DLsite cookie payload exceeds maximum size.');
  }
  final trimmed = rawInput.trim();
  if (trimmed.isEmpty) {
    return const <DLsiteCookie>[];
  }

  final referenceTime = (clock ?? DateTime.now)().toUtc();
  final List<DLsiteCookie> parsed;
  if (trimmed.startsWith('[')) {
    parsed = _parseJsonCookieArray(trimmed);
  } else if (_looksLikeNetscapeCookies(trimmed)) {
    parsed = _parseNetscapeCookies(trimmed);
  } else {
    parsed = _parseCookieHeader(trimmed);
  }
  return filterValidDLsiteCookies(parsed, now: referenceTime);
}

bool _looksLikeNetscapeCookies(String input) {
  for (final line in const LineSplitter().convert(input)) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) {
      continue;
    }
    if (trimmed.startsWith('# Netscape HTTP Cookie File') ||
        trimmed.startsWith('#HttpOnly_')) {
      return true;
    }
    if (!trimmed.startsWith('#') && line.split('\t').length >= 7) {
      return true;
    }
  }
  return false;
}

List<DLsiteCookie> _parseJsonCookieArray(String input) {
  final Object? decoded;
  try {
    decoded = jsonDecode(input);
  } on FormatException {
    throw const ValidationError('Invalid JSON in DLsite cookie export.');
  }
  if (decoded is! List) {
    throw const ValidationError('DLsite cookie JSON export must be an array.');
  }

  final cookies = <DLsiteCookie>[];
  for (final entry in decoded) {
    if (entry is! Map) {
      continue;
    }
    final name = entry['name'];
    final value = entry['value'];
    final domain = entry['domain'];
    if (name is! String || value is! String || domain is! String) {
      continue;
    }
    final rawPath = entry['path'];
    final rawSecure = entry['secure'];
    final rawHttpOnly = entry['httpOnly'];
    final isSession = entry['session'] == true;
    final DateTime? expiresAt;
    if (isSession) {
      expiresAt = null;
    } else {
      try {
        expiresAt = _parseExpiration(
          entry['expirationDate'] ?? entry['expiresAt'] ?? entry['expires'],
        );
      } on FormatException {
        // Fail closed when an explicit expiration timestamp is invalid or
        // outside Dart's supported DateTime range instead of promoting the
        // cookie to a non-expiring session cookie.
        continue;
      }
    }
    cookies.add(
      DLsiteCookie(
        name: name,
        value: value,
        domain: domain,
        path: rawPath is String && rawPath.trim().isNotEmpty
            ? rawPath.trim()
            : '/',
        expiresAt: expiresAt,
        secure: rawSecure is bool ? rawSecure : true,
        httpOnly: rawHttpOnly is bool ? rawHttpOnly : false,
      ),
    );
  }
  return cookies;
}

List<DLsiteCookie> _parseNetscapeCookies(String input) {
  final cookies = <DLsiteCookie>[];
  for (final rawLine in const LineSplitter().convert(input)) {
    final trimmed = rawLine.trim();
    if (trimmed.isEmpty) {
      continue;
    }
    var line = rawLine;
    var httpOnly = false;
    if (trimmed.startsWith('#HttpOnly_')) {
      httpOnly = true;
      line = trimmed.substring('#HttpOnly_'.length);
    } else if (trimmed.startsWith('#')) {
      continue;
    }
    final fields = line.split('\t');
    if (fields.length < 7) {
      continue;
    }
    final domain = fields[0].trim();
    final path = fields[2].trim();
    final secure = fields[3].trim().toUpperCase() == 'TRUE';
    final rawExpiration = fields[4].trim();
    final name = fields[5].trim();
    final value = fields.sublist(6).join('\t').trim();
    final DateTime? expiresAt;
    try {
      expiresAt = _parseNetscapeExpiration(rawExpiration);
    } on FormatException {
      // Fail closed on invalid or out-of-range expiration timestamps.
      continue;
    }
    cookies.add(
      DLsiteCookie(
        name: name,
        value: value,
        domain: domain,
        path: path.isNotEmpty ? path : '/',
        expiresAt: expiresAt,
        secure: secure,
        httpOnly: httpOnly,
      ),
    );
  }
  return cookies;
}

List<DLsiteCookie> _parseCookieHeader(String input) {
  if (input.contains('\r') || input.contains('\n') || input.contains('\x00')) {
    throw const ValidationError(
      'DLsite Cookie header contains invalid control characters.',
    );
  }
  var headerBody = input;
  if (headerBody.length >= 7 &&
      headerBody.substring(0, 7).toLowerCase() == 'cookie:') {
    headerBody = headerBody.substring(7).trim();
  }
  final cookies = <DLsiteCookie>[];
  for (final segment in headerBody.split(';')) {
    final separatorIndex = segment.indexOf('=');
    if (separatorIndex <= 0) {
      continue;
    }
    final name = segment.substring(0, separatorIndex).trim();
    final value = segment.substring(separatorIndex + 1).trim();
    if (name.isEmpty || value.isEmpty) {
      continue;
    }
    cookies.add(
      DLsiteCookie(
        name: name,
        value: value,
        domain: 'dlsite.com',
        path: '/',
        secure: true,
        httpOnly: false,
      ),
    );
  }
  return cookies;
}

DateTime? _parseExpiration(Object? rawExpiration) {
  if (rawExpiration == null) {
    return null;
  }
  if (rawExpiration is num) {
    if (!rawExpiration.isFinite) {
      throw const FormatException('Cookie expiration is not finite.');
    }
    if (rawExpiration == 0) {
      return null;
    }
    if (rawExpiration < 0) {
      throw const FormatException('Cookie expiration is negative.');
    }
    // Treat values above year 3000 in seconds as millisecond timestamps.
    final parsed = rawExpiration > 32503680000
        ? tryDateTimeFromEpochMilliseconds(rawExpiration)
        : tryDateTimeFromEpochSeconds(rawExpiration);
    if (parsed == null) {
      throw const FormatException('Cookie expiration is out of range.');
    }
    return parsed;
  }
  if (rawExpiration is String) {
    final cleaned = rawExpiration.trim();
    if (cleaned.isEmpty) {
      return null;
    }
    final numeric = num.tryParse(cleaned);
    if (numeric != null) {
      return _parseExpiration(numeric);
    }
    final parsed = DateTime.tryParse(cleaned)?.toUtc();
    if (parsed == null) {
      throw const FormatException('Cookie expiration string is invalid.');
    }
    return parsed;
  }
  throw const FormatException('Unsupported cookie expiration type.');
}

DateTime? _parseNetscapeExpiration(String rawExpiration) {
  if (rawExpiration.isEmpty || rawExpiration == '0') {
    return null;
  }
  final seconds = int.tryParse(rawExpiration);
  if (seconds == null || seconds < 0) {
    throw const FormatException('Netscape cookie expiration is invalid.');
  }
  final parsed = tryDateTimeFromEpochSeconds(seconds);
  if (parsed == null) {
    throw const FormatException('Netscape cookie expiration is out of range.');
  }
  return parsed;
}

DLsiteCookie? _normalizeValidCookie(DLsiteCookie cookie, DateTime now) {
  final normalizedDomain = normalizeDLsiteCookieDomain(cookie.domain);
  if (normalizedDomain == null) {
    return null;
  }
  final name = cookie.name.trim();
  final value = cookie.value.trim();
  if (name.isEmpty ||
      name.length > _maximumCookieNameLength ||
      !_cookieNamePattern.hasMatch(name)) {
    return null;
  }
  if (value.isEmpty ||
      value.length > _maximumCookieValueLength ||
      !_cookieValuePattern.hasMatch(value)) {
    return null;
  }
  if (cookie.isExpired(now)) {
    return null;
  }
  final path = cookie.path.trim();
  final normalizedPath =
      path.startsWith('/') && !_containsControlCharacters(path) ? path : '/';
  return DLsiteCookie(
    name: name,
    value: value,
    domain: normalizedDomain,
    path: normalizedPath,
    expiresAt: cookie.expiresAt?.toUtc(),
    secure: cookie.secure,
    httpOnly: cookie.httpOnly,
  );
}

bool _containsControlCharacters(String value) {
  for (var index = 0; index < value.length; index++) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit < 0x20 || codeUnit == 0x7f) {
      return true;
    }
  }
  return false;
}

/// Per-user isolated `0600` JSON cookie file storage with atomic writes.
///
/// On POSIX systems, the temporary file is created empty and locked down to
/// `0600` before any cookie payload is written, then atomically renamed onto
/// the target path so secrets never exist on disk with world-readable bits.
class DLsiteCookieStore {
  DLsiteCookieStore(this.file, {DateTime Function()? clock})
    : _clock = clock ?? DateTime.now;

  final File file;
  final DateTime Function() _clock;
  static final Random _random = Random.secure();

  static final String _privateModeOctal = privateFileMode
      .toRadixString(8)
      .padLeft(4, '0');

  /// Atomically filters and writes [cookies] to [file] with `0600` mode on
  /// POSIX platforms without blocking the event loop.
  Future<void> save(List<DLsiteCookie> cookies) async {
    await _rejectSymlinksAsync();
    final payload = _encodeCookiePayload(cookies);
    final parentDirectory = file.parent;
    if (!await parentDirectory.exists()) {
      await parentDirectory.create(recursive: true);
    }
    final temporaryFile = _createTemporaryFile(parentDirectory);

    try {
      // Create empty file first and restrict permissions before writing any
      // secret bytes so no 0644 secret exposure window occurs.
      await temporaryFile.create(exclusive: true);
      if (!Platform.isWindows) {
        final chmodResult = await Process.run('chmod', <String>[
          _privateModeOctal,
          '--',
          temporaryFile.path,
        ]);
        if (chmodResult.exitCode != 0) {
          throw const FileSystemException(
            'Failed to set 0600 permissions on DLsite cookie temporary file.',
          );
        }
      }
      final handle = await temporaryFile.open(mode: FileMode.writeOnly);
      try {
        await handle.writeString(payload);
        await handle.flush();
      } finally {
        await handle.close();
      }
      await temporaryFile.rename(file.path);
    } on Object {
      if (await temporaryFile.exists()) {
        try {
          await temporaryFile.delete();
        } on FileSystemException {
          // Best-effort cleanup of failed temporary file.
        }
      }
      rethrow;
    }
  }

  /// Synchronous variant of [save].
  void saveSync(List<DLsiteCookie> cookies) {
    _rejectSymlinks();
    final payload = _encodeCookiePayload(cookies);

    final parentDirectory = file.parent;
    if (!parentDirectory.existsSync()) {
      parentDirectory.createSync(recursive: true);
    }
    final temporaryFile = _createTemporaryFile(parentDirectory);

    try {
      // Create empty file first and restrict permissions before writing any
      // secret bytes so no 0644 secret exposure window occurs.
      temporaryFile.createSync(exclusive: true);
      if (!Platform.isWindows) {
        final chmodResult = Process.runSync('chmod', <String>[
          _privateModeOctal,
          '--',
          temporaryFile.path,
        ]);
        if (chmodResult.exitCode != 0) {
          throw const FileSystemException(
            'Failed to set 0600 permissions on DLsite cookie temporary file.',
          );
        }
      }
      final handle = temporaryFile.openSync(mode: FileMode.writeOnly);
      try {
        handle.writeStringSync(payload);
        handle.flushSync();
      } finally {
        handle.closeSync();
      }
      temporaryFile.renameSync(file.path);
    } on Object {
      if (temporaryFile.existsSync()) {
        try {
          temporaryFile.deleteSync();
        } on FileSystemException {
          // Best-effort cleanup of failed temporary file.
        }
      }
      rethrow;
    }
  }

  /// Loads and re-filters persisted cookies from [file] asynchronously.
  ///
  /// Returns an empty list if [file] does not exist, is a symlink, or cannot
  /// be parsed cleanly.
  Future<List<DLsiteCookie>> load() async {
    if (await _isSymlinkAsync(file.parent.path) ||
        await _isSymlinkAsync(file.path)) {
      return const <DLsiteCookie>[];
    }
    if (!await file.exists()) {
      return const <DLsiteCookie>[];
    }
    final stat = await file.stat();
    if (stat.type != FileSystemEntityType.file ||
        stat.size > _maximumRawCookiePayloadBytes * 2) {
      return const <DLsiteCookie>[];
    }
    final String rawContent;
    try {
      rawContent = await file.readAsString();
    } on Object {
      return const <DLsiteCookie>[];
    }
    return _decodeStoredCookies(rawContent);
  }

  /// Synchronous variant of [load].
  List<DLsiteCookie> loadSync() {
    if (_isSymlink(file.parent.path) || _isSymlink(file.path)) {
      return const <DLsiteCookie>[];
    }
    if (!file.existsSync()) {
      return const <DLsiteCookie>[];
    }
    final stat = file.statSync();
    if (stat.type != FileSystemEntityType.file ||
        stat.size > _maximumRawCookiePayloadBytes * 2) {
      return const <DLsiteCookie>[];
    }
    final String rawContent;
    try {
      rawContent = file.readAsStringSync();
    } on Object {
      return const <DLsiteCookie>[];
    }
    return _decodeStoredCookies(rawContent);
  }

  /// Deletes the persisted cookie file asynchronously if present.
  Future<void> clear() async {
    if (await _isSymlinkAsync(file.path) || await file.exists()) {
      await file.delete();
    }
  }

  /// Synchronous variant of [clear].
  void clearSync() {
    if (_isSymlink(file.path) || file.existsSync()) {
      file.deleteSync();
    }
  }

  /// Registers every cookie value in [cookies] with [redactor].
  void registerWithRedactor(
    SecretRedactor redactor,
    Iterable<DLsiteCookie> cookies,
  ) {
    for (final cookie in cookies) {
      redactor.register(cookie.value);
    }
  }

  String _encodeCookiePayload(List<DLsiteCookie> cookies) {
    final filtered = filterValidDLsiteCookies(cookies, now: _clock());
    return jsonEncode(<String, Object?>{
      'version': 1,
      'cookies': filtered.map((cookie) => cookie.toJson()).toList(),
    });
  }

  List<DLsiteCookie> _decodeStoredCookies(String rawContent) {
    final Object? decoded;
    try {
      decoded = jsonDecode(rawContent);
    } on Object {
      return const <DLsiteCookie>[];
    }
    final List<Object?>? rawCookies;
    if (decoded is Map && decoded['cookies'] is List) {
      rawCookies = decoded['cookies'] as List<Object?>;
    } else if (decoded is List) {
      rawCookies = decoded;
    } else {
      return const <DLsiteCookie>[];
    }

    final cookies = <DLsiteCookie>[];
    for (final entry in rawCookies) {
      if (entry is Map) {
        try {
          final typed = <String, Object?>{
            for (final item in entry.entries)
              if (item.key is String) item.key as String: item.value,
          };
          cookies.add(DLsiteCookie.fromJson(typed));
        } on FormatException {
          continue;
        } on ArgumentError {
          continue;
        }
      }
    }
    return filterValidDLsiteCookies(cookies, now: _clock());
  }

  File _createTemporaryFile(Directory parentDirectory) {
    final randomHex = List<String>.generate(
      8,
      (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    final temporaryPath = path_package.join(
      parentDirectory.path,
      '.${path_package.basename(file.path)}.$randomHex.tmp',
    );
    return File(temporaryPath);
  }

  Future<void> _rejectSymlinksAsync() async {
    if (await _isSymlinkAsync(file.parent.path) ||
        await _isSymlinkAsync(file.path)) {
      throw const ValidationError(
        'Refusing to write DLsite session cookies through a symlink.',
      );
    }
  }

  void _rejectSymlinks() {
    if (_isSymlink(file.parent.path) || _isSymlink(file.path)) {
      throw const ValidationError(
        'Refusing to write DLsite session cookies through a symlink.',
      );
    }
  }

  static Future<bool> _isSymlinkAsync(String entityPath) async =>
      await FileSystemEntity.type(entityPath, followLinks: false) ==
      FileSystemEntityType.link;

  static bool _isSymlink(String entityPath) =>
      FileSystemEntity.typeSync(entityPath, followLinks: false) ==
      FileSystemEntityType.link;

  @override
  String toString() => 'DLsiteCookieStore(${file.path})';
}
