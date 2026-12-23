import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:http/http.dart' as http;
import 'package:path/path.dart' as path_package;
import 'package:uniseerr_foundation/uniseerr_foundation.dart';

import 'dlsite_cookie_store.dart';
import 'dlsite_models.dart';

final RegExp _domainLabelPattern = RegExp(
  r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$',
);
final RegExp _integerPattern = RegExp(r'^-?\d+$');

const Set<int> _redirectStatusCodes = <int>{301, 302, 303, 307, 308};
const Set<String> _dlsiteHosts = <String>{'dlsite.com'};
const Set<String> _dlsiteImageHosts = <String>{'dlsite.com', 'dlsite.jp'};

/// Cohesive HTTP session collaborator handling DLsite URL checks, cookie
/// scoping/expiry/redaction, geo-block fallback, and verified CDN streaming.
class DLsiteHttpSession {
  DLsiteHttpSession({
    required this.httpClient,
    this.jpProxyClient,
    SecretRedactor? secretRedactor,
    DateTime Function()? clock,
    this.maxDownloadBytes = defaultMaxDownloadBytes,
  }) : secretRedactor = secretRedactor ?? SecretRedactor(),
       clock = clock ?? DateTime.now {
    if (maxDownloadBytes <= 0) {
      throw ArgumentError.value(
        maxDownloadBytes,
        'maxDownloadBytes',
        'Must be > 0.',
      );
    }
  }

  static const String playReferer = 'https://play.dlsite.com/';
  static const int defaultMaxDownloadBytes = 10 * 1024 * 1024 * 1024;
  static const int maxHtmlPageBytes = 2 * 1024 * 1024;
  static const int maxRedirects = 5;

  static final Random _random = Random.secure();
  static final String _directoryModeOctal = containerDirectoryMode
      .toRadixString(8)
      .padLeft(4, '0');
  static final String _fileModeOctal = containerFileMode
      .toRadixString(8)
      .padLeft(4, '0');

  final http.Client httpClient;
  final http.Client? jpProxyClient;
  final SecretRedactor secretRedactor;
  final DateTime Function() clock;
  final int maxDownloadBytes;

  /// Validates that [rawUrl] is an HTTPS URL hosted on `dlsite.com` or a
  /// subdomain of `dlsite.com`.
  ///
  /// Throws [ForbiddenError] if validation fails.
  static Uri validateDlsiteCookieUrl(String rawUrl) {
    final validated = validatePublicHttpUrl(
      rawUrl.trim(),
      httpsOnly: true,
      allowedHosts: _dlsiteHosts,
    );
    if (validated == null) {
      throw const ForbiddenError(
        'Refusing to access untrusted URL outside https://*.dlsite.com.',
      );
    }
    return validated;
  }

  /// Resolves [location] against [currentUrl], mapping malformed values to
  /// [ForbiddenError].
  static Uri resolveRedirectUrl(Uri currentUrl, String location) {
    try {
      return currentUrl.resolve(location.trim());
    } on FormatException {
      throw const ForbiddenError('DLsite redirect target URL is malformed.');
    } on ArgumentError {
      throw const ForbiddenError('DLsite redirect target URL is malformed.');
    }
  }

  static bool isRedirectStatusCode(int statusCode) =>
      _redirectStatusCodes.contains(statusCode);

  static bool isDlsiteHost(String host) {
    final normalized = _normalizeHost(host);
    return normalized == 'dlsite.com' || normalized.endsWith('.dlsite.com');
  }

  /// Returns `true` for verified DLsite / CloudFront CDN hostnames (`dlsite.com`,
  /// `*.dlsite.com`, and `*.cloudfront.net`).
  static bool isVerifiedCloudFrontHost(String host) {
    final normalized = _normalizeHost(host);
    return isDlsiteHost(normalized) || normalized.endsWith('.cloudfront.net');
  }

  static bool isLoginRedirectUrl(Uri url) {
    final host = _normalizeHost(url.host);
    final lowerPath = url.path.toLowerCase();
    return host == 'login.dlsite.com' ||
        (host.endsWith('.dlsite.com') && lowerPath.startsWith('/login'));
  }

  static bool isGeoRestrictedUrl(Uri url) =>
      url.path.toLowerCase().contains('restricted-access-notice');

  static String? normalizeCoverUrl(Object? rawCover) {
    if (rawCover is! String) {
      return null;
    }
    var cleaned = rawCover.trim();
    if (cleaned.isEmpty) {
      return null;
    }
    if (cleaned.startsWith('//')) {
      cleaned = 'https:$cleaned';
    }
    final validated = validatePublicHttpUrl(
      cleaned,
      httpsOnly: true,
      allowedHosts: _dlsiteImageHosts,
    );
    return validated?.toString();
  }

  /// Filters [cookies], registers every cookie value with [secretRedactor],
  /// and throws [UnauthorizedError] if no valid non-expired cookies remain.
  List<DLsiteCookie> prepareAuthorizedCookies(List<DLsiteCookie> cookies) {
    final filtered = filterValidDLsiteCookies(cookies, now: clock());
    if (filtered.isEmpty) {
      throw const UnauthorizedError(
        'No valid, non-expired dlsite.com session cookies provided.',
      );
    }
    for (final cookie in filtered) {
      secretRedactor.register(cookie.value);
    }
    return filtered;
  }

  /// Creates a [DLsiteCookieJar] seeded with [cookies].
  DLsiteCookieJar createCookieJar(
    Iterable<DLsiteCookie> cookies, {
    bool addAdultChecked = false,
  }) {
    final jar = DLsiteCookieJar(secretRedactor, clock: clock)..seed(cookies);
    if (addAdultChecked) {
      jar.putIfAbsent('adultchecked', '1', domain: 'dlsite.com');
    }
    return jar;
  }

  /// Cancels an unwanted HTTP response stream without downloading its body.
  Future<void> discardStream(Stream<List<int>> stream) async {
    try {
      await stream
          .listen((_) {}, onError: (Object _) {}, cancelOnError: true)
          .cancel();
    } on Object {
      // Ignore cancellation errors on discarded streams.
    }
  }

  /// Sends a request built by [requestFactory], retrying once through
  /// [jpProxyClient] if the initial response is a geo-restriction redirect.
  Future<http.StreamedResponse> sendWithOptionalProxyFallback(
    http.BaseRequest Function() requestFactory,
  ) async {
    final firstResponse = await httpClient.send(requestFactory());
    final location = firstResponse.headers['location'] ?? '';
    final isGeoRedirect = location.toLowerCase().contains(
      'restricted-access-notice',
    );
    if (isGeoRedirect && jpProxyClient != null) {
      await discardStream(firstResponse.stream);
      return jpProxyClient!.send(requestFactory());
    }
    return firstResponse;
  }

  /// Reads up to [maxBytes] from [response], failing closed on oversized
  /// responses.
  Future<List<int>> readBoundedBytes(
    http.StreamedResponse response,
    int maxBytes,
  ) async {
    final declaredLength = response.contentLength;
    if (declaredLength != null && declaredLength > maxBytes) {
      await discardStream(response.stream);
      throw UpstreamError(
        'DLsite response exceeded maximum allowed size of $maxBytes bytes.',
      );
    }
    final collected = <int>[];
    await for (final chunk in response.stream) {
      if (collected.length + chunk.length > maxBytes) {
        throw UpstreamError(
          'DLsite response exceeded maximum allowed size of $maxBytes bytes.',
        );
      }
      collected.addAll(chunk);
    }
    return collected;
  }

  /// Streams [url] into [destination], enforcing [effectiveMaxBytes], stripping
  /// session cookies when leaving `dlsite.com`, and forwarding CloudFront
  /// signed cookies only to verified CDN hosts or explicit matching `Domain`
  /// attributes.
  Future<int> streamDownloadWithRedirects({
    required Uri initialUrl,
    required File destination,
    required List<DLsiteCookie> initialSessionCookies,
    required int effectiveMaxBytes,
  }) async {
    if (await _isSymlinkAsync(destination.parent.path) ||
        await _isSymlinkAsync(destination.path)) {
      throw const ForbiddenError(
        'Refusing to write DLsite download through a symlink.',
      );
    }
    var useProxy = false;
    while (true) {
      final activeClient = useProxy ? jpProxyClient! : httpClient;
      try {
        return await _streamWithClient(
          activeClient,
          initialUrl,
          destination,
          initialSessionCookies,
          effectiveMaxBytes,
        );
      } on GeoRestrictedSignal {
        if (!useProxy && jpProxyClient != null) {
          useProxy = true;
          continue;
        }
        throw const UpstreamError(
          'DLsite download is geo-restricted; configure JP_PROXY_URL.',
          code: 'geo_restricted',
        );
      }
    }
  }

  Future<int> _streamWithClient(
    http.Client client,
    Uri initialUrl,
    File destination,
    List<DLsiteCookie> initialSessionCookies,
    int effectiveMaxBytes,
  ) async {
    var currentUrl = initialUrl;
    final cookieJar = createCookieJar(
      initialSessionCookies,
      addAdultChecked: true,
    );
    String? signedCdnOrigin;
    var redirectCount = 0;

    while (true) {
      if (isGeoRestrictedUrl(currentUrl)) {
        throw const GeoRestrictedSignal();
      }
      if (isLoginRedirectUrl(currentUrl)) {
        throw const UnauthorizedError(
          'DLsite session expired while downloading.',
        );
      }

      final onDlsite = isDlsiteHost(currentUrl.host);
      if (!onDlsite) {
        final currentOrigin = normalizeOrigin(currentUrl.toString());
        if (signedCdnOrigin == null) {
          signedCdnOrigin = currentOrigin;
        } else if (currentOrigin == null || currentOrigin != signedCdnOrigin) {
          cookieJar.clearCloudFrontCookies();
          signedCdnOrigin = currentOrigin;
        }
      }

      final request = http.Request('GET', currentUrl)..followRedirects = false;
      final cookieHeader = onDlsite
          ? cookieJar.headerFor(currentUrl)
          : cookieJar.cloudFrontHeaderFor(currentUrl);
      if (cookieHeader != null) {
        request.headers['cookie'] = cookieHeader;
      }
      final response = await client.send(request);

      if (onDlsite) {
        cookieJar.mergeSetCookies(
          response.headers,
          currentUrl,
          allowCloudFrontForeignDomain: true,
        );
      }

      final location = response.headers['location'];
      if (isRedirectStatusCode(response.statusCode) &&
          location != null &&
          location.trim().isNotEmpty) {
        await discardStream(response.stream);
        redirectCount += 1;
        if (redirectCount > maxRedirects) {
          throw const UpstreamError('Too many redirects during download.');
        }
        final resolved = resolveRedirectUrl(currentUrl, location);
        final validatedTarget = validatePublicHttpUrl(
          resolved.toString(),
          httpsOnly: true,
        );
        if (validatedTarget == null) {
          throw const ForbiddenError(
            'DLsite download redirect target violates HTTPS public URL policy.',
          );
        }
        currentUrl = validatedTarget;
        continue;
      }

      if (response.statusCode == 401) {
        await discardStream(response.stream);
        throw const UnauthorizedError('DLsite rejected download credentials.');
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        await discardStream(response.stream);
        throw UpstreamError(
          'DLsite file download returned HTTP ${response.statusCode}.',
        );
      }
      final declaredLength = response.contentLength;
      if (declaredLength != null && declaredLength > effectiveMaxBytes) {
        await discardStream(response.stream);
        throw UpstreamError(
          'DLsite download exceeded maximum allowed size of '
          '$effectiveMaxBytes bytes.',
        );
      }
      return _writeStreamAtomic(
        response.stream,
        destination,
        effectiveMaxBytes,
      );
    }
  }

  /// Streams potentially multi-gigabyte downloads atomically via a sibling
  /// temporary file so large archives are never buffered in memory.
  Future<int> _writeStreamAtomic(
    Stream<List<int>> stream,
    File destination,
    int maxBytes,
  ) async {
    final parentDirectory = destination.parent;
    if (await _isSymlinkAsync(parentDirectory.path) ||
        await _isSymlinkAsync(destination.path)) {
      await discardStream(stream);
      throw const ForbiddenError(
        'Refusing to write DLsite download through a symlink.',
      );
    }
    if (!await parentDirectory.exists()) {
      await parentDirectory.create(recursive: true);
      await _applyModeAsync(parentDirectory.path, _directoryModeOctal);
    }
    final randomHex = List<String>.generate(
      8,
      (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    final temporaryFile = File(
      path_package.join(
        parentDirectory.path,
        '.${path_package.basename(destination.path)}.$randomHex.part',
      ),
    );
    var createdTemporaryFile = false;
    RandomAccessFile? handle;
    var totalBytes = 0;
    try {
      await temporaryFile.create(exclusive: true);
      createdTemporaryFile = true;
      handle = await temporaryFile.open(mode: FileMode.writeOnly);
      await for (final chunk in stream) {
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          throw UpstreamError(
            'DLsite download exceeded maximum allowed size of $maxBytes bytes.',
          );
        }
        await handle.writeFrom(chunk);
      }
      await handle.flush();
      await handle.close();
      handle = null;
      await _applyModeAsync(temporaryFile.path, _fileModeOctal);
      await temporaryFile.rename(destination.path);
      return totalBytes;
    } on Object {
      if (handle != null) {
        try {
          await handle.close();
        } on Object {
          // Ensure temporary file cleanup still runs when flush/close fails.
        }
      }
      if (createdTemporaryFile && await temporaryFile.exists()) {
        try {
          await temporaryFile.delete();
        } on FileSystemException {
          // Best-effort cleanup of incomplete download.
        }
      }
      rethrow;
    }
  }

  static Future<bool> _isSymlinkAsync(String entityPath) async =>
      await FileSystemEntity.type(entityPath, followLinks: false) ==
      FileSystemEntityType.link;

  Future<void> _applyModeAsync(String targetPath, String octalMode) async {
    if (Platform.isWindows) {
      return;
    }
    try {
      await Process.run('chmod', <String>[octalMode, '--', targetPath]);
    } on ProcessException {
      // Ignore when chmod is unavailable in restricted environments.
    }
  }
}

/// Internal sentinel exception indicating a DLsite geo-restriction response.
final class GeoRestrictedSignal implements Exception {
  const GeoRestrictedSignal();
}

final class _CookieEntry {
  const _CookieEntry({
    required this.cookie,
    required this.hostOnly,
    required this.hasExplicitDomain,
    required this.order,
  });

  final DLsiteCookie cookie;
  final bool hostOnly;
  final bool hasExplicitDomain;
  final int order;
}

/// Domain-, path-, and expiry-aware cookie jar that registers every captured
/// `Set-Cookie` value with [SecretRedactor] and restricts CloudFront signed
/// cookie forwarding to verified CDN hosts or explicit matching `Domain`
/// attributes.
class DLsiteCookieJar {
  DLsiteCookieJar(this._secretRedactor, {DateTime Function()? clock})
    : _clock = clock ?? DateTime.now;

  final SecretRedactor _secretRedactor;
  final DateTime Function() _clock;
  final List<_CookieEntry> _entries = <_CookieEntry>[];
  int _nextOrder = 0;

  /// Seeds [cookies] into the jar and registers every value for redaction.
  void seed(Iterable<DLsiteCookie> cookies) {
    final now = _clock().toUtc();
    for (final cookie in cookies) {
      _secretRedactor.register(cookie.value);
      if (cookie.value.isEmpty || cookie.isExpired(now)) {
        continue;
      }
      _storeEntry(
        cookie,
        hostOnly: false,
        hasExplicitDomain: false,
        sourceHost: _normalizeHost(cookie.domain),
      );
    }
  }

  /// Inserts a cookie only if no live entry with the same [name] exists.
  void putIfAbsent(
    String name,
    String value, {
    required String domain,
    String path = '/',
  }) {
    final now = _clock().toUtc();
    if (_entries.any(
      (entry) => entry.cookie.name == name && !entry.cookie.isExpired(now),
    )) {
      return;
    }
    _secretRedactor.register(value);
    _storeEntry(
      DLsiteCookie(
        name: name,
        value: value,
        domain: _normalizeHost(domain),
        path: path,
        secure: true,
        httpOnly: false,
      ),
      hostOnly: false,
      hasExplicitDomain: false,
      sourceHost: _normalizeHost(domain),
    );
  }

  /// Stores a parsed cookie entry (such as from `/download/sign/cookie` JSON)
  /// and registers its value with [SecretRedactor].
  void setCookie(
    DLsiteCookie cookie, {
    bool hostOnly = false,
    bool hasExplicitDomain = false,
  }) {
    _secretRedactor.register(cookie.value);
    if (cookie.value.isEmpty || cookie.isExpired(_clock().toUtc())) {
      return;
    }
    _storeEntry(
      cookie,
      hostOnly: hostOnly,
      hasExplicitDomain: hasExplicitDomain,
      sourceHost: _normalizeHost(cookie.domain),
    );
  }

  /// Returns a snapshot of all non-expired cookies currently in the jar.
  List<DLsiteCookie> get cookies {
    final now = _clock().toUtc();
    return List<DLsiteCookie>.unmodifiable(
      _entries
          .where((entry) => !entry.cookie.isExpired(now))
          .map((entry) => entry.cookie),
    );
  }

  /// Removes all CloudFront signed cookies from the jar.
  void clearCloudFrontCookies() {
    _entries.removeWhere(
      (entry) => entry.cookie.name.toLowerCase().startsWith('cloudfront-'),
    );
  }

  /// Parses and applies all `Set-Cookie` headers from [headers] received from
  /// [sourceUrl].
  ///
  /// Registers every non-empty cookie value with [SecretRedactor] before
  /// applying domain, path, and expiration rules, and deletes matching stale
  /// cookies when `Max-Age<=0`, an expired `Expires`, or an empty value is
  /// received.
  void mergeSetCookies(
    Map<String, String> headers,
    Uri sourceUrl, {
    bool allowCloudFrontForeignDomain = false,
  }) {
    String? rawSetCookie;
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == 'set-cookie') {
        rawSetCookie = entry.value;
        break;
      }
    }
    if (rawSetCookie == null || rawSetCookie.trim().isEmpty) {
      return;
    }

    final now = _clock().toUtc();
    final sourceHost = _normalizeHost(sourceUrl.host);

    for (final cookieLine in _splitSetCookieHeader(rawSetCookie)) {
      final parts = cookieLine.split(';');
      final firstPart = parts.first.trim();
      final separatorIndex = firstPart.indexOf('=');
      if (separatorIndex <= 0) {
        continue;
      }
      final name = firstPart.substring(0, separatorIndex).trim();
      final value = firstPart.substring(separatorIndex + 1).trim();
      if (name.isEmpty) {
        continue;
      }
      if (value.isNotEmpty) {
        _secretRedactor.register(value);
      }

      String? rawDomain;
      var path = '/';
      var secure = false;
      var httpOnly = false;
      DateTime? expiresAt;
      var hasMaxAge = false;
      var expired = false;

      for (var index = 1; index < parts.length; index++) {
        final attribute = parts[index].trim();
        if (attribute.isEmpty) {
          continue;
        }
        final equalsIndex = attribute.indexOf('=');
        final attributeName =
            (equalsIndex >= 0 ? attribute.substring(0, equalsIndex) : attribute)
                .trim()
                .toLowerCase();
        final attributeValue = equalsIndex >= 0
            ? attribute.substring(equalsIndex + 1).trim()
            : '';

        switch (attributeName) {
          case 'domain':
            if (attributeValue.isNotEmpty) {
              rawDomain = attributeValue;
            }
          case 'path':
            if (attributeValue.startsWith('/') &&
                !_containsControlCharacters(attributeValue)) {
              path = attributeValue;
            }
          case 'secure':
            secure = true;
          case 'httponly':
            httpOnly = true;
          case 'max-age':
            hasMaxAge = true;
            if (!_integerPattern.hasMatch(attributeValue)) {
              continue;
            }
            final seconds = int.tryParse(attributeValue);
            if (seconds == null) {
              if (attributeValue.startsWith('-')) {
                expired = true;
                expiresAt = now;
              } else {
                // Overflowed positive Max-Age: fail closed by rejecting.
                expired = true;
                expiresAt = now;
              }
              continue;
            }
            if (seconds <= 0) {
              expired = true;
              expiresAt = now;
            } else {
              final maxDeltaSeconds =
                  (maxDateTimeMilliseconds - now.millisecondsSinceEpoch) ~/
                  1000;
              if (seconds > maxDeltaSeconds) {
                // Overflowed positive Max-Age: fail closed by rejecting.
                expired = true;
                expiresAt = now;
              } else {
                expired = false;
                expiresAt = DateTime.fromMillisecondsSinceEpoch(
                  now.millisecondsSinceEpoch + (seconds * 1000),
                  isUtc: true,
                );
              }
            }
          case 'expires':
            if (!hasMaxAge && attributeValue.isNotEmpty) {
              final parsed = _tryParseHttpDate(attributeValue);
              if (parsed != null) {
                expiresAt = parsed;
                expired = !parsed.isAfter(now);
              }
            }
        }
      }

      final isCloudFrontCookie = name.toLowerCase().startsWith('cloudfront-');
      final hasExplicitDomain = rawDomain != null;
      final String effectiveDomain;
      final bool hostOnly;

      if (rawDomain != null) {
        final normalizedDomain = _normalizeValidCookieDomain(rawDomain);
        if (normalizedDomain == null) {
          continue;
        }
        if (isCloudFrontCookie && allowCloudFrontForeignDomain) {
          effectiveDomain = normalizedDomain;
          hostOnly = false;
        } else {
          if (normalizeDLsiteCookieDomain(normalizedDomain) == null ||
              !_domainMatches(sourceHost, normalizedDomain)) {
            continue;
          }
          effectiveDomain = normalizedDomain;
          hostOnly = false;
        }
      } else {
        effectiveDomain = sourceHost;
        hostOnly = true;
      }

      if (value.isEmpty || expired) {
        _deleteMatching(
          name: name,
          effectiveDomain: effectiveDomain,
          sourceHost: sourceHost,
          path: path,
          hasExplicitDomain: hasExplicitDomain,
        );
        continue;
      }

      _storeEntry(
        DLsiteCookie(
          name: name,
          value: value,
          domain: effectiveDomain,
          path: path,
          expiresAt: expiresAt,
          secure: secure,
          httpOnly: httpOnly,
        ),
        hostOnly: hostOnly,
        hasExplicitDomain: hasExplicitDomain,
        sourceHost: sourceHost,
      );
    }
  }

  /// Builds the `Cookie` header value for a `dlsite.com` request to [url].
  String? headerFor(Uri url) => _buildHeader(url, cloudFrontOnly: false);

  /// Builds the `Cookie` header value containing only eligible CloudFront
  /// signed cookies for a redirect target [url].
  ///
  /// Cookies without an explicit `Domain` attribute are forwarded only to
  /// `dlsite.com`, `*.dlsite.com`, or `*.cloudfront.net`. Cookies with an
  /// explicit `Domain` attribute are forwarded only when [url]'s host matches
  /// that domain.
  String? cloudFrontHeaderFor(Uri url) =>
      _buildHeader(url, cloudFrontOnly: true);

  String? _buildHeader(Uri url, {required bool cloudFrontOnly}) {
    final now = _clock().toUtc();
    final targetHost = _normalizeHost(url.host);
    final targetPath = url.path.isEmpty ? '/' : url.path;
    final isHttps = url.scheme.toLowerCase() == 'https';

    final matching = <_CookieEntry>[];
    for (final entry in _entries) {
      final cookie = entry.cookie;
      if (cookie.isExpired(now)) {
        continue;
      }
      if (cookie.secure && !isHttps) {
        continue;
      }
      if (!_pathMatches(targetPath, cookie.path)) {
        continue;
      }

      if (cloudFrontOnly) {
        if (!cookie.name.toLowerCase().startsWith('cloudfront-')) {
          continue;
        }
        final allowedHost = entry.hasExplicitDomain
            ? _domainMatches(targetHost, cookie.domain)
            : DLsiteHttpSession.isVerifiedCloudFrontHost(targetHost);
        if (!allowedHost) {
          continue;
        }
      } else {
        final hostMatches = entry.hostOnly
            ? targetHost == cookie.domain
            : _domainMatches(targetHost, cookie.domain);
        if (!hostMatches) {
          continue;
        }
      }
      matching.add(entry);
    }

    if (matching.isEmpty) {
      return null;
    }

    matching.sort((left, right) {
      final pathCompare = right.cookie.path.length.compareTo(
        left.cookie.path.length,
      );
      if (pathCompare != 0) {
        return pathCompare;
      }
      final domainCompare = right.cookie.domain.length.compareTo(
        left.cookie.domain.length,
      );
      if (domainCompare != 0) {
        return domainCompare;
      }
      return right.order.compareTo(left.order);
    });

    final seenNames = <String>{};
    final parts = <String>[];
    for (final entry in matching) {
      if (seenNames.add(entry.cookie.name)) {
        parts.add('${entry.cookie.name}=${entry.cookie.value}');
      }
    }
    return parts.join('; ');
  }

  void _storeEntry(
    DLsiteCookie cookie, {
    required bool hostOnly,
    required bool hasExplicitDomain,
    required String sourceHost,
  }) {
    _entries.removeWhere(
      (entry) =>
          entry.cookie.name == cookie.name &&
          entry.cookie.domain == cookie.domain &&
          entry.cookie.path == cookie.path,
    );
    // Keep sourceHost-scoped host-only cookies consistent when replacing an
    // existing cookie on the same domain without explicit Domain.
    if (hostOnly && cookie.domain == sourceHost) {
      _entries.removeWhere(
        (entry) =>
            entry.cookie.name == cookie.name &&
            entry.hostOnly &&
            entry.cookie.domain == sourceHost &&
            entry.cookie.path == cookie.path,
      );
    }
    _entries.add(
      _CookieEntry(
        cookie: cookie,
        hostOnly: hostOnly,
        hasExplicitDomain: hasExplicitDomain,
        order: _nextOrder++,
      ),
    );
  }

  void _deleteMatching({
    required String name,
    required String effectiveDomain,
    required String sourceHost,
    required String path,
    required bool hasExplicitDomain,
  }) {
    _entries.removeWhere((entry) {
      if (entry.cookie.name != name || entry.cookie.path != path) {
        return false;
      }
      if (hasExplicitDomain) {
        return entry.cookie.domain == effectiveDomain;
      }
      return entry.cookie.domain == sourceHost ||
          _domainMatches(sourceHost, entry.cookie.domain);
    });
  }
}

/// Splits a comma-joined `Set-Cookie` header without breaking `Expires=Wed, ...`
/// dates.
List<String> _splitSetCookieHeader(String header) {
  final cookies = <String>[];
  final buffer = StringBuffer();
  var inExpiresAttribute = false;
  for (var index = 0; index < header.length; index++) {
    final character = header[index];
    if (character == ',') {
      if (inExpiresAttribute) {
        inExpiresAttribute = false;
        buffer.write(character);
      } else {
        final piece = buffer.toString().trim();
        if (piece.isNotEmpty) {
          cookies.add(piece);
        }
        buffer.clear();
      }
      continue;
    }
    buffer.write(character);
    if (character == ';') {
      inExpiresAttribute = false;
    } else if (character == '=') {
      final current = buffer.toString();
      final lastSeparator = current.lastIndexOf(';');
      final attributeName = current
          .substring(lastSeparator + 1, current.length - 1)
          .trim()
          .toLowerCase();
      if (attributeName == 'expires') {
        inExpiresAttribute = true;
      }
    }
  }
  final tail = buffer.toString().trim();
  if (tail.isNotEmpty) {
    cookies.add(tail);
  }
  return cookies;
}

String _normalizeHost(String rawHost) {
  var normalized = rawHost.trim().toLowerCase();
  if (normalized.endsWith('.')) {
    normalized = normalized.substring(0, normalized.length - 1);
  }
  return normalized;
}

String? _normalizeValidCookieDomain(String rawDomain) {
  var candidate = rawDomain.trim().toLowerCase();
  if (candidate.startsWith('.')) {
    candidate = candidate.substring(1);
  }
  if (candidate.isEmpty ||
      candidate.endsWith('.') ||
      InternetAddress.tryParse(candidate) != null ||
      !_domainLabelPattern.hasMatch(candidate)) {
    return null;
  }
  return candidate;
}

bool _domainMatches(String host, String domain) =>
    host == domain || host.endsWith('.$domain');

bool _pathMatches(String requestPath, String cookiePath) {
  if (cookiePath == '/') {
    return true;
  }
  if (requestPath == cookiePath) {
    return true;
  }
  if (requestPath.startsWith(cookiePath)) {
    return cookiePath.endsWith('/') || requestPath[cookiePath.length] == '/';
  }
  return false;
}

DateTime? _tryParseHttpDate(String rawDate) {
  try {
    return HttpDate.parse(rawDate).toUtc();
  } on HttpException {
    return null;
  } on FormatException {
    return null;
  } on ArgumentError {
    return null;
  }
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
