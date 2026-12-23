import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:path/path.dart' as path_package;
import 'package:uniseerr_foundation/uniseerr_foundation.dart';

import 'dlsite_catalog.dart';
import 'dlsite_http.dart';
import 'dlsite_models.dart';

final RegExp _htmlAnchorPattern = RegExp(
  r'''<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))''',
  caseSensitive: false,
);
final RegExp _digitsPattern = RegExp(r'^\d+$');
final RegExp _contentDispositionStarPattern = RegExp(
  r"filename\*\s*=\s*(?:[^']*)'[^']*'([^;\r\n]+)",
  caseSensitive: false,
);
final RegExp _contentDispositionPlainPattern = RegExp(
  r'filename\s*=\s*(?:"([^"\r\n]+)"|([^;\r\n]+))',
  caseSensitive: false,
);

const Set<String> _archiveExtensions = <String>{
  '.zip',
  '.7z',
  '.rar',
  '.exe',
  '.001',
  '.r00',
};

/// Cohesive DLsite download planner and streaming downloader.
class DLsiteDownloadService {
  const DLsiteDownloadService(this._httpSession);

  static const String playDownloadTokenUrl =
      'https://play.dl.dlsite.com/api/v3/download/sign/cookie';
  static const int maxArchiveVolumes = 20;
  static const int maxZipTreeDepth = 32;
  static const int maxZipTreeEntries = 5000;
  static const int maxZipTreeNodes = 20000;

  final DLsiteHttpSession _httpSession;

  /// Resolves a standard download plan (master archive volumes or unencrypted
  /// Play `ziptree.json` file entries with signed cookies) for [workCode].
  Future<DLsiteDownloadPlan> resolveDownloadPlan({
    required String workCode,
    required List<DLsiteCookie> cookies,
  }) async {
    final normalized = DLsiteCatalogService.normalizeWorkCode(workCode);
    final authorized = _httpSession.prepareAuthorizedCookies(cookies);
    final site = dlsiteSiteForWorkCode(normalized);
    final entryUrl = DLsiteHttpSession.validateDlsiteCookieUrl(
      'https://www.dlsite.com/$site/download/=/product_id/$normalized.html',
    );

    final resolution = await _followDlsiteDownloadPage(
      normalized,
      entryUrl,
      authorized,
    );
    if (resolution.directArchivePlan != null) {
      return resolution.directArchivePlan!;
    }
    if (resolution.htmlBody != null) {
      final volumes = _extractArchiveVolumesFromHtml(
        resolution.htmlBody!,
        baseUrl: resolution.finalUrl,
        workCode: normalized,
      );
      if (volumes.isNotEmpty) {
        return DLsiteArchiveDownloadPlan(volumes);
      }
    }
    return _resolveZipTreeDownloadPlan(normalized, resolution.cookieJar);
  }

  /// Streams [url] into [destination] while enforcing [maxBytes] (defaulting to
  /// [_httpSession.maxDownloadBytes]).
  Future<int> downloadFileToPath({
    required Uri url,
    required File destination,
    required List<DLsiteCookie> cookies,
    int? maxBytes,
  }) async {
    final effectiveMaxBytes = maxBytes ?? _httpSession.maxDownloadBytes;
    if (effectiveMaxBytes <= 0) {
      throw const ValidationError('maxBytes must be greater than zero.');
    }
    final initialUrl = DLsiteHttpSession.validateDlsiteCookieUrl(
      url.toString(),
    );
    final authorized = _httpSession.prepareAuthorizedCookies(cookies);
    return _httpSession.streamDownloadWithRedirects(
      initialUrl: initialUrl,
      destination: destination,
      initialSessionCookies: authorized,
      effectiveMaxBytes: effectiveMaxBytes,
    );
  }

  Future<_DownloadPageResolution> _followDlsiteDownloadPage(
    String workCode,
    Uri entryUrl,
    List<DLsiteCookie> initialCookies,
  ) async {
    var useProxy = false;
    while (true) {
      final activeClient = useProxy
          ? _httpSession.jpProxyClient!
          : _httpSession.httpClient;
      var currentUrl = entryUrl;
      final cookieJar = _httpSession.createCookieJar(
        initialCookies,
        addAdultChecked: true,
      );
      var redirectCount = 0;
      var geoBlocked = false;

      while (true) {
        if (DLsiteHttpSession.isGeoRestrictedUrl(currentUrl)) {
          geoBlocked = true;
          break;
        }
        if (DLsiteHttpSession.isLoginRedirectUrl(currentUrl)) {
          throw const UnauthorizedError(
            'DLsite session expired; re-authenticate with fresh cookies.',
          );
        }
        DLsiteHttpSession.validateDlsiteCookieUrl(currentUrl.toString());
        final request = http.Request('GET', currentUrl)
          ..followRedirects = false;
        final cookieHeader = cookieJar.headerFor(currentUrl);
        if (cookieHeader != null) {
          request.headers['cookie'] = cookieHeader;
        }
        final response = await activeClient.send(request);
        cookieJar.mergeSetCookies(response.headers, currentUrl);

        final location = response.headers['location'];
        if (DLsiteHttpSession.isRedirectStatusCode(response.statusCode) &&
            location != null &&
            location.trim().isNotEmpty) {
          await _httpSession.discardStream(response.stream);
          redirectCount += 1;
          if (redirectCount > DLsiteHttpSession.maxRedirects) {
            throw const UpstreamError('Too many redirects on download page.');
          }
          final resolved = DLsiteHttpSession.resolveRedirectUrl(
            currentUrl,
            location,
          );
          if (DLsiteHttpSession.isGeoRestrictedUrl(resolved)) {
            geoBlocked = true;
            break;
          }
          currentUrl = DLsiteHttpSession.validateDlsiteCookieUrl(
            resolved.toString(),
          );
          continue;
        }

        if (response.statusCode == 401) {
          await _httpSession.discardStream(response.stream);
          throw const UnauthorizedError(
            'DLsite session cookies were rejected.',
          );
        }
        if (response.statusCode == 403 || response.statusCode == 404) {
          await _httpSession.discardStream(response.stream);
          return _DownloadPageResolution(
            finalUrl: currentUrl,
            cookieJar: cookieJar,
          );
        }
        if (response.statusCode < 200 || response.statusCode >= 300) {
          await _httpSession.discardStream(response.stream);
          throw UpstreamError(
            'DLsite download page for $workCode returned HTTP '
            '${response.statusCode}.',
          );
        }

        final contentType = (response.headers['content-type'] ?? '')
            .toLowerCase();
        if (!contentType.contains('text/html')) {
          await _httpSession.discardStream(response.stream);
          final filename = _resolveArchiveFilename(
            response.headers['content-disposition'],
            currentUrl,
            '$workCode.zip',
          );
          return _DownloadPageResolution(
            finalUrl: currentUrl,
            cookieJar: cookieJar,
            directArchivePlan: DLsiteArchiveDownloadPlan(<DLsiteArchiveVolume>[
              DLsiteArchiveVolume(
                partNumber: 1,
                url: currentUrl,
                filename: filename,
              ),
            ]),
          );
        }

        final bodyBytes = await _httpSession.readBoundedBytes(
          response,
          DLsiteHttpSession.maxHtmlPageBytes,
        );
        final htmlBody = utf8.decode(bodyBytes, allowMalformed: true);
        if (htmlBody.toLowerCase().contains('restricted-access-notice')) {
          geoBlocked = true;
          break;
        }
        return _DownloadPageResolution(
          finalUrl: currentUrl,
          cookieJar: cookieJar,
          htmlBody: htmlBody,
        );
      }

      if (geoBlocked) {
        if (!useProxy && _httpSession.jpProxyClient != null) {
          useProxy = true;
          continue;
        }
        throw UpstreamError(
          'DLsite download for $workCode is geo-restricted '
          '(restricted-access-notice); configure JP_PROXY_URL.',
          code: 'geo_restricted',
        );
      }
    }
  }

  Future<DLsiteZipTreeDownloadPlan> _resolveZipTreeDownloadPlan(
    String workCode,
    DLsiteCookieJar sessionCookieJar,
  ) async {
    final tokenUri = DLsiteHttpSession.validateDlsiteCookieUrl(
      playDownloadTokenUrl,
    ).replace(queryParameters: <String, String>{'workno': workCode});
    final tokenResponse = await _httpSession.sendWithOptionalProxyFallback(() {
      final request = http.Request('GET', tokenUri)
        ..followRedirects = false
        ..headers['referer'] = DLsiteHttpSession.playReferer;
      final cookieHeader = sessionCookieJar.headerFor(tokenUri);
      if (cookieHeader != null) {
        request.headers['cookie'] = cookieHeader;
      }
      return request;
    });
    if (tokenResponse.statusCode == 401) {
      await _httpSession.discardStream(tokenResponse.stream);
      throw const UnauthorizedError(
        'DLsite Play download token rejected session cookies.',
      );
    }
    final tokenBytes = await _httpSession.readBoundedBytes(
      tokenResponse,
      DLsiteHttpSession.maxHtmlPageBytes,
    );
    if (tokenResponse.statusCode < 200 || tokenResponse.statusCode >= 300) {
      throw UpstreamError(
        'DLsite Play download token for $workCode returned HTTP '
        '${tokenResponse.statusCode}.',
      );
    }
    final Object? decodedToken;
    try {
      decodedToken = jsonDecode(utf8.decode(tokenBytes));
    } on FormatException {
      throw const UpstreamError(
        'DLsite Play download token returned invalid JSON.',
      );
    }
    if (decodedToken is! Map || decodedToken['url'] is! String) {
      throw UpstreamError(
        'DLsite Play download token missing base URL for $workCode.',
      );
    }
    var tokenUrlString = (decodedToken['url'] as String).trim();
    if (!tokenUrlString.endsWith('/')) {
      tokenUrlString = '$tokenUrlString/';
    }
    final tokenBaseUrl = DLsiteHttpSession.validateDlsiteCookieUrl(
      tokenUrlString,
    );

    final playCookieJar = _httpSession.createCookieJar(const <DLsiteCookie>[]);
    final jsonCookies = decodedToken['cookies'];
    if (jsonCookies is Map) {
      for (final entry in jsonCookies.entries) {
        final name = entry.key.toString().trim();
        final value = entry.value.toString().trim();
        if (name.isNotEmpty && value.isNotEmpty) {
          playCookieJar.setCookie(
            DLsiteCookie(
              name: name,
              value: value,
              domain: tokenBaseUrl.host,
              path: '/',
              secure: true,
              httpOnly: true,
            ),
          );
        }
      }
    }
    playCookieJar.mergeSetCookies(
      tokenResponse.headers,
      tokenUri,
      allowCloudFrontForeignDomain: true,
    );

    final zipTreeUrl = DLsiteHttpSession.validateDlsiteCookieUrl(
      '${tokenBaseUrl}ziptree.json',
    );
    final zipTreeResponse = await _httpSession.sendWithOptionalProxyFallback(
      () {
        final request = http.Request('GET', zipTreeUrl)
          ..followRedirects = false
          ..headers['referer'] = DLsiteHttpSession.playReferer;
        final cookieHeader = playCookieJar.headerFor(zipTreeUrl);
        if (cookieHeader != null) {
          request.headers['cookie'] = cookieHeader;
        }
        return request;
      },
    );
    final zipTreeBytes = await _httpSession.readBoundedBytes(
      zipTreeResponse,
      DLsiteHttpSession.maxHtmlPageBytes * 4,
    );
    if (zipTreeResponse.statusCode < 200 || zipTreeResponse.statusCode >= 300) {
      throw UpstreamError(
        'DLsite Play ziptree for $workCode returned HTTP '
        '${zipTreeResponse.statusCode}.',
      );
    }

    final Object? decodedZipTree;
    try {
      decodedZipTree = jsonDecode(utf8.decode(zipTreeBytes));
    } on FormatException {
      throw const UpstreamError('DLsite Play ziptree returned invalid JSON.');
    }
    final files = _parseStandardZipTreeFiles(decodedZipTree, tokenBaseUrl);
    if (files.isEmpty) {
      throw UpstreamError(
        'No standard unencrypted files available in DLsite Play ziptree for '
        '$workCode.',
      );
    }
    return DLsiteZipTreeDownloadPlan(
      files,
      signedCookies: playCookieJar.cookies,
    );
  }

  List<DLsiteZipTreeFile> _parseStandardZipTreeFiles(
    Object? decoded,
    Uri tokenBaseUrl,
  ) {
    final files = <DLsiteZipTreeFile>[];
    if (decoded is! Map) {
      return files;
    }

    final playfileMap = decoded['playfile'];
    final treeNodes = decoded['tree'];
    if (treeNodes is List && playfileMap is Map) {
      var visitedNodes = 0;

      void walk(List<Object?> nodes, List<String> prefix, int depth) {
        if (depth > maxZipTreeDepth ||
            files.length >= maxZipTreeEntries ||
            visitedNodes >= maxZipTreeNodes) {
          return;
        }
        for (final node in nodes) {
          if (files.length >= maxZipTreeEntries ||
              visitedNodes >= maxZipTreeNodes) {
            return;
          }
          visitedNodes += 1;
          if (node is! Map) {
            continue;
          }
          final type = node['type']?.toString().toLowerCase();
          final name = node['name']?.toString() ?? '';
          if (type == 'folder') {
            final children = node['children'];
            if (children is List && depth < maxZipTreeDepth) {
              walk(children, <String>[...prefix, name], depth + 1);
            }
            continue;
          }
          final hashname = node['hashname']?.toString() ?? '';
          final entry = playfileMap[hashname];
          if (entry is! Map) {
            continue;
          }
          final file = _buildZipTreeFileEntry(
            <String>[...prefix, name].join('/'),
            entry,
            tokenBaseUrl,
          );
          if (file != null) {
            files.add(file);
          }
        }
      }

      walk(treeNodes, const <String>[], 0);
      return files;
    }

    for (final entry in decoded.entries) {
      if (files.length >= maxZipTreeEntries) {
        break;
      }
      if (entry.key is! String || entry.value is! Map) {
        continue;
      }
      final file = _buildZipTreeFileEntry(
        entry.key as String,
        entry.value as Map<Object?, Object?>,
        tokenBaseUrl,
      );
      if (file != null) {
        files.add(file);
      }
    }
    return files;
  }

  DLsiteZipTreeFile? _buildZipTreeFileEntry(
    String rawPath,
    Map<Object?, Object?> entry,
    Uri tokenBaseUrl,
  ) {
    final entryType = entry['type']?.toString().toLowerCase() ?? '';
    // Strictly skip viewer/DRM ebook formats and encrypted entries.
    if (entryType.contains('ebook') ||
        entryType.contains('epub') ||
        entryType == 'webtoon' ||
        entryType == 'voicecomic') {
      return null;
    }
    final filesSection = entry['files'];
    if (filesSection is Map) {
      final optimized = filesSection['optimized'];
      if (optimized is Map && optimized['crypt'] == true) {
        return null;
      }
      if (optimized is Map && optimized['crypt'] is Map) {
        return null;
      }
    }
    if (entry['crypt'] == true || entry['crypt'] is Map) {
      return null;
    }

    final hashname = entry['hashname']?.toString().trim() ?? '';
    if (hashname.isEmpty ||
        hashname.contains('/') ||
        hashname.contains(r'\') ||
        hashname == '.' ||
        hashname == '..') {
      return null;
    }
    final relativePath = _sanitizeRelativeZipTreePath(rawPath);
    if (relativePath == null) {
      return null;
    }
    final downloadUrl = DLsiteHttpSession.validateDlsiteCookieUrl(
      '$tokenBaseUrl${Uri.encodeComponent(hashname)}',
    );
    final rawLength = entry['length'];
    final sizeBytes = rawLength is int && rawLength >= 0 ? rawLength : null;
    return DLsiteZipTreeFile(
      relativePath: relativePath,
      downloadUrl: downloadUrl,
      sizeBytes: sizeBytes,
    );
  }

  List<DLsiteArchiveVolume> _extractArchiveVolumesFromHtml(
    String htmlBody, {
    required Uri baseUrl,
    required String workCode,
  }) {
    final splitVolumes = <DLsiteArchiveVolume>[];
    final directVolumes = <DLsiteArchiveVolume>[];
    final seenUrls = <String>{};

    for (final match in _htmlAnchorPattern.allMatches(htmlBody)) {
      final rawHref = (match.group(1) ?? match.group(2) ?? match.group(3) ?? '')
          .trim()
          .replaceAll('&amp;', '&');
      if (rawHref.isEmpty) {
        continue;
      }
      final Uri resolved;
      try {
        resolved = baseUrl.resolve(rawHref);
      } on FormatException {
        continue;
      } on ArgumentError {
        continue;
      }
      final partNumber = _extractSplitPartNumber(resolved.path, workCode);
      if (partNumber != null) {
        final validated = DLsiteHttpSession.validateDlsiteCookieUrl(
          resolved.toString(),
        );
        if (seenUrls.add(validated.toString())) {
          splitVolumes.add(
            DLsiteArchiveVolume(
              partNumber: partNumber,
              url: validated,
              filename: '${workCode}_part$partNumber.zip',
            ),
          );
        }
        continue;
      }

      final lowerPath = resolved.path.toLowerCase();
      final lowerHost = resolved.host.toLowerCase();
      final hasArchiveExtension = _archiveExtensions.any(lowerPath.endsWith);
      final looksLikeDownload =
          lowerPath.contains('/download') ||
          lowerHost.startsWith('dl.') ||
          lowerHost.startsWith('download.');
      if (!hasArchiveExtension || !looksLikeDownload) {
        continue;
      }
      final validated = DLsiteHttpSession.validateDlsiteCookieUrl(
        resolved.toString(),
      );
      if (seenUrls.add(validated.toString()) &&
          directVolumes.length < maxArchiveVolumes) {
        directVolumes.add(
          DLsiteArchiveVolume(
            partNumber: directVolumes.length + 1,
            url: validated,
            filename: _resolveArchiveFilename(
              null,
              validated,
              '${workCode}_${directVolumes.length + 1}.zip',
            ),
          ),
        );
      }
    }

    if (splitVolumes.isNotEmpty) {
      splitVolumes.sort(
        (left, right) => left.partNumber.compareTo(right.partNumber),
      );
      return splitVolumes.take(maxArchiveVolumes).toList();
    }
    return directVolumes;
  }
}

final class _DownloadPageResolution {
  const _DownloadPageResolution({
    required this.finalUrl,
    required this.cookieJar,
    this.htmlBody,
    this.directArchivePlan,
  });

  final Uri finalUrl;
  final DLsiteCookieJar cookieJar;
  final String? htmlBody;
  final DLsiteArchiveDownloadPlan? directArchivePlan;
}

int? _extractSplitPartNumber(String path, String workCode) {
  final segments = path
      .split('/')
      .where((segment) => segment.isNotEmpty)
      .toList();
  final lowered = segments.map((segment) => segment.toLowerCase()).toList();
  final downloadIndex = lowered.indexOf('download');
  final numberIndex = lowered.indexOf('number');
  if (downloadIndex < 0 ||
      numberIndex < 0 ||
      numberIndex + 1 >= segments.length) {
    return null;
  }
  final rawNumber = segments[numberIndex + 1];
  if (!_digitsPattern.hasMatch(rawNumber) || rawNumber.length > 3) {
    return null;
  }
  final partNumber = int.tryParse(rawNumber);
  if (partNumber == null || partNumber < 1) {
    return null;
  }
  final embeddedCode = DLsiteCatalogService.tryExtractWorkCode(path);
  if (embeddedCode != null && embeddedCode != workCode.toUpperCase()) {
    return null;
  }
  return partNumber;
}

String _resolveArchiveFilename(
  String? contentDisposition,
  Uri finalUrl,
  String fallback,
) {
  final candidates = <String>[];
  if (contentDisposition != null && contentDisposition.isNotEmpty) {
    final starMatch = _contentDispositionStarPattern.firstMatch(
      contentDisposition,
    );
    if (starMatch != null) {
      final raw = starMatch.group(1)?.trim().replaceAll('"', '');
      if (raw != null && raw.isNotEmpty) {
        try {
          candidates.add(Uri.decodeComponent(raw));
        } on ArgumentError {
          throw const UpstreamError(
            'DLsite download returned a malformed Content-Disposition header.',
          );
        } on FormatException {
          throw const UpstreamError(
            'DLsite download returned a malformed Content-Disposition header.',
          );
        }
      }
    } else {
      final plainMatch = _contentDispositionPlainPattern.firstMatch(
        contentDisposition,
      );
      final raw = (plainMatch?.group(1) ?? plainMatch?.group(2))?.trim();
      if (raw != null && raw.isNotEmpty) {
        candidates.add(raw);
      }
    }
  }
  final segments = finalUrl.pathSegments;
  for (var index = 0; index + 1 < segments.length; index++) {
    if (segments[index].toLowerCase() == 'file') {
      candidates.add(segments[index + 1]);
      break;
    }
  }
  for (var index = segments.length - 1; index >= 0; index--) {
    if (_archiveExtensions.any(segments[index].toLowerCase().endsWith)) {
      candidates.add(segments[index]);
      break;
    }
  }
  for (final candidate in candidates) {
    final baseName = path_package.basename(candidate.replaceAll(r'\', '/'));
    final safeName = sanitizeFilename(baseName, fallback: '');
    if (safeName.isNotEmpty &&
        _archiveExtensions.any(safeName.toLowerCase().endsWith)) {
      return safeName;
    }
  }
  return fallback;
}

String? _sanitizeRelativeZipTreePath(String rawPath) {
  final rawSegments = <String>[];
  for (final segment in rawPath.replaceAll(r'\', '/').split('/')) {
    final trimmed = segment.trim();
    if (trimmed.isEmpty || trimmed == '.' || trimmed == '..') {
      continue;
    }
    rawSegments.add(trimmed);
  }
  if (rawSegments.isEmpty) {
    return null;
  }
  final segments = <String>[];
  for (var index = 0; index < rawSegments.length; index++) {
    final isLast = index == rawSegments.length - 1;
    final sanitized = isLast
        ? sanitizeFilename(rawSegments[index], fallback: '')
        : sanitizePathSegment(rawSegments[index], fallback: '');
    if (sanitized.isEmpty) {
      continue;
    }
    segments.add(sanitized);
  }
  if (segments.isEmpty) {
    return null;
  }
  return segments.join('/');
}
