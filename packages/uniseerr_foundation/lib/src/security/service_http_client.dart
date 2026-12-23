import 'package:http/http.dart' as http;

import '../errors/domain_errors.dart';
import 'public_http_client.dart';
import 'secret_redactor.dart';

final RegExp _digitsOnly = RegExp(r'^\d+$');
final RegExp _whitespacePattern = RegExp(r'\s');

/// Shared HTTP transport helper for trusted internal service clients
/// (Fulfillment, Prowlarr, SABnzbd, and qBittorrent).
///
/// Validates `baseUrl` strictly (rejecting control characters, backslashes,
/// whitespace, userinfo, invalid ports, and non-HTTP(S) schemes), defaults to
/// [NoRedirectHttpClient], redacts secrets in error messages, and handles
/// client ownership cleanly.
class ServiceHttpClient {
  ServiceHttpClient({
    required String baseUrl,
    required this.serviceName,
    http.Client? httpClient,
    SecretRedactor? redactor,
    Duration timeout = const Duration(seconds: 30),
  }) : baseUri = normalizeServiceBaseUri(baseUrl),
       httpClient = httpClient ?? NoRedirectHttpClient(timeout: timeout),
       _ownsClient = httpClient == null,
       redactor = redactor ?? SecretRedactor();

  final Uri baseUri;
  final String serviceName;
  final http.Client httpClient;
  final bool _ownsClient;
  final SecretRedactor redactor;

  /// Validates and parses an internal service base URL.
  ///
  /// Rejects control characters, backslashes, whitespace, userinfo (`@`),
  /// invalid ports, non-HTTP(S) schemes, and missing hosts.
  static Uri normalizeServiceBaseUri(String rawBaseUrl) {
    if (rawBaseUrl.isEmpty ||
        _containsControlCharacters(rawBaseUrl) ||
        rawBaseUrl.contains(r'\')) {
      throw ArgumentError.value(
        rawBaseUrl,
        'baseUrl',
        'Must be a valid http:// or https:// URL without control characters or backslashes.',
      );
    }
    final trimmed = rawBaseUrl.trim();
    if (trimmed.isEmpty || _whitespacePattern.hasMatch(trimmed)) {
      throw ArgumentError.value(
        rawBaseUrl,
        'baseUrl',
        'Must be a valid http:// or https:// URL without control characters or whitespace.',
      );
    }

    final rawAuthority = _extractRawAuthority(trimmed);
    if (rawAuthority == null ||
        rawAuthority.isEmpty ||
        rawAuthority.contains('@') ||
        !_hasValidOptionalPort(rawAuthority)) {
      throw ArgumentError.value(
        rawBaseUrl,
        'baseUrl',
        'Must be a valid http:// or https:// URL without userinfo or malformed ports.',
      );
    }

    final parsed = Uri.tryParse(trimmed);
    if (parsed == null ||
        !parsed.hasScheme ||
        !parsed.hasAuthority ||
        parsed.userInfo.isNotEmpty ||
        (parsed.scheme != 'http' && parsed.scheme != 'https') ||
        parsed.host.isEmpty) {
      throw ArgumentError.value(
        rawBaseUrl,
        'baseUrl',
        'Must be a valid http:// or https:// URL.',
      );
    }
    return parsed;
  }

  /// Resolves [apiPath] relative to [baseUri]'s path prefix with optional
  /// [queryParameters].
  Uri buildUri(String apiPath, {Map<String, Object>? queryParameters}) {
    final basePath = baseUri.path.endsWith('/')
        ? baseUri.path.substring(0, baseUri.path.length - 1)
        : baseUri.path;
    return baseUri.replace(
      path: '$basePath$apiPath',
      queryParameters: queryParameters == null || queryParameters.isEmpty
          ? null
          : queryParameters,
    );
  }

  /// Joins [baseUri]'s path segments with raw, unencoded [segments] so each
  /// segment is percent-encoded exactly once (including `:` as `%3A`), with
  /// optional [queryParameters] (null values are omitted).
  ///
  /// Rejects empty, `.`, `..`, or control-character segments to prevent
  /// dot-segment path traversal on authenticated service requests.
  Uri buildUriWithSegments(
    List<String> segments, {
    Map<String, Object?>? queryParameters,
  }) {
    for (final segment in segments) {
      if (segment.isEmpty ||
          segment == '.' ||
          segment == '..' ||
          _containsControlCharacters(segment)) {
        throw ValidationError('Invalid path segment for $serviceName request.');
      }
    }
    final normalizedSegments = <String>[
      ...baseUri.pathSegments.where((segment) => segment.isNotEmpty),
      ...segments,
    ];
    final encodedPath = normalizedSegments.isEmpty
        ? '/'
        : '/${normalizedSegments.map(Uri.encodeComponent).join('/')}';
    Map<String, Object>? filteredQuery;
    if (queryParameters != null && queryParameters.isNotEmpty) {
      final nonNullEntries = <String, Object>{
        for (final entry in queryParameters.entries)
          if (entry.value != null) entry.key: entry.value!,
      };
      if (nonNullEntries.isNotEmpty) {
        filteredQuery = nonNullEntries;
      }
    }
    return baseUri.replace(path: encodedPath, queryParameters: filteredQuery);
  }

  /// Sends [request] and maps transport failures into redacted [UpstreamError]
  /// exceptions while rethrowing typed [DomainError] instances unchanged.
  Future<http.Response> send(http.BaseRequest request) async {
    try {
      final streamed = await httpClient.send(request);
      return await http.Response.fromStream(streamed);
    } on DomainError {
      rethrow;
    } catch (error) {
      throw UpstreamError(
        '$serviceName request failed: ${redactor.redactString(error.toString())}',
      );
    }
  }

  /// Builds a redacted HTTP error summary for [statusCode] and [rawBody].
  String formatHttpErrorMessage(int statusCode, String rawBody) {
    final safeBody = redactor.redactString(rawBody).trim();
    return safeBody.isEmpty
        ? 'HTTP $statusCode from $serviceName.'
        : 'HTTP $statusCode from $serviceName: $safeBody';
  }

  /// Closes [httpClient] only when owned by this wrapper.
  void close() {
    if (_ownsClient) {
      httpClient.close();
    }
  }

  static bool _containsControlCharacters(String value) {
    for (var index = 0; index < value.length; index++) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit < 0x20 || codeUnit == 0x7F) {
        return true;
      }
    }
    return false;
  }

  static String? _extractRawAuthority(String rawUrl) {
    final schemeSeparator = rawUrl.indexOf('://');
    if (schemeSeparator < 0) {
      return null;
    }
    final start = schemeSeparator + 3;
    var end = rawUrl.length;
    for (final delimiter in const <String>['/', '?', '#']) {
      final index = rawUrl.indexOf(delimiter, start);
      if (index >= 0 && index < end) {
        end = index;
      }
    }
    return rawUrl.substring(start, end);
  }

  static bool _hasValidOptionalPort(String rawAuthority) {
    if (rawAuthority.startsWith('[')) {
      final closeBracket = rawAuthority.indexOf(']');
      if (closeBracket < 0) {
        return false;
      }
      final remainder = rawAuthority.substring(closeBracket + 1);
      if (remainder.isEmpty) {
        return true;
      }
      if (!remainder.startsWith(':')) {
        return false;
      }
      return _isValidPortText(remainder.substring(1));
    }
    final colonIndex = rawAuthority.indexOf(':');
    if (colonIndex < 0) {
      return true;
    }
    if (rawAuthority.indexOf(':', colonIndex + 1) >= 0) {
      return false;
    }
    return _isValidPortText(rawAuthority.substring(colonIndex + 1));
  }

  static bool _isValidPortText(String portText) {
    if (portText.isEmpty || !_digitsOnly.hasMatch(portText)) {
      return false;
    }
    final port = int.tryParse(portText);
    return port != null && port >= 1 && port <= 65535;
  }
}
